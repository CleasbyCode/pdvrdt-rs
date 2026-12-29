//! Worker threads for the stages that split cleanly: the Reddit carrier's
//! embed, extract and PNG encode, and the deflate of large payloads; and for
//! conceal's key derivations, which run alongside everything else.

use anyhow::{anyhow, Result};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

/// Threads the parallel stages use: the CPUs this process may run
/// on, capped where the memory-bound stages stop gaining.
pub(crate) fn worker_count() -> usize {
    std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .clamp(1, 16)
}

/// True under an address-space limit (ulimit -v) that background work's memory,
/// held while the caller allocates its own, could push the process past.
fn memory_is_tight() -> bool {
    const ENOUGH: libc::rlim_t = 1024 * 1024 * 1024;
    let mut limit = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    // SAFETY: `limit` is a live structure for the call to fill.
    let known = unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut limit) } == 0;
    known && limit.rlim_cur != libc::RLIM_INFINITY && limit.rlim_cur < ENOUGH
}

/// One piece of work on a thread of its own while the caller gets on with
/// something else. `finish` returns what it produced. If it never got a thread
/// (one CPU, tight memory, or the system refused) or failed there, `finish` runs it on the
/// calling thread and reports what goes wrong. Dropping waits for the thread.
pub(crate) struct BackgroundTask<T> {
    work: Arc<dyn Fn() -> Result<T> + Send + Sync>,
    thread: Option<JoinHandle<Result<T>>>,
    done: Option<T>,
}

impl<T: Send + 'static> BackgroundTask<T> {
    pub(crate) fn start(work: impl Fn() -> Result<T> + Send + Sync + 'static) -> Self {
        let work: Arc<dyn Fn() -> Result<T> + Send + Sync> = Arc::new(work);
        let thread = if worker_count() < 2 || memory_is_tight() {
            None
        } else {
            let shared = Arc::clone(&work);
            std::thread::Builder::new().spawn(move || shared()).ok()
        };
        Self {
            work,
            thread,
            done: None,
        }
    }

    pub(crate) fn finish(mut self) -> Result<T> {
        self.join();
        match self.done.take() {
            Some(value) => Ok(value),
            None => (self.work)(),
        }
    }
}

impl<T> BackgroundTask<T> {
    pub(crate) fn join(&mut self) {
        if let Some(thread) = self.thread.take() {
            self.done = thread.join().ok().and_then(Result::ok);
        }
    }
}

impl<T> Drop for BackgroundTask<T> {
    fn drop(&mut self) {
        self.join();
    }
}

/// Boundaries splitting `count` units into contiguous parts, one per thread
/// (at most `threads`), each at least `min_per_part` units long: `parts + 1`
/// ascending offsets from 0 to `count`.
pub(crate) fn part_bounds(count: usize, min_per_part: usize, threads: usize) -> Vec<usize> {
    let parts = (count / min_per_part.max(1)).clamp(1, threads.max(1));
    let base = count / parts;
    let extra = count % parts;
    (0..=parts)
        .map(|part| base * part + part.min(extra))
        .collect()
}

/// Splits `slice` at `bounds` (in units of `unit` elements) into disjoint
/// pieces, paired with the unit offset each starts at.
pub(crate) fn split_parts<'a, T>(
    mut slice: &'a mut [T],
    bounds: &[usize],
    unit: usize,
) -> Vec<(usize, &'a mut [T])> {
    let mut parts = Vec::with_capacity(bounds.len().saturating_sub(1));
    for pair in bounds.windows(2) {
        let (head, tail) = std::mem::take(&mut slice).split_at_mut((pair[1] - pair[0]) * unit);
        parts.push((pair[0], head));
        slice = tail;
    }
    parts
}

/// Runs `work` on every item, each on its own scoped thread (the first on
/// this one), and returns the first error once all have finished. A thread the
/// system refuses to create is not an error: its item runs on this one.
pub(crate) fn run_parallel<I, F>(items: Vec<I>, work: F) -> Result<()>
where
    I: Send,
    F: Fn(I) -> Result<()> + Sync,
{
    let mut items = items.into_iter();
    let Some(first) = items.next() else {
        return Ok(());
    };
    let work = &work;
    // Each item waits in a slot, not in its thread's closure, which is lost
    // with the item if the thread cannot be created.
    let slots: Vec<Mutex<Option<I>>> = items.map(|item| Mutex::new(Some(item))).collect();
    let run_slot = |slot: &Mutex<Option<I>>| {
        let item = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
        item.map_or(Ok(()), work)
    };
    let run_slot = &run_slot;
    std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(slots.len());
        for slot in &slots {
            match std::thread::Builder::new().spawn_scoped(scope, move || run_slot(slot)) {
                Ok(handle) => handles.push(handle),
                Err(_) => break,
            }
        }
        let mut result = work(first);
        for slot in &slots[handles.len()..] {
            let ran = run_slot(slot);
            if result.is_ok() {
                result = ran;
            }
        }
        for handle in handles {
            let joined = handle.join().unwrap_or_else(|_| {
                Err(anyhow!("Internal Error: A Reddit carrier worker failed."))
            });
            if result.is_ok() {
                result = joined;
            }
        }
        result
    })
}

/// Reuse scoped threads for a stage with repeated rounds. Each part has
/// one outstanding request at most. Dropping the senders ends the stage,
/// including on an early error. The caller covers any missing workers.
pub(crate) fn run_rounds<T: Copy + Send>(
    parts: usize,
    work: impl Fn(usize, T) -> Result<()> + Sync,
    stage: impl FnOnce(&dyn Fn(T) -> Result<()>) -> Result<()>,
) -> Result<()> {
    use std::sync::mpsc::sync_channel;
    let work = &work;
    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        if !memory_is_tight() {
            for part in 1..parts {
                let (send, input) = sync_channel(1);
                let (reply, receive) = sync_channel(1);
                let started = std::thread::Builder::new().spawn_scoped(scope, move || {
                    while let Ok(job) = input.recv() {
                        if reply.send(work(part, job)).is_err() {
                            break;
                        }
                    }
                });
                if started.is_err() {
                    break;
                }
                workers.push((send, receive));
            }
        }
        stage(&|job| {
            for (send, _) in &workers {
                send.send(job).map_err(|_| anyhow!("Worker stopped"))?;
            }
            let mut result = work(0, job);
            for part in workers.len() + 1..parts {
                result = result.and(work(part, job));
            }
            for (_, receive) in &workers {
                result = result.and(receive.recv()?);
            }
            result
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn background_task_is_retried_on_the_caller() {
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&runs);
        let mut task = BackgroundTask::start(move || {
            if counted.fetch_add(1, Ordering::SeqCst) == 0 {
                bail!("first run fails");
            }
            Ok(7)
        });
        task.join();
        let first = runs.load(Ordering::SeqCst);
        // With one CPU nothing has run yet, and finish() meets the failure.
        match task.finish() {
            Ok(value) => assert_eq!((first, value), (1, 7)),
            Err(_) => assert_eq!(first, 0),
        }
    }

    #[test]
    fn rounds_drain_after_error_and_reuse_workers() {
        let ids = Mutex::new([None; 4]);
        let count = AtomicUsize::new(0);
        run_rounds(
            4,
            |part, round| {
                let id = std::thread::current().id();
                let old = ids.lock().unwrap()[part].replace(id);
                assert!(old.is_none() || old == Some(id));
                count.fetch_add(1, Ordering::Relaxed);
                if part == 2 && round == 1 {
                    bail!("test error");
                }
                Ok(())
            },
            |run| {
                run(0)?;
                assert!(run(1).is_err());
                assert_eq!(count.load(Ordering::Relaxed), 8);
                run(2)
            },
        )
        .unwrap();
        assert_eq!(count.load(Ordering::Relaxed), 12);
    }
}
