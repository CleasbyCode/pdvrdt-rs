// PNG Data Vehicle (pdvrdt). Created by Nicholas Cleasby (@CleasbyCode) 24/01/2023
// Linux-only CLI binary for the pdvrdt library.

#[cfg(not(target_os = "linux"))]
compile_error!("pdvrdt-rs is a Linux-only tool");

use pdvrdt::args::ProgramArgs;
use pdvrdt::common::{FileTypeCheck, Mode, PlatformOption};
use pdvrdt::conceal;
use pdvrdt::file_utils::read_file;
use pdvrdt::recover;
use pdvrdt::wipe_alloc::WipeOnFree;

// Scrub every heap block as it is freed: flate2's internal inflate/deflate
// state holds payload plaintext and is otherwise released as-is.
#[global_allocator]
static GLOBAL: WipeOnFree<std::alloc::System> = WipeOnFree(std::alloc::System);

fn main() {
    disable_core_dumps();
    if let Err(e) = run() {
        eprintln!("\n{}\n", e);
        std::process::exit(1);
    }
}

/// Keeps the process's memory -- the KEY, derived keys and decrypted data --
/// out of core dumps, and stops other processes running as the same user from
/// attaching with ptrace or reading /proc/<pid>/mem. Both settings are
/// per-process and end when it exits. RLIMIT_CORE alone is not enough, because
/// a core_pattern pipe handler (systemd-coredump, apport) ignores it;
/// PR_SET_DUMPABLE 0 suppresses those as well. The process can still reach its
/// own /proc/self/fd entries, which publishing an unnamed output file relies on.
///
/// Best effort: if either call is refused (a seccomp filter, say), a warning
/// goes to stderr and the program carries on rather than refusing to run.
/// This does not keep memory out of swap, nor out of reach of root. Mirrors
/// the C++ disableCoreDumps(), including the warning text.
fn disable_core_dumps() {
    let no_core = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: setrlimit reads a valid, initialized rlimit; prctl with
    // PR_SET_DUMPABLE takes plain integer arguments.
    let (core_ok, dumpable_ok) = unsafe {
        (
            libc::setrlimit(libc::RLIMIT_CORE, &no_core) == 0,
            libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0,
        )
    };
    let refused = match (core_ok, dumpable_ok) {
        (true, true) => return,
        (false, false) => "RLIMIT_CORE 0 and PR_SET_DUMPABLE 0",
        (false, true) => "RLIMIT_CORE 0",
        (true, false) => "PR_SET_DUMPABLE 0",
    };
    eprintln!(
        "Warning: The system refused {refused}, so core dumps or other processes may \
         expose this run's memory. Continuing anyway."
    );
}

fn run() -> anyhow::Result<()> {
    pdvrdt::crypto::init()
        .map_err(|_: pdvrdt::crypto::Error| anyhow::anyhow!("Libsodium initialization failed!"))?;

    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    let args_opt = ProgramArgs::parse(&args)?;
    let Some(program_args) = args_opt else {
        return Ok(());
    };

    let file_type = match (program_args.mode, program_args.option) {
        (Mode::Recover, _) => FileTypeCheck::EmbeddedImage,
        (Mode::Capsize, _) => FileTypeCheck::RedditCoverImage,
        (Mode::Conceal, PlatformOption::Reddit) => FileTypeCheck::RedditCoverImage,
        (Mode::Conceal, _) => FileTypeCheck::CoverImage,
    };

    if program_args.mode == Mode::Recover {
        return recover::recover_data_from_file(&program_args.image_file_path);
    }
    let mut png_vec = read_file(&program_args.image_file_path, file_type)?;

    match program_args.mode {
        Mode::Conceal => {
            conceal::conceal_data(
                &mut png_vec,
                program_args.option,
                &program_args.image_file_path,
                &program_args.data_file_path,
            )?;
        }
        Mode::Recover => unreachable!("recover reads its image itself"),
        Mode::Capsize => {
            conceal::display_reddit_capacity(&mut png_vec, &program_args.image_file_path)?;
        }
    }

    Ok(())
}
