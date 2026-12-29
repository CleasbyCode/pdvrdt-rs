//! Conceal progress report. Each step prints its label on its own line before
//! the work starts (flushed, so a slow step shows what it is waiting on), then
//! its result on the next line, indented under a tick, when it ends. Mirrors
//! the C++ step_output.h, including every size and percent format.
//!
//! Every write returns its error rather than panicking as `print!` would on a
//! closed stdout, so a failed report takes the ordinary error path.

use anyhow::{anyhow, Result};
use std::io::{self, IsTerminal, Write};

const STEP_DONE: &str = " ✓";
const STEP_FAILED: &str = " ✗";

fn emit(text: &str) -> Result<()> {
    let mut stdout = io::stdout().lock();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|err| anyhow!("Output Error: Unable to write progress output: {err}"))
}

/// One line of ordinary output, through the same error path as the steps.
pub fn print_line(text: &str) -> Result<()> {
    emit(&format!("{text}\n"))
}

pub fn begin_step(label: &str) -> Result<()> {
    emit(&format!("{label}...\n"))
}

pub fn end_step(result: &str) -> Result<()> {
    emit(&format!("{STEP_DONE} {result}\n"))
}

pub fn fail_step(result: &str) -> Result<()> {
    emit(&format!("{STEP_FAILED} {result}\n"))
}

const WAIT_NOTE: &str =
    " Please wait. Larger data files will take longer to complete this process.";

fn show_wait_note(needed: bool) -> Result<bool> {
    if !needed || !io::stdout().is_terminal() {
        return Ok(false);
    }
    emit(WAIT_NOTE)?;
    Ok(true)
}

fn clear_wait_note() -> Result<()> {
    // SAFETY: TIOCGWINSZ fills a plain winsize struct we own.
    let mut window: libc::winsize = unsafe { std::mem::zeroed() };
    let columns = if unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut window) }
        == 0
        && window.ws_col > 0
    {
        usize::from(window.ws_col)
    } else {
        80
    };
    // Display columns: the note is ASCII.
    let rows_up = (WAIT_NOTE.len() - 1) / columns;
    if rows_up > 0 {
        emit(&format!("\x1b[{rows_up}A"))?;
    }
    emit("\r\x1b[J")
}

/// A slow step can show a wait note on its result line, on a terminal only (a
/// log gets just the result). Clears automatically if the step returns an error
/// before finishing; `finish` moves back over wrapped lines, clears the note,
/// and prints the result in its place.
pub struct WaitNote {
    shown: bool,
}

impl WaitNote {
    pub fn show(needed: bool) -> Result<Self> {
        Ok(Self {
            shown: show_wait_note(needed)?,
        })
    }

    pub fn clear(&mut self) -> Result<()> {
        if std::mem::replace(&mut self.shown, false) {
            clear_wait_note()?;
        }
        Ok(())
    }

    pub fn finish(mut self, result: &str) -> Result<()> {
        if std::mem::replace(&mut self.shown, false) {
            clear_wait_note()?;
        }
        end_step(result)
    }
}

impl Drop for WaitNote {
    fn drop(&mut self) {
        if self.shown {
            let _ = clear_wait_note();
        }
    }
}

const KIB: usize = 1024;
const MIB: usize = KIB * KIB;

/// "784.4" from 7844 tenths; a zero tenth is dropped, so 6170 is "617".
fn tenths_text(tenths: usize, unit: &str) -> String {
    if tenths.is_multiple_of(10) {
        format!("{}{unit}", tenths / 10)
    } else {
        format!("{}.{}{unit}", tenths / 10, tenths % 10)
    }
}

fn rounded_tenths(bytes: usize, unit: usize) -> usize {
    (bytes / unit) * 10 + ((bytes % unit) * 10 + unit / 2) / unit
}

/// "843 bytes", "512KiB", "14.2MiB", "3MiB".
pub fn format_size(bytes: usize) -> String {
    if bytes < KIB {
        return format!("{bytes} byte{}", if bytes == 1 { "" } else { "s" });
    }
    if bytes < MIB {
        return format!("{}KiB", bytes / KIB);
    }
    tenths_text(rounded_tenths(bytes, MIB), "MiB")
}

/// `format_size` with one decimal for KiB too, e.g. "784.4KiB" (but "617KiB"),
/// for output file sizes. A value that rounds up to 1024KiB is shown as "1MiB".
pub fn format_size_precise(bytes: usize) -> String {
    if bytes < KIB {
        return format_size(bytes);
    }
    let kib_tenths = rounded_tenths(bytes, KIB);
    if kib_tenths < KIB * 10 {
        return tenths_text(kib_tenths, "KiB");
    }
    tenths_text(rounded_tenths(bytes, MIB), "MiB")
}

/// Whole percent, rounded down, as "37%"; a nonzero share under 1% is "<1%".
pub fn percent_text(part: usize, whole: usize) -> String {
    let percent = (part as u128 * 100).checked_div(whole as u128).unwrap_or(0);
    if percent == 0 && part > 0 {
        "<1%".to_string()
    } else {
        format!("{percent}%")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_and_percentages_match_the_cpp_formats() {
        assert_eq!(format_size_precise(3 * 1024 * MIB), "3072MiB");
        assert_eq!(format_size(1), "1 byte");
        assert_eq!(format_size(843), "843 bytes");
        assert_eq!(format_size(43_000), "41KiB");
        assert_eq!(format_size(3 * MIB), "3MiB");
        assert_eq!(format_size(14 * MIB + MIB / 5), "14.2MiB");
        assert_eq!(format_size_precise(1227), "1.2KiB");
        assert_eq!(format_size_precise(617 * KIB), "617KiB");
        assert_eq!(format_size_precise(MIB - 1), "1MiB");
        assert_eq!(percent_text(0, 100), "0%");
        assert_eq!(percent_text(1, 1000), "<1%");
        assert_eq!(percent_text(329, 1619), "20%");
    }
}
