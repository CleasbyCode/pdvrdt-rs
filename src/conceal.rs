use crate::common::{
    FileTypeCheck, PlatformOption, IEND_CHUNK_TOTAL_SIZE, MASTODON_ICCP_INSERT_INDEX,
    MAX_REDDIT_COVER_IMAGE_SIZE, PLATFORM_LIMITS, PNG_MAX_CHUNK_DATA_SIZE,
    REDDIT_UPLOAD_SIZE_LIMIT, TWITTER_SIZE_LIMIT,
};
use crate::compression::{zlib_deflate_file, zlib_payload_stream_bound, zlib_store_span};
use crate::crypto::randombytes_uniform;
use crate::encryption::{
    compute_reddit_encrypted_profile_size, encrypt_compressed_file, encrypt_prepared_data,
    ConcealKeys, MAX_MASTODON_PROFILE_BYTES, PDVRDT_ICCP_PREFIX, PDVRDT_IDAT_PREFIX,
};
use crate::file_utils::{
    bare_filename_problem, fsync_parent_directory_no_throw, open_input_file,
    printable_filename, OutputFile,
};
use crate::image::{optimize_image_for_mode, prepare_cover_for_reddit_carrier};
use crate::key_codec::{encode_key_display, RecoveryKey};
use crate::reddit_steg::{embed_reddit_png_payload, prepare_carrier, RedditPngCarrier};
use crate::step_output::{
    begin_step, end_step, fail_step, format_size, format_size_precise, percent_text, WaitNote,
};
use anyhow::{anyhow, bail, Result};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::FromRawFd;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

// Profile template for default mode: data stored in a custom IDAT chunk.
const DEFAULT_PROFILE: &[u8] = &[
    0x75, 0x5D, 0x19, 0x3D, 0x72, 0xCE, 0x28, 0xA5, 0x60, 0x59, 0x17, 0x98, 0x13, 0x40, 0xB4, 0xDB,
    0x3D, 0x18, 0xEC, 0x10, 0xFA, 0xE8, 0xA1, 0xC3, 0x99, 0xD1, 0xCC, 0x34, 0x72, 0xA3, 0xC5, 0xB1,
    0xEF, 0xF6, 0x12, 0x18, 0x26, 0xF3, 0xAF, 0x77, 0x16, 0x44, 0x95, 0xEA, 0xBB, 0x27, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0xC6, 0x50, 0x3C, 0xEA, 0x5E, 0x9D, 0xF9, 0x90, 0x82,
];

// ICC color profile template for Mastodon mode: data stored in an iCCP chunk.
const MASTODON_PROFILE: &[u8] = &[
    0x00, 0x00, 0x02, 0x98, 0x6C, 0x63, 0x6D, 0x73, 0x02, 0x10, 0x00, 0x00, 0x6D, 0x6E, 0x74, 0x72,
    0x52, 0x47, 0x42, 0x20, 0x58, 0x59, 0x5A, 0x20, 0x07, 0xE2, 0x00, 0x03, 0x00, 0x14, 0x00, 0x09,
    0x00, 0x0E, 0x00, 0x1D, 0x61, 0x63, 0x73, 0x70, 0x4D, 0x53, 0x46, 0x54, 0x00, 0x00, 0x00, 0x00,
    0x73, 0x61, 0x77, 0x73, 0x63, 0x74, 0x72, 0x6C, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF6, 0xD6, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xD3, 0x2D,
    0x68, 0x61, 0x6E, 0x64, 0xEB, 0x77, 0x1F, 0x3C, 0xAA, 0x53, 0x51, 0x02, 0xE9, 0x3E, 0x28, 0x6C,
    0x91, 0x46, 0xAE, 0x57, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x09, 0x64, 0x65, 0x73, 0x63, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00, 0x00, 0x1C,
    0x77, 0x74, 0x70, 0x74, 0x00, 0x00, 0x01, 0x0C, 0x00, 0x00, 0x00, 0x14, 0x72, 0x58, 0x59, 0x5A,
    0x00, 0x00, 0x01, 0x20, 0x00, 0x00, 0x00, 0x14, 0x67, 0x58, 0x59, 0x5A, 0x00, 0x00, 0x01, 0x34,
    0x00, 0x00, 0x00, 0x14, 0x62, 0x58, 0x59, 0x5A, 0x00, 0x00, 0x01, 0x48, 0x00, 0x00, 0x00, 0x14,
    0x72, 0x54, 0x52, 0x43, 0x00, 0x00, 0x01, 0x5C, 0x00, 0x00, 0x00, 0x34, 0x67, 0x54, 0x52, 0x43,
    0x00, 0x00, 0x01, 0x5C, 0x00, 0x00, 0x00, 0x34, 0x62, 0x54, 0x52, 0x43, 0x00, 0x00, 0x01, 0x5C,
    0x00, 0x00, 0x00, 0x34, 0x63, 0x70, 0x72, 0x74, 0x00, 0x00, 0x01, 0x90, 0x00, 0x00, 0x00, 0x01,
    0x64, 0x65, 0x73, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x6E, 0x52, 0x47, 0x42,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x58, 0x59, 0x5A, 0x20,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF3, 0x54, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x16, 0xC9,
    0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6F, 0xA0, 0x00, 0x00, 0x38, 0xF2,
    0x00, 0x00, 0x03, 0x8F, 0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x62, 0x96,
    0x00, 0x00, 0xB7, 0x89, 0x00, 0x00, 0x18, 0xDA, 0x58, 0x59, 0x5A, 0x20, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x24, 0xA0, 0x00, 0x00, 0x0F, 0x85, 0x00, 0x00, 0xB6, 0xC4, 0x63, 0x75, 0x72, 0x76,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x01, 0x07, 0x02, 0xB5, 0x05, 0x6B,
    0x09, 0x36, 0x0E, 0x50, 0x14, 0xB1, 0x1C, 0x80, 0x25, 0xC8, 0x30, 0xA1, 0x3D, 0x19, 0x4B, 0x40,
    0x5B, 0x27, 0x6C, 0xDB, 0x80, 0x6B, 0x95, 0xE3, 0xAD, 0x50, 0xC6, 0xC2, 0xE2, 0x31, 0xFF, 0xFF,
    0x00, 0x12, 0xB7, 0x19, 0x18, 0xA4, 0xEF, 0x15, 0x8F, 0x9E, 0x7B, 0xB4, 0xF3, 0xAA, 0x0A, 0x5C,
    0x80, 0x54, 0xAF, 0xC8, 0x0E, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC6, 0x50, 0x3C, 0xEA, 0x5E, 0x9D, 0xF9, 0x90,
];

const MASTODON_SIZE_LIMIT: usize = 16 * 1024 * 1024;

// Recovery refuses to inflate a larger profile than this. The profile is
// *stored* into its iCCP chunk, so the output limit always stops one first.
const _: () = assert!(MASTODON_SIZE_LIMIT <= MAX_MASTODON_PROFILE_BYTES);

fn size_limit_for_option(option: PlatformOption) -> (usize, &'static str) {
    const MAX_SIZE_DEFAULT: usize = 2 * 1024 * 1024 * 1024;

    match option {
        PlatformOption::Mastodon => (MASTODON_SIZE_LIMIT, "Mastodon"),
        PlatformOption::Reddit => (REDDIT_UPLOAD_SIZE_LIMIT, "Reddit"),
        PlatformOption::None => (MAX_SIZE_DEFAULT, "pdvrdt"),
    }
}

const PNG_CHUNK_OVERHEAD: usize = 12;
const BYTES_PER_KIBIBYTE: usize = 1024;
const DATA_FILENAME_MAX_LENGTH: usize = 20;

fn validate_data_filename(data_filename: &[u8]) -> Result<()> {
    if let Some(problem) = bare_filename_problem(data_filename) {
        bail!("Data File Error: Embedded filename is unsafe: {}.", problem);
    }

    if data_filename.len() > DATA_FILENAME_MAX_LENGTH {
        bail!("Data File Error: For compatibility requirements, data filename must not exceed 20 bytes (UTF-8). Non-ASCII characters use 2-4 bytes each.");
    }

    Ok(())
}

fn validate_size_limit(output_size: usize, option: PlatformOption, subject: &str) -> Result<()> {
    let (limit, label) = size_limit_for_option(option);
    if output_size > limit {
        bail!(
            "File Size Error: {} exceeds maximum size limit for {}.",
            subject,
            label
        );
    }

    Ok(())
}

/// What is left of the platform's output budget for the profile once the cover
/// image and the fixed cost of the chunk carrying the payload are accounted for.
/// For Mastodon that is the profile as stored in a zlib stream, which is never
/// smaller than the profile itself, so it bounds that too.
fn maximum_profile_size(optimized_png_size: usize, option: PlatformOption) -> Result<usize> {
    let chunk_prefix_bytes = if option == PlatformOption::Mastodon {
        PDVRDT_ICCP_PREFIX.len()
    } else {
        PDVRDT_IDAT_PREFIX.len()
    };
    let (output_limit, label) = size_limit_for_option(option);
    let fixed_output_size = checked_add_size(
        optimized_png_size,
        PNG_CHUNK_OVERHEAD + chunk_prefix_bytes,
        "File Size Error: Final output size overflow.",
    )?;
    if fixed_output_size >= output_limit {
        bail!(
            "File Size Error: Cover image leaves no payload capacity for {}.",
            label
        );
    }
    Ok(output_limit - fixed_output_size)
}

fn checked_chunk_data_size(payload_size: usize, chunk_diff: usize) -> Result<u32> {
    if payload_size > PNG_MAX_CHUNK_DATA_SIZE.saturating_sub(chunk_diff) {
        bail!("PNG Error: Chunk payload exceeds PNG chunk size limit.");
    }
    Ok((payload_size + chunk_diff) as u32)
}

fn checked_add_size(lhs: usize, rhs: usize, message: &str) -> Result<usize> {
    lhs.checked_add(rhs).ok_or_else(|| anyhow!("{}", message))
}

fn write_all_or_throw(file: &mut File, data: &[u8]) -> Result<()> {
    file.write_all(data)
        .map_err(|err| anyhow!("Write Error: Failed to write complete output file: {}", err))
}

fn write_u32_or_throw(file: &mut File, value: u32) -> Result<()> {
    write_all_or_throw(file, &value.to_be_bytes())
}

/// iCCP requires its profile to be a zlib stream, so the encrypted profile has to
/// be wrapped -- but it must not be *deflated*. The profile is ciphertext, which
/// is incompressible by construction: measured against a real Mastodon payload,
/// deflating it costs ~88 ms per 5.5 MiB and produces slightly *more* output than
/// storing it. Store it.
fn store_mastodon_profile(profile_data: &[u8], max_compressed_size: usize) -> Result<Vec<u8>> {
    let mut compressed_profile = Vec::new();
    zlib_store_span(profile_data, |chunk| {
        if chunk.len() > max_compressed_size.saturating_sub(compressed_profile.len()) {
            bail!("File Size Error: Compressed profile exceeds the Mastodon output size limit.");
        }
        compressed_profile.try_reserve(chunk.len()).map_err(|_| {
            anyhow!("File Size Error: Unable to allocate compressed profile buffer.")
        })?;
        compressed_profile.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(compressed_profile)
}

fn get_mastodon_compatible_platforms(
    mastodon_compatible: bool,
    twitter_compatible: bool,
) -> Vec<String> {
    if !mastodon_compatible {
        if twitter_compatible {
            return vec!["X-Twitter only. Image exceeds Mastodon's pixel limit.".to_string()];
        }
        return vec!["Local use only. Image exceeds Mastodon's pixel limit.".to_string()];
    }
    if twitter_compatible {
        return vec!["Mastodon and X-Twitter.".to_string()];
    }
    vec!["Mastodon. (Only share this \"file-embedded\" PNG image on Mastodon).".to_string()]
}

fn get_default_compatible_platforms(output_size: usize, has_bad_dims: bool) -> Vec<String> {
    let mut platforms: Vec<String> = Vec::new();
    for p in PLATFORM_LIMITS {
        if output_size <= p.max_size && (!p.requires_good_dims || !has_bad_dims) {
            platforms.push(p.name.to_string());
        }
    }

    if platforms.is_empty() {
        platforms.push(
            "Unknown!\n\n Due to the large file size of the output PNG image, I'm unaware of any\n\
             compatible platforms that this image can be posted on. Local use only?"
                .to_string(),
        );
    }

    platforms
}

const MASTODON_MAX_PIXELS: u64 = 3840 * 2160;

fn fits_mastodon(size: usize, width: u32, height: u32) -> bool {
    size <= MASTODON_SIZE_LIMIT && u64::from(width) * u64::from(height) <= MASTODON_MAX_PIXELS
}

fn get_reddit_compatible_platforms(output_size: usize, width: u32, height: u32) -> Vec<String> {
    if fits_mastodon(output_size, width, height) {
        return vec!["Reddit and Mastodon.".to_string()];
    }
    vec!["Reddit. (Only share this \"file-embedded\" PNG image on Reddit).".to_string()]
}

struct SigpipeIgnoreGuard {
    old_action: libc::sigaction,
    active: bool,
}

impl SigpipeIgnoreGuard {
    fn new() -> Result<Self> {
        let mut old_action: libc::sigaction = unsafe { std::mem::zeroed() };
        let mut ignore_action: libc::sigaction = unsafe { std::mem::zeroed() };
        ignore_action.sa_sigaction = libc::SIG_IGN;
        if unsafe { libc::sigemptyset(&mut ignore_action.sa_mask) } != 0
            || unsafe { libc::sigaction(libc::SIGPIPE, &ignore_action, &mut old_action) } != 0
        {
            bail!(
                "Output Error: Unable to protect output reporting: {}",
                io::Error::last_os_error()
            );
        }
        Ok(Self {
            old_action,
            active: true,
        })
    }

    fn finish(&mut self) -> Result<()> {
        if !self.active {
            return Ok(());
        }
        if unsafe { libc::sigaction(libc::SIGPIPE, &self.old_action, std::ptr::null_mut()) } != 0 {
            bail!(
                "Output Error: Unable to restore SIGPIPE handling: {}",
                io::Error::last_os_error()
            );
        }
        self.active = false;
        Ok(())
    }
}

impl Drop for SigpipeIgnoreGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe {
                libc::sigaction(libc::SIGPIPE, &self.old_action, std::ptr::null_mut());
            }
        }
    }
}

/// Reports bypass stdio's buffer and go straight to the descriptor: the
/// conceal report carries the recovery KEY, which must not linger in a
/// heap buffer that nothing wipes.
fn write_stdout_checked(text: &[u8]) -> Result<()> {
    let report_error = |err: io::Error| {
        anyhow!(
            "Output Error: Unable to reliably report the output filename and recovery KEY: {}",
            err
        )
    };
    let mut sigpipe_guard = SigpipeIgnoreGuard::new()?;
    // Hold the lock so nothing else can buffer output in between, and flush
    // first so earlier output stays in order.
    let mut stdout = io::stdout().lock();
    stdout.flush().map_err(report_error)?;
    // SAFETY: borrows the process's stdout descriptor without taking ownership;
    // ManuallyDrop keeps it from being closed.
    let mut raw = std::mem::ManuallyDrop::new(unsafe { File::from_raw_fd(libc::STDOUT_FILENO) });
    raw.write_all(text).map_err(report_error)?;
    drop(stdout);
    sigpipe_guard.finish()
}

fn report_output_or_throw(
    output_path: &Path,
    output_size: usize,
    recovery_key: &RecoveryKey,
) -> Result<()> {
    let key_text = encode_key_display(&recovery_key.key);
    let key_str = std::str::from_utf8(&key_text[..])
        .map_err(|_| anyhow!("Internal Error: Recovery KEY is not ASCII."))?;
    // Format into a fixed stack buffer that is wiped on drop so the printed
    // recovery KEY never touches a heap String.
    let mut report = Zeroizing::new([0u8; 512]);
    let len = {
        let mut cursor = io::Cursor::new(&mut report[..]);
        write!(
            cursor,
            "\nSaved \"file-embedded\" PNG image: {} ({} bytes).\n\nRecovery KEY: [***{}***]\n\nImportant: Keep your KEY safe, so that you can extract the hidden file.\n\nComplete!\n\n",
            output_path.display(),
            output_size,
            key_str
        )
        .map_err(|_| anyhow!("Internal Error: Failed to format recovery KEY report."))?;
        cursor.position() as usize
    };
    write_stdout_checked(&report[..len])
}

fn verify_file_size(file: &File, expected_size: usize) -> Result<()> {
    let actual_size = file
        .metadata()
        .map_err(|err| anyhow!("Write Error: Unable to verify output file size: {}", err))?
        .len();
    if actual_size != expected_size as u64 {
        bail!(
            "Write Error: Output file size mismatch. Expected {} bytes, wrote {} bytes.",
            expected_size,
            actual_size
        );
    }
    Ok(())
}

/// What the last steps report. An empty `embed_result` means the payload was
/// embedded before writing (Reddit), so the write is only the "Writing" step.
struct OutputReport {
    embed_result: String,
    write_result: String,
    platforms: Vec<String>,
}

/// An output image while it is written: unnamed until published, so an
/// interrupted write never leaves an image whose KEY was not shown (see
/// OutputFile). SIGPIPE is ignored from its creation until the KEY has been
/// reported, so a closed stdout surfaces as a write error that removes the
/// image, never as a SIGPIPE that kills the process and leaves an image whose
/// KEY nobody saw. (The Rust runtime already ignores SIGPIPE from startup; the
/// guard keeps that true here even if something in the process has restored
/// the default, as in the C++ build.)
struct StagedOutput {
    sigpipe_guard: SigpipeIgnoreGuard,
    file: OutputFile,
}

impl StagedOutput {
    fn new() -> Result<Self> {
        let sigpipe_guard = SigpipeIgnoreGuard::new()?;
        Ok(Self {
            sigpipe_guard,
            file: OutputFile::create_in_current_directory()?,
        })
    }
}

/// Finish the image staged in `staged` -- `output_size` bytes, written in
/// full -- once the caller has begun the "Writing output image" step: verify,
/// make it durable, give it its name, then report it and its KEY. Any failure
/// from the name on removes it again.
fn publish_output(
    mut staged: StagedOutput,
    output_size: usize,
    recovery_key: &RecoveryKey,
    write_result: &str,
    platforms: &[String],
) -> Result<()> {
    const MAX_NAME_ATTEMPTS: usize = 2048;

    let output_file = &mut staged.file;
    let file = output_file.file_mut()?;
    verify_file_size(file, output_size)?;
    // Durability before the success report: the KEY is printed exactly once and
    // exists nowhere else, so an image still in the page cache when the machine
    // loses power would be unrecoverable even though the user was told the
    // operation completed.
    file.sync_all()
        .map_err(|err| anyhow!("Write Error: Failed to finalize output file: {}", err))?;

    let mut output_path = None;
    for _ in 0..MAX_NAME_ATTEMPTS {
        let candidate = PathBuf::from(format!("prdt_{}.png", 100000 + randombytes_uniform(900000)));
        if output_file.publish(&candidate)? {
            output_path = Some(candidate);
            break;
        }
    }
    let Some(output_path) = output_path else {
        bail!("Write Error: Unable to allocate output filename.");
    };

    let finish = (|| -> Result<()> {
        output_file.close()?;
        fsync_parent_directory_no_throw(&output_path);
        end_step(write_result)?;
        print_platform_compatibility(platforms)?;
        report_output_or_throw(&output_path, output_size, recovery_key)
    })();
    if let Err(err) = finish {
        // Deliberate, including when report_output_or_throw() fails *after* a
        // complete image was written and closed: the KEY exists only in this
        // process and is wiped on the way out, so an image whose KEY never
        // reached the user can never be recovered by anyone. Leaving it behind
        // would only be a confusing, permanently opaque file. Do not "fix" this
        // into keeping the output.
        let _ = fs::remove_file(&output_path);
        return Err(err);
    }
    // The KEY has been delivered, so the image stays whatever happens here.
    staged.sigpipe_guard.finish()
}

/// Write a whole image with `writer`, for an image already built (Reddit) or
/// built while it is written from an in-memory profile (Mastodon).
fn write_output_file<F>(
    output_size: usize,
    recovery_key: &RecoveryKey,
    report: &OutputReport,
    writer: F,
) -> Result<()>
where
    F: FnOnce(&mut File) -> Result<()>,
{
    let mut staged = StagedOutput::new()?;
    let embeds_while_writing = !report.embed_result.is_empty();
    begin_step(if embeds_while_writing {
        "Embedding"
    } else {
        "Writing output image"
    })?;
    writer(staged.file.file_mut()?)?;
    if embeds_while_writing {
        end_step(&report.embed_result)?;
        begin_step("Writing output image")?;
    }
    publish_output(
        staged,
        output_size,
        recovery_key,
        &report.write_result,
        &report.platforms,
    )
}

/// Streams one PNG chunk whose length is not known until its data has all been
/// written: a placeholder header first, the data in any number of pieces
/// (buffered, so a stream of small pieces costs few writes), then the CRC, and
/// last the real length written back over the placeholder. The CRC covers the
/// type and data, not the length, so it runs as the data goes out.
struct ChunkWriter {
    header_offset: u64,
    data_size: usize,
    hasher: crc32fast::Hasher,
    buffer: Vec<u8>,
}

impl ChunkWriter {
    const BUFFER_BYTES: usize = 1024 * 1024;

    fn new(file: &mut File, header_offset: u64, chunk_type: &[u8; 4]) -> Result<Self> {
        write_u32_or_throw(file, 0)?;
        write_all_or_throw(file, chunk_type)?;
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(chunk_type);
        Ok(Self {
            header_offset,
            data_size: 0,
            hasher,
            buffer: Vec::with_capacity(Self::BUFFER_BYTES),
        })
    }

    fn write(&mut self, file: &mut File, data: &[u8]) -> Result<()> {
        if data.len() > PNG_MAX_CHUNK_DATA_SIZE - self.data_size {
            bail!("File Size Error: Compressed and encrypted payload exceeds the PNG chunk size limit.");
        }
        self.hasher.update(data);
        self.data_size += data.len();
        if self.buffer.len() + data.len() > Self::BUFFER_BYTES {
            self.flush(file)?;
        }
        if data.len() >= Self::BUFFER_BYTES {
            write_all_or_throw(file, data)
        } else {
            self.buffer.extend_from_slice(data);
            Ok(())
        }
    }

    fn flush(&mut self, file: &mut File) -> Result<()> {
        write_all_or_throw(file, &self.buffer)?;
        self.buffer.clear();
        Ok(())
    }

    /// Ends the chunk; returns its data length.
    fn finish(mut self, file: &mut File) -> Result<u32> {
        use std::os::unix::fs::FileExt;
        self.flush(file)?;
        write_u32_or_throw(file, self.hasher.finalize())?;
        let length = self.data_size as u32;
        file.write_all_at(&length.to_be_bytes(), self.header_offset)
            .map_err(|err| anyhow!("Write Error: Failed to write complete output file: {}", err))?;
        Ok(length)
    }
}

/// Default mode writes the image while the payload is compressed and
/// encrypted: the cover up to its IEND, then one IDAT chunk whose data -- the
/// IDAT prefix and the encrypted profile -- streams straight into the unnamed
/// output file, then IEND. Memory stays at a few MiB of buffers however large
/// the payload (up to the 2 GiB output limit), where building the profile first
/// held all of its ciphertext. Nothing is published until every check passes.
/// Mirrors the C++ concealDefaultStreamed().
fn conceal_default_streamed(
    keys: &mut ConcealKeys,
    png_vec: &[u8],
    data_file: &crate::file_utils::OpenInputFile,
    data_filename: &[u8],
    compressed_format: Option<&str>,
    max_profile_size: usize,
    has_bad_dims: bool,
) -> Result<()> {
    const TYPE_IDAT: &[u8; 4] = b"IDAT";

    if png_vec.len() < IEND_CHUNK_TOTAL_SIZE {
        bail!("Image File Error: Invalid PNG insertion point for IDAT chunk.");
    }
    // Insert the payload IDAT immediately before the trailing IEND chunk.
    let insert_index = png_vec.len() - IEND_CHUNK_TOTAL_SIZE;

    // Compression, encryption and embedding are one streamed pass here,
    // reported as their three steps.
    begin_step("Compressing data file")?;
    let wait_note = WaitNote::show(data_file.size() > LARGE_FILE_SIZE)?;
    let mut staged = StagedOutput::new()?;
    let file = staged.file.file_mut()?;
    write_all_or_throw(file, &png_vec[..insert_index])?;
    let mut idat = ChunkWriter::new(file, insert_index as u64, TYPE_IDAT)?;
    idat.write(file, PDVRDT_IDAT_PREFIX)?;
    let stored_size = encrypt_compressed_file(
        keys,
        DEFAULT_PROFILE,
        false,
        data_file,
        data_filename,
        compressed_format.is_some(),
        max_profile_size,
        &mut |piece| idat.write(file, piece),
    )?;
    wait_note.finish(&describe_compression(
        data_file.size(),
        stored_size,
        compressed_format,
    ))?;
    begin_step("Encrypting")?;
    end_step(ENCRYPTION_RESULT)?;

    begin_step("Embedding")?;
    let idat_chunk_size = idat.finish(file)? as usize;
    write_all_or_throw(file, &png_vec[insert_index..])?;
    let output_size = checked_add_size(
        png_vec.len(),
        idat_chunk_size + PNG_CHUNK_OVERHEAD,
        "File Size Error: Final output size overflow.",
    )?;
    validate_size_limit(output_size, PlatformOption::None, "Final output PNG")?;
    end_step(&format!(
        "Final IDAT chunk ({}).",
        format_size(idat_chunk_size)
    ))?;

    begin_step("Writing output image")?;
    publish_output(
        staged,
        output_size,
        keys.recovery_key(),
        &format!("{}.", format_size_precise(output_size)),
        &get_default_compatible_platforms(output_size, has_bad_dims),
    )
}

fn print_platform_compatibility(platforms: &[String]) -> Result<()> {
    let mut report = String::from("\nPlatform compatibility for output image:-\n\n");
    for platform in platforms {
        report.push_str(&format!(" ✓ {}\n", platform));
    }
    write_stdout_checked(report.as_bytes())
}

// ---------------------------------------------------------------------------
// Conceal progress report (step helpers in step_output.rs). Text matches C++.
// ---------------------------------------------------------------------------

const ENCRYPTION_RESULT: &str =
    "XChaCha20-Poly1305, 256-bit key derived by Argon2id from the 128-bit recovery KEY.";
const REDDIT_EMBED_RESULT: &str =
    "Adaptive (1,15,4) matrix embedding --> Least significant bits of keyed RGB samples.";
/// Data files above this size get the wait note on the compress step.
const LARGE_FILE_SIZE: usize = 300 * 1024 * 1024;

fn print_conceal_header(
    image_file_path: &Path,
    cover_size: usize,
    data_filename: &[u8],
    data_size: usize,
) -> Result<()> {
    let image_name = image_file_path
        .file_name()
        .map_or_else(String::new, |name| printable_filename(name.as_bytes()));
    write_stdout_checked(
        format!(
            "\nCover image: {image_name} ({}).\nData file:   {} ({}).\n\n",
            format_size(cover_size),
            printable_filename(data_filename),
            format_size(data_size)
        )
        .as_bytes(),
    )
}

/// The pixel format an IHDR (and, for an indexed image, its PLTE) declares.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PngFormat {
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    interlaced: bool,
    palette_entries: usize,
}

/// Reads an already validated PNG's format: IHDR first, PLTE found by walking
/// the chunk headers (lengths only; validation has checked the CRCs).
fn read_png_format(png: &[u8]) -> Result<PngFormat> {
    const IHDR_DATA: usize = 16;
    let ihdr = png
        .get(IHDR_DATA..IHDR_DATA + 13)
        .filter(|_| png.get(12..16) == Some(b"IHDR"))
        .ok_or_else(|| anyhow!("PNG Error: Missing IHDR chunk."))?;
    let be32 = |bytes: &[u8]| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let mut format = PngFormat {
        width: be32(&ihdr[0..4]),
        height: be32(&ihdr[4..8]),
        bit_depth: ihdr[8],
        color_type: ihdr[9],
        interlaced: ihdr[12] != 0,
        palette_entries: 0,
    };
    if format.color_type == 3 {
        let mut pos = IHDR_DATA + 13 + 4;
        while let Some(header) = png.get(pos..pos + 8) {
            let length = be32(&header[0..4]) as usize;
            match &header[4..8] {
                b"PLTE" => {
                    format.palette_entries = length / 3;
                    break;
                }
                b"IEND" => break,
                _ => {}
            }
            pos = pos.saturating_add(12).saturating_add(length);
        }
    }
    Ok(format)
}

/// "8-bit RGBA", "4-bit indexed (12 colors)", "16-bit RGB, Adam7 interlaced".
fn png_format_text(format: &PngFormat) -> String {
    let kind = match format.color_type {
        0 => "grayscale",
        2 => "RGB",
        3 => "indexed",
        4 => "grayscale+alpha",
        6 => "RGBA",
        _ => "unknown color type",
    };
    let mut text = format!("{}-bit {kind}", format.bit_depth);
    if format.color_type == 3 {
        let entries = format.palette_entries;
        text.push_str(&format!(
            " ({entries} color{})",
            if entries == 1 { "" } else { "s" }
        ));
    }
    if format.interlaced {
        text.push_str(", Adam7 interlaced");
    }
    text
}

/// "1920x1080, 8-bit RGBA -> 8-bit indexed (200 colors), metadata removed."
fn describe_cover(source: &PngFormat, output: &PngFormat, metadata: &str) -> String {
    let from = png_format_text(source);
    let to = png_format_text(output);
    let format_text = if from == to {
        from
    } else {
        format!("{from} -> {to}")
    };
    format!(
        "{}x{}, {format_text}, {metadata}.",
        output.width, output.height
    )
}

/// Result text for the "Compressing data file" step. The payload is always a
/// zlib stream: stored (level 0) when the header shows compressed data.
fn describe_compression(
    source_data_size: usize,
    stored_size: usize,
    compressed_format: Option<&str>,
) -> String {
    if let Some(format) = compressed_format {
        return format!("skipped (file header shows {format} data, already compressed).");
    }
    if stored_size >= source_data_size {
        return format!(
            "{} -> {} (no reduction).",
            format_size(source_data_size),
            format_size(stored_size)
        );
    }
    format!(
        "{} -> {} ({} smaller).",
        format_size(source_data_size),
        format_size(stored_size),
        percent_text(source_data_size - stored_size, source_data_size)
    )
}

/// Names the format when the data file's leading bytes show one that is
/// already entropy-coded, so a deflate pass gains ~0%; `None` otherwise. Such
/// a payload is stored in a level-0 zlib stream instead of being deflated. The
/// header, not the extension, decides: a renamed archive is still recognised,
/// and a text file named ".zip" is still compressed. Executables are
/// deliberately absent: they typically deflate by 30-50%. Keep in step with
/// the C++ table.
const FORMAT_HEADER_SIZE: usize = 16;

/// An MP3 or ADTS AAC frame header. The 11-bit sync alone is far too weak a
/// test: a UTF-16LE byte-order mark (FF FE) and erased flash (FF FF) both match
/// it, and both compress well. So the reserved values are refused, and so is
/// Layer I, whose headers include exactly those two.
fn looks_like_mpeg_audio(header: &[u8]) -> bool {
    let &[0xFF, second, third, ..] = header else {
        return false;
    };
    if second & 0xF6 == 0xF0 {
        return (third >> 2) & 0xF < 13; // ADTS: a defined sampling frequency
    }
    let (version, layer) = ((second >> 3) & 3, (second >> 1) & 3);
    let (bitrate, sample_rate) = (third >> 4, (third >> 2) & 3);
    second & 0xE0 == 0xE0
        && version != 1
        && (layer == 1 || layer == 2) // Layer III or II
        && bitrate != 0
        && bitrate != 15
        && sample_rate != 3
}

fn detect_compressed_format(header: &[u8]) -> Option<&'static str> {
    let has =
        |signature: &[u8], at: usize| header.get(at..).is_some_and(|h| h.starts_with(signature));

    // Archives and compressed streams (ZIP also covers jar, apk, docx, odt, epub).
    if has(b"PK\x03\x04", 0) || has(b"PK\x05\x06", 0) || has(b"PK\x07\x08", 0) {
        return Some("ZIP");
    }
    let table: &[(&[u8], &str)] = &[
        (b"Rar!\x1a\x07", "RAR"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip"),
        (b"\x1f\x8b", "gzip"),
    ];
    for (signature, name) in table {
        if has(signature, 0) {
            return Some(name);
        }
    }
    if has(b"BZh", 0) && header.get(3).is_some_and(|b| (b'1'..=b'9').contains(b)) {
        return Some("bzip2");
    }
    let table: &[(&[u8], &str)] = &[
        (b"\xfd7zXZ\x00", "xz"),
        (b"LZIP", "lzip"),
        (b"\x04\x22\x4d\x18", "LZ4"),
        (b"\x28\xb5\x2f\xfd", "Zstandard"),
        (b"MSCF\x00\x00\x00\x00", "CAB"),
        (b"\xed\xab\xee\xdb", "RPM"),
        (b"!<arch>\ndebian", "Debian package"),
        // Images.
        (b"\xff\xd8\xff", "JPEG"),
        (b"\x89PNG\r\n\x1a\n", "PNG"),
        (b"GIF87a", "GIF"),
        (b"GIF89a", "GIF"),
    ];
    for (signature, name) in table {
        if has(signature, 0) {
            return Some(name);
        }
    }
    if has(b"RIFF", 0) && has(b"WEBP", 8) {
        return Some("WebP");
    }
    if has(b"\xff\x0a", 0) || has(b"\x00\x00\x00\x0cJXL \r\n\x87\n", 0) {
        return Some("JPEG XL");
    }
    // Audio and video. "ftyp" at offset 4 is ISO media: MP4, MOV, M4A, HEIC, AVIF.
    if has(b"ftyp", 4) {
        return Some("MP4/ISO media");
    }
    let table: &[(&[u8], &str)] = &[
        (b"\x1a\x45\xdf\xa3", "Matroska/WebM"),
        (b"OggS", "Ogg"),
        (b"fLaC", "FLAC"),
        (b"ID3", "MP3"),
    ];
    for (signature, name) in table {
        if has(signature, 0) {
            return Some(name);
        }
    }
    if looks_like_mpeg_audio(header) {
        return Some("MPEG audio");
    }
    None
}

/// Reads the data file's first bytes with `read_at`, so the offset the
/// compressor reads from is untouched. A file shorter than the header is
/// matched on what it has.
fn compressed_format_of(
    data_file: &crate::file_utils::OpenInputFile,
) -> Result<Option<&'static str>> {
    let mut header = Zeroizing::new([0u8; FORMAT_HEADER_SIZE]);
    let wanted = FORMAT_HEADER_SIZE.min(data_file.size());
    match crate::file_utils::pread_fill(data_file.file(), &mut header[..wanted], 0) {
        Ok(have) if have == wanted => Ok(detect_compressed_format(&header[..wanted])),
        _ => bail!("Read Error: Unable to read the data file's header."),
    }
}

fn validate_reddit_preliminary_limits(cover_size: usize, payload_size: usize) -> Result<()> {
    // The cover is held to the tighter cover-image limit; the payload only has to
    // clear Reddit's upload ceiling, which is also what the finished image must
    // satisfy. Two different numbers, so each is quoted from its own constant.
    const COVER_LIMIT_MIB: usize = MAX_REDDIT_COVER_IMAGE_SIZE / (1024 * 1024);
    const PAYLOAD_LIMIT_MIB: usize = REDDIT_UPLOAD_SIZE_LIMIT / (1024 * 1024);

    let cover_too_large = cover_size > MAX_REDDIT_COVER_IMAGE_SIZE;
    let payload_too_large = payload_size > REDDIT_UPLOAD_SIZE_LIMIT;
    if cover_too_large && payload_too_large {
        bail!(
            "File Size Error: Cover image exceeds the {COVER_LIMIT_MIB} MiB Reddit cover image size limit, \
and payload file exceeds Reddit's {PAYLOAD_LIMIT_MIB} MiB upload size limit."
        );
    }
    if cover_too_large {
        bail!("Image File Size Error: Cover image exceeds the {COVER_LIMIT_MIB} MiB Reddit cover image size limit.");
    }
    if payload_too_large {
        bail!("Data File Size Error: Payload file exceeds Reddit's {PAYLOAD_LIMIT_MIB} MiB upload size limit.");
    }
    Ok(())
}

/// Append `chunk` to a buffer that holds secret data. When `out` must grow, its
/// contents are copied to a new allocation by hand and the old one is zeroized
/// before it is freed, so no reallocation leaves a stale copy on the heap.
fn extend_wiping(out: &mut Vec<u8>, chunk: &[u8]) -> Result<()> {
    const OVERFLOW_ERROR: &str = "Data File Size Error: Reddit compressed payload size overflow.";
    let needed = out
        .len()
        .checked_add(chunk.len())
        .ok_or_else(|| anyhow!(OVERFLOW_ERROR))?;
    if needed > out.capacity() {
        let target = needed.max(out.capacity().saturating_mul(2));
        let mut grown = Vec::new();
        grown
            .try_reserve_exact(target)
            .map_err(|_| anyhow!(OVERFLOW_ERROR))?;
        grown.extend_from_slice(out);
        out.zeroize();
        *out = grown;
    }
    out.extend_from_slice(chunk);
    Ok(())
}

fn compress_reddit_payload(
    data_file: &crate::file_utils::OpenInputFile,
    is_compressed_file: bool,
    bound: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    // `compressed` holds the secret -- for a stored payload, byte for byte.
    // Zeroizing wipes only the final allocation, so size it up front (exact for
    // stored output, an upper bound for deflated) so it never needs to
    // reallocate, and grow it through extend_wiping() so that if it ever does,
    // the buffer it leaves behind is scrubbed first.
    let mut compressed = Zeroizing::new(Vec::new());
    compressed
        .try_reserve_exact(bound)
        .map_err(|_| anyhow!("Data File Size Error: Reddit compressed payload size overflow."))?;
    zlib_deflate_file(data_file, is_compressed_file, false, |chunk| {
        extend_wiping(&mut compressed, chunk)
    })?;
    if compressed.is_empty() {
        bail!("File Size Error: File is zero bytes. Probable compression failure.");
    }
    Ok(compressed)
}

fn prepare_reddit_carrier(png_vec: &mut Vec<u8>, capacity_only: bool) -> Result<RedditPngCarrier> {
    begin_step("Preparing cover image")?;
    let source_format = read_png_format(png_vec)?;
    prepare_cover_for_reddit_carrier(png_vec)?;
    let carrier = prepare_carrier(png_vec, capacity_only)?;
    *png_vec = Vec::new();
    let carrier_format = PngFormat {
        width: carrier.width,
        height: carrier.height,
        bit_depth: 8,
        color_type: 2,
        ..PngFormat::default()
    };
    end_step(&describe_cover(
        &source_format,
        &carrier_format,
        "metadata removed",
    ))?;

    Ok(carrier)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RedditCapacityLimits {
    shortest_name_compressed: usize,
    conservative_compressed: usize,
    recommended_compressed: usize,
}

fn max_reddit_compressed_payload(carrier_capacity: usize, filename_length: usize) -> Result<usize> {
    let fits = |compressed_size| -> Result<bool> {
        Ok(
            compute_reddit_encrypted_profile_size(compressed_size, filename_length)?
                <= carrier_capacity,
        )
    };
    if !fits(0)? {
        return Ok(0);
    }

    let mut lower = 0usize;
    let mut upper = carrier_capacity;
    while lower < upper {
        let middle = lower + (upper - lower).div_ceil(2);
        if fits(middle)? {
            lower = middle;
        } else {
            upper = middle - 1;
        }
    }
    Ok(lower)
}

fn reddit_capacity_limits(carrier: &RedditPngCarrier) -> Result<RedditCapacityLimits> {
    let conservative_compressed =
        max_reddit_compressed_payload(carrier.payload_capacity, DATA_FILENAME_MAX_LENGTH)?;
    Ok(RedditCapacityLimits {
        shortest_name_compressed: max_reddit_compressed_payload(carrier.payload_capacity, 1)?,
        conservative_compressed,
        recommended_compressed: conservative_compressed.saturating_sub(BYTES_PER_KIBIBYTE),
    })
}

/// "843 bytes", or "1401 bytes (1.4KiB)" once there is a larger unit to show.
fn bytes_with_size(bytes: usize) -> String {
    if bytes < BYTES_PER_KIBIBYTE {
        format!("{bytes} byte{}", if bytes == 1 { "" } else { "s" })
    } else {
        format!("{bytes} bytes ({})", format_size_precise(bytes))
    }
}

fn describe_reddit_payload_limits(limits: RedditCapacityLimits) -> String {
    if limits.shortest_name_compressed == 0 {
        return "no payload fits this cover image.".to_string();
    }
    if limits.conservative_compressed == 0 {
        return format!(
            "{} available for stored data with a 1-byte filename, none with a 20-byte filename.",
            bytes_with_size(limits.shortest_name_compressed)
        );
    }
    if limits.recommended_compressed == 0 {
        return format!(
            "{} conservative maximum for a 20-byte filename, too small to keep the 1KiB of headroom.",
            bytes_with_size(limits.conservative_compressed)
        );
    }
    format!(
        "{} conservative maximum, {} recommended, for a 20-byte filename.",
        bytes_with_size(limits.conservative_compressed),
        bytes_with_size(limits.recommended_compressed)
    )
}

/// The payload does not fit this cover with this filename: a hard limit, so
/// report the real figures for the supplied filename rather than the generic
/// 20-byte-filename guidance that capsize prints.
fn report_reddit_capacity_failure(
    carrier: &RedditPngCarrier,
    source_data_size: usize,
    compressed_format: Option<&str>,
    stored_payload_size: usize,
    filename_size: usize,
    encrypted_profile_size: usize,
) -> Result<()> {
    const LABEL_WIDTH: usize = 57;
    let overhead_size = encrypted_profile_size - stored_payload_size;
    let max_stored_payload =
        max_reddit_compressed_payload(carrier.payload_capacity, filename_size)?;
    let bytes_over = encrypted_profile_size - carrier.payload_capacity;
    let recommended_payload = max_stored_payload.saturating_sub(BYTES_PER_KIBIBYTE);
    // The payload is always a zlib stream; say which kind, and whether
    // deflating actually reduced it.
    let storage_note = if let Some(format) = compressed_format {
        format!(
            "level-0 zlib stream of the {source_data_size}-byte file; \
             its header shows {format} data, already compressed"
        )
    } else if stored_payload_size < source_data_size {
        format!("compressed by pdvrdt from {source_data_size} bytes")
    } else {
        format!("zlib stream of the {source_data_size}-byte file; compression did not reduce it")
    };

    let mut report = format!(
        "\n{:<LABEL_WIDTH$}{stored_payload_size} bytes ({storage_note}).\n\
         {:<LABEL_WIDTH$}{overhead_size} bytes ({filename_size}-byte filename).\n\
         {:<LABEL_WIDTH$}{encrypted_profile_size} bytes.\n\
         {:<LABEL_WIDTH$}{} bytes.\n\
         {:<LABEL_WIDTH$}{max_stored_payload} bytes (~{}KiB).\n",
        "Stored payload size:",
        "Encryption and carrier overhead:",
        "Total encrypted profile size:",
        "Theoretical adaptive capacity of this cover image:",
        carrier.payload_capacity,
        "Maximum stored payload size for this filename:",
        max_stored_payload / BYTES_PER_KIBIBYTE,
    );
    if recommended_payload > 0 {
        report.push_str(&format!(
            "{:<LABEL_WIDTH$}{recommended_payload} bytes (~{}KiB, keeps 1KiB headroom).\n",
            "Recommended stored payload size:",
            recommended_payload / BYTES_PER_KIBIBYTE,
        ));
    }
    write_stdout_checked(report.as_bytes())?;
    bail!(
        "Data File Size Error: Encrypted profile of {encrypted_profile_size} bytes exceeds this cover image's capacity by {bytes_over} byte{}.\n                      Use a smaller data file or a larger cover image.",
        if bytes_over == 1 { "" } else { "s" }
    )
}

/// Room for a profile collected in memory (Mastodon and Reddit, both small).
fn reserve_profile(profile: &mut Vec<u8>, size: usize) -> Result<()> {
    profile
        .try_reserve(size)
        .map_err(|_| anyhow!("File Size Error: Unable to allocate encrypted output buffer."))
}

fn append_profile(profile: &mut Vec<u8>, piece: &[u8]) -> Result<()> {
    reserve_profile(profile, piece.len())?;
    profile.extend_from_slice(piece);
    Ok(())
}

fn conceal_reddit_data(
    keys: &mut ConcealKeys,
    png_vec: &mut Vec<u8>,
    data_file: &crate::file_utils::OpenInputFile,
    data_filename: &[u8],
) -> Result<()> {
    const LARGE_COMPRESSED_PAYLOAD: usize = 200 * 1024;

    let mut carrier = prepare_reddit_carrier(png_vec, false)?;

    begin_step("Compressing data file")?;
    let compressed_format = compressed_format_of(data_file)?;
    let is_compressed_file = compressed_format.is_some();
    let bound = zlib_payload_stream_bound(data_file.size(), is_compressed_file)?;
    let check_capacity = |stored| -> Result<usize> {
        let required = compute_reddit_encrypted_profile_size(stored, data_filename.len())?;
        if required > carrier.payload_capacity {
            end_step(&describe_compression(
                data_file.size(),
                stored,
                compressed_format,
            ))?;
            begin_step("Checking cover capacity")?;
            fail_step("does not fit.")?;
            report_reddit_capacity_failure(
                &carrier,
                data_file.size(),
                compressed_format,
                stored,
                data_filename.len(),
                required,
            )?;
        }
        Ok(required)
    };
    let compress = || compress_reddit_payload(data_file, is_compressed_file, bound);
    // Stored streams have an exact size before we read the file.
    let (compressed, encrypted_profile_size) = if is_compressed_file {
        let size = check_capacity(bound)?;
        (compress()?, size)
    } else {
        let data = compress()?;
        let size = check_capacity(data.len())?;
        (data, size)
    };
    end_step(&describe_compression(
        data_file.size(),
        compressed.len(),
        compressed_format,
    ))?;
    begin_step("Checking cover capacity")?;
    end_step(&format!(
        "{encrypted_profile_size} of {} bytes ({}).",
        carrier.payload_capacity,
        percent_text(encrypted_profile_size, carrier.payload_capacity)
    ))?;
    let limits = reddit_capacity_limits(&carrier)?;
    if limits.recommended_compressed == 0 {
        write_stdout_checked(
            b" Note: the payload fits, but this cover cannot provide 1KiB of headroom.\n",
        )?;
    } else if compressed.len() > limits.recommended_compressed {
        write_stdout_checked(
            format!(
                " Note: the stored payload ({} bytes) fits, but is above the recommended maximum of {} bytes\n \
                 for this cover image. It sits close to the carrier's capacity limit.\n",
                compressed.len(),
                limits.recommended_compressed
            )
            .as_bytes(),
        )?;
    }

    begin_step("Encrypting")?;
    let mut profile_vec = Vec::new();
    reserve_profile(&mut profile_vec, encrypted_profile_size)?;
    encrypt_prepared_data(
        keys,
        DEFAULT_PROFILE,
        &compressed,
        data_filename,
        carrier.payload_capacity,
        &mut |piece| append_profile(&mut profile_vec, piece),
    )?;
    if profile_vec.len() != encrypted_profile_size {
        bail!("Internal Error: Reddit encrypted profile size accounting mismatch.");
    }
    end_step(ENCRYPTION_RESULT)?;

    begin_step("Embedding")?;
    let wait_note = WaitNote::show(compressed.len() > LARGE_COMPRESSED_PAYLOAD)?;
    // Carrier version 4 is keyed through Argon2id and ChaCha20 from the KEY: checking the
    // known carrier header must cost a memory-hard derivation per candidate KEY.
    let carrier_key = keys.take_carrier_key()?;
    let embedded_png = embed_reddit_png_payload(&mut carrier, &carrier_key, &profile_vec)?;
    drop(carrier_key);
    wait_note.finish(REDDIT_EMBED_RESULT)?;

    let output_size = embedded_png.len();
    validate_size_limit(output_size, PlatformOption::Reddit, "Final output PNG")?;
    let report = OutputReport {
        // Embedded above, in memory.
        embed_result: String::new(),
        write_result: format!(
            "{} ({} of Reddit's {} MiB upload size limit).",
            format_size_precise(output_size),
            percent_text(output_size, REDDIT_UPLOAD_SIZE_LIMIT),
            REDDIT_UPLOAD_SIZE_LIMIT / (1024 * 1024)
        ),
        platforms: get_reddit_compatible_platforms(output_size, carrier.width, carrier.height),
    };
    write_output_file(output_size, keys.recovery_key(), &report, |file| {
        write_all_or_throw(file, &embedded_png)
    })
}

pub fn display_reddit_capacity(png_vec: &mut Vec<u8>, image_file_path: &Path) -> Result<()> {
    let minimum_single_frame_overhead = compute_reddit_encrypted_profile_size(1, 1)? - 1;
    let maximum_single_frame_overhead =
        compute_reddit_encrypted_profile_size(1, DATA_FILENAME_MAX_LENGTH)? - 1;

    let image_name = image_file_path
        .file_name()
        .map_or_else(String::new, |name| printable_filename(name.as_bytes()));
    write_stdout_checked(
        format!(
            "\nCover image: {image_name} ({}).\n\
             Capacity check for conceal -r (Reddit) mode only.\n\n",
            format_size(png_vec.len())
        )
        .as_bytes(),
    )?;

    let carrier = prepare_reddit_carrier(png_vec, true)?;

    begin_step("Measuring carrier capacity")?;
    end_step(&format!(
        "{}, adaptive (1,15,4) matrix embedding.",
        bytes_with_size(carrier.payload_capacity)
    ))?;

    begin_step("Calculating payload limits")?;
    end_step(&describe_reddit_payload_limits(reddit_capacity_limits(
        &carrier,
    )?))?;

    let report = format!(
        "\nImportant:\n\n\
         This is total encrypted carrier-envelope capacity, not a raw secret-file limit.\n\n\
         PDVRDT compresses the input first. A file whose header shows an already-compressed format\n\
         (ZIP, gzip, JPEG, PNG, MP4, etc.) is stored in a level-0 zlib stream; compression may\n\
         shrink or slightly expand other inputs.\n\n\
         For a payload contained in one encryption frame, filename, encryption and recovery metadata\n\
         consume {minimum_single_frame_overhead} to {maximum_single_frame_overhead} bytes; larger payloads add framing overhead.\n\n\
         Do not target the theoretical exact limit. When capacity permits, keep the stored payload at least\n\
         1KiB below the conservative maximum shown above. The final conceal -r size check is authoritative.\n\
         The final embedded PNG size can differ from the cover image and must remain within 20MiB.\n\n"
    );
    write_stdout_checked(report.as_bytes())
}

pub fn conceal_data(
    png_vec: &mut Vec<u8>,
    option: PlatformOption,
    image_file_path: &Path,
    data_file_path: &Path,
) -> Result<()> {
    let is_mastodon = option == PlatformOption::Mastodon;
    let is_reddit = option == PlatformOption::Reddit;

    let data_file = open_input_file(data_file_path, FileTypeCheck::DataFile)?;
    if is_reddit {
        validate_reddit_preliminary_limits(png_vec.len(), data_file.size())?;
    }

    let data_filename_os = data_file_path
        .file_name()
        .ok_or_else(|| anyhow!("Data File Error: Missing filename."))?;
    let data_filename = data_filename_os.as_bytes();
    validate_data_filename(data_filename)?;

    print_conceal_header(
        image_file_path,
        png_vec.len(),
        data_filename,
        data_file.size(),
    )?;

    // Owns the KEY until the output is written or any step fails.
    let mut keys = ConcealKeys::start(is_reddit);

    if is_reddit {
        return conceal_reddit_data(&mut keys, png_vec, &data_file, data_filename);
    }

    begin_step("Preparing cover image")?;
    let source_format = read_png_format(png_vec)?;
    let has_bad_dims = optimize_image_for_mode(png_vec, is_mastodon)?.has_bad_dims;
    end_step(&describe_cover(
        &source_format,
        &read_png_format(png_vec)?,
        if is_mastodon {
            "color metadata kept (iCCP/sRGB removed), other metadata removed"
        } else {
            "color metadata kept, other metadata removed"
        },
    ))?;

    let compressed_format = compressed_format_of(&data_file)?;
    let is_compressed = compressed_format.is_some();

    // Fail before spending compression + encryption on a payload that provably cannot
    // fit. Sound only for already-compressed inputs: those are *stored*, not
    // deflated (see payload_deflate_level in compression.rs), so the profile is
    // guaranteed to be at least as large as the input. A compressible payload may
    // still shrink under the limit, so it is checked the slow way as it streams.
    let max_profile_size = maximum_profile_size(png_vec.len(), option)?;
    if let Some(format) = compressed_format {
        if data_file.size() > max_profile_size {
            let limit = if is_mastodon {
                "the Mastodon size limit".to_string()
            } else {
                format!(
                    "the {} GiB output size limit",
                    size_limit_for_option(option).0 / (1024 * 1024 * 1024)
                )
            };
            bail!(
                "File Size Error: \"{}\" is {} bytes and its header shows {format} data, which is \
                 already compressed, so it cannot be reduced to fit {limit}.",
                printable_filename(data_filename_os.as_bytes()),
                data_file.size()
            );
        }
    }

    if !is_mastodon {
        return conceal_default_streamed(
            &mut keys,
            png_vec,
            &data_file,
            data_filename,
            compressed_format,
            max_profile_size,
            has_bad_dims,
        );
    }

    // Mastodon's profile is at most 16 MiB and is wrapped in a zlib stream that
    // needs its final length, so it is built in memory first.
    let mut profile_vec = Vec::new();
    reserve_profile(&mut profile_vec, max_profile_size)?;
    // Compression and encryption are one streamed pass here (each compressed
    // piece is encrypted as it is produced), reported as their two steps.
    begin_step("Compressing data file")?;
    let wait_note = WaitNote::show(data_file.size() > LARGE_FILE_SIZE)?;
    let stored_size = encrypt_compressed_file(
        &mut keys,
        MASTODON_PROFILE,
        true,
        &data_file,
        data_filename,
        is_compressed,
        max_profile_size,
        &mut |piece| append_profile(&mut profile_vec, piece),
    )?;
    wait_note.finish(&describe_compression(
        data_file.size(),
        stored_size,
        compressed_format,
    ))?;
    begin_step("Encrypting")?;
    end_step(ENCRYPTION_RESULT)?;

    const TWITTER_ICCP_MAX_CHUNK_SIZE: usize = 10 * 1024;
    const TYPE_ICCP: &[u8; 4] = b"iCCP";

    if MASTODON_ICCP_INSERT_INDEX > png_vec.len() {
        bail!("Image File Error: Invalid PNG insertion point for iCCP chunk.");
    }
    // The ICC header's first field is the profile's total size. Decoders such
    // as libpng read exactly that many bytes and reject or truncate the
    // profile on a mismatch, dropping the payload with it, so it must match
    // the encrypted profile's real length. Nothing authenticates or checks
    // this field on recovery, so images written before it was set still
    // recover.
    let profile_size = u32::try_from(profile_vec.len())
        .ok()
        .filter(|_| profile_vec.len() >= 4)
        .ok_or_else(|| anyhow!("Internal Error: Invalid Mastodon ICC profile size."))?;
    profile_vec[..4].copy_from_slice(&profile_size.to_be_bytes());

    let compressed_profile = store_mastodon_profile(&profile_vec, max_profile_size)?;
    let mastodon_chunk_size =
        checked_chunk_data_size(compressed_profile.len(), PDVRDT_ICCP_PREFIX.len())? as usize;
    let output_size = checked_add_size(
        png_vec.len(),
        mastodon_chunk_size + PNG_CHUNK_OVERHEAD,
        "File Size Error: Final output size overflow.",
    )?;

    let twitter_compatible = !has_bad_dims
        && output_size <= TWITTER_SIZE_LIMIT
        && mastodon_chunk_size <= TWITTER_ICCP_MAX_CHUNK_SIZE;

    validate_size_limit(output_size, option, "Final output PNG")?;
    let report = OutputReport {
        embed_result: format!("iCCP chunk ({}).", format_size(mastodon_chunk_size)),
        write_result: format!(
            "{} ({} of Mastodon's {} MiB upload size limit).",
            format_size_precise(output_size),
            percent_text(output_size, MASTODON_SIZE_LIMIT),
            MASTODON_SIZE_LIMIT / (1024 * 1024)
        ),
        platforms: get_mastodon_compatible_platforms(
            fits_mastodon(output_size, source_format.width, source_format.height),
            twitter_compatible,
        ),
    };

    write_output_file(output_size, keys.recovery_key(), &report, |file| {
        write_all_or_throw(file, &png_vec[..MASTODON_ICCP_INSERT_INDEX])?;
        let mut iccp = ChunkWriter::new(file, MASTODON_ICCP_INSERT_INDEX as u64, TYPE_ICCP)?;
        iccp.write(file, PDVRDT_ICCP_PREFIX)?;
        iccp.write(file, &compressed_profile)?;
        if iccp.finish(file)? as usize != mastodon_chunk_size {
            bail!("PNG Error: iCCP chunk size accounting mismatch.");
        }
        write_all_or_throw(file, &png_vec[MASTODON_ICCP_INSERT_INDEX..])?;
        Ok(())
    })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reddit_output_is_also_mastodon_compatible_within_its_limits() {
        const MIB: usize = 1024 * 1024;
        let both = vec!["Reddit and Mastodon.".to_string()];
        let reddit_only =
            vec!["Reddit. (Only share this \"file-embedded\" PNG image on Reddit).".to_string()];
        assert_eq!(get_reddit_compatible_platforms(16 * MIB, 3840, 2160), both);
        assert_eq!(get_reddit_compatible_platforms(1000, 2160, 3840), both);
        assert_eq!(
            get_reddit_compatible_platforms(16 * MIB + 1, 128, 128),
            reddit_only
        );
        assert_eq!(
            get_reddit_compatible_platforms(1000, 3841, 2160),
            reddit_only
        );
        assert_eq!(
            get_reddit_compatible_platforms(1000, 8192, 8192),
            reddit_only
        );
    }

    #[test]
    fn reddit_capacity_limit_includes_envelope_and_recommended_margin() {
        let conservative = max_reddit_compressed_payload(1619, DATA_FILENAME_MAX_LENGTH).unwrap();
        assert_eq!(conservative, 1422);
        assert_eq!(conservative.saturating_sub(BYTES_PER_KIBIBYTE), 398);
    }

    #[test]
    fn extend_wiping_preserves_content_across_growth() {
        let mut out = Vec::new();
        let mut expected = Vec::new();
        for i in 0..1000u32 {
            let chunk: Vec<u8> = (0..37u32).map(|j| (i * 7 + j) as u8).collect();
            extend_wiping(&mut out, &chunk).unwrap();
            expected.extend_from_slice(&chunk);
        }
        assert_eq!(out, expected);
    }

    #[test]
    fn compressed_formats_are_found_by_header_not_name() {
        for (header, name) in [
            (&b"PK\x03\x04rest"[..], "ZIP"),
            (b"\x1f\x8b\x08\x00", "gzip"),
            (b"BZh9", "bzip2"),
            (b"\x28\xb5\x2f\xfd", "Zstandard"),
            (b"\xff\xd8\xff\xe0", "JPEG"),
            (b"\x89PNG\r\n\x1a\n", "PNG"),
            (b"RIFF\0\0\0\0WEBPVP8 ", "WebP"),
            (b"\0\0\0\x20ftypisom", "MP4/ISO media"),
            (b"\x1a\x45\xdf\xa3", "Matroska/WebM"),
            (b"ID3\x04", "MP3"),
            (b"\xff\xfb\x90\x64", "MPEG audio"),
            (b"\xff\xf3\x40\xc4", "MPEG audio"),
            (b"\xff\xf1\x50\x80", "MPEG audio"),
        ] {
            assert_eq!(detect_compressed_format(header), Some(name), "{name}");
        }
        // Executables, text, a lone "BZh" and too-short headers are compressed.
        for header in [
            &b"MZ\x90\0"[..],
            b"\x7fELF",
            b"plain text",
            b"BZhx",
            b"PK",
            b"\x1f",
            b"",
            // Not MPEG audio: a UTF-16LE byte-order mark, erased flash, and
            // reserved bitrate, sample-rate and ADTS frequency values.
            b"\xff\xfeH\0i\0",
            b"\xff\xff\xff\xff",
            b"\xff\xfb\xf0\0",
            b"\xff\xfb\x9c\0",
            b"\xff\xf1\x7c\0",
            b"\xff\xfb",
        ] {
            assert_eq!(detect_compressed_format(header), None, "{header:?}");
        }
    }
}
