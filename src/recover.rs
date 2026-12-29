use crate::binary_io::get_value;
use crate::common::{require_span_range, span_has_range};
use crate::common::{FileTypeCheck, PNG_MAX_CHUNK_DATA_SIZE, PNG_SIGNATURE};
use crate::compression::{
    zlib_inflate_file_bounded, zlib_inflate_span_bounded, zlib_inflate_to_file, ZlibInflateToFile,
};
use crate::encryption::{
    decrypt_data_file_with_key, decrypt_stream_with_key, find_pdvrdt_iccp_payload,
    has_pdvrdt_profile_markers, kdf_metadata_version_at, minimum_stream_cipher_size, CipherSource,
    KdfMetadataVersion, ProfileOffsets, DEFAULT_OFFSETS, MASTODON_OFFSETS,
    MAX_MASTODON_PROFILE_BYTES, PDVRDT_ICCP_PREFIX, PDVRDT_IDAT_PREFIX, PDVRDT_SIG,
    UNSUPPORTED_FORMAT_ERROR,
};
use crate::file_utils::{
    bare_filename_problem, fsync_parent_directory_no_throw, neutralize_unsafe_code_points,
    open_input_file, pread_exact, printable_filename, read_opened_file, OpenInputFile, OutputFile,
};
use crate::image::decode_input_bound;
use crate::key_codec::RecoveryKey;
use crate::key_input::get_recovery_key;
use crate::reddit_steg::{decode_reddit_recovery_carrier_checked, extract_reddit_png_payload};
use crate::step_output::{
    begin_step, end_step, fail_step, format_size, format_size_precise, print_line, WaitNote,
};
use anyhow::{anyhow, bail, Context, Result};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroize;
use zeroize::Zeroizing;

/// A Mastodon payload, inflated, and the data length of the chunk that carries
/// it, for the step output.
#[derive(Debug)]
struct MastodonProfile {
    profile: Vec<u8>,
    chunk_size: usize,
}

fn single_filename_component(path: &Path) -> Option<&OsStr> {
    let mut components = path.components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(name)), None) => Some(name),
        _ => None,
    }
}

fn path_entry_exists(path: &Path) -> Result<bool> {
    // A dangling or looping symlink still occupies this name. Inspect the
    // directory entry without following it; publication remains no-replace.
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).context("Write File Error: Failed to check output path"),
    }
}

/// Linux NAME_MAX: the longest single path component the kernel accepts.
const MAX_FILENAME_BYTES: usize = 255;

/// The embedded filename, validated as a bare, safe name in the current
/// directory. C1 controls and bidi-formatting characters are replaced rather
/// than refused, so a payload from an older or foreign release is still
/// recoverable.
fn validated_recovery_name(decrypted_filename: OsString) -> Result<PathBuf> {
    let raw = Zeroizing::new(decrypted_filename.into_vec());
    if raw.is_empty() {
        bail!("File Recovery Error: Recovered filename is unsafe.");
    }

    let neutralized = neutralize_unsafe_code_points(&raw);
    if bare_filename_problem(&neutralized).is_some() {
        bail!("File Recovery Error: Recovered filename is unsafe.");
    }
    let parsed = PathBuf::from(OsString::from_vec(neutralized));
    let filename_component = single_filename_component(&parsed)
        .ok_or_else(|| anyhow!("File Recovery Error: Recovered filename is unsafe."))?;
    Ok(PathBuf::from(filename_component))
}

/// `base` with "_<index>" inserted before its extension, shortened where needed
/// to stay within NAME_MAX. The encryption layer allows 255-byte names, so
/// appending the suffix untrimmed could produce a name the kernel refuses. The
/// stem is cut on a UTF-8 sequence boundary; a pathologically long extension is
/// dropped, including when it leaves no room for the fallback stem.
fn numbered_recovery_name(base: &Path, index: usize) -> PathBuf {
    const FALLBACK_STEM: &[u8] = b"recovered";
    let mut stem = base
        .file_stem()
        .map(|s| s.as_bytes().to_vec())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| FALLBACK_STEM.to_vec());
    let mut ext = base
        .extension()
        .map(|e| {
            let mut with_dot = b".".to_vec();
            with_dot.extend_from_slice(e.as_bytes());
            with_dot
        })
        .unwrap_or_default();
    let suffix = format!("_{index}").into_bytes();

    if ext.len() + suffix.len() >= MAX_FILENAME_BYTES {
        ext.clear();
    }
    let max_stem = MAX_FILENAME_BYTES - ext.len() - suffix.len();
    if stem.len() > max_stem {
        let mut cut = max_stem;
        while cut > 0 && stem[cut] & 0xC0 == 0x80 {
            cut -= 1;
        }
        stem.truncate(cut);
    }
    if stem.is_empty() {
        // The suffix is at most "_10000", so without the extension the
        // fallback always fits.
        if FALLBACK_STEM.len() > max_stem {
            ext.clear();
        }
        stem = FALLBACK_STEM.to_vec();
    }

    let mut name = stem;
    name.extend_from_slice(&suffix);
    name.extend_from_slice(&ext);
    PathBuf::from(OsString::from_vec(name))
}

/// First free name for `base`: itself, then base_1, base_2, ...
fn find_available_recovery_path(base: &Path) -> Result<PathBuf> {
    if !path_entry_exists(base)? {
        return Ok(base.to_path_buf());
    }
    for i in 1..=10000usize {
        let next = numbered_recovery_name(base, i);
        if !path_entry_exists(&next)? {
            return Ok(next);
        }
    }
    bail!("Write File Error: Unable to create a unique output filename.");
}

/// Give the finished output its name: `base_name` or the first free numbered
/// variant. Losing the race for a name is retried with the next free one rather
/// than thrown away after a full decrypt and inflate.
fn publish_recovered_output(output_file: &mut OutputFile, base_name: &Path) -> Result<PathBuf> {
    const MAX_COMMIT_ATTEMPTS: usize = 16;
    // Flush the payload before publishing the name, so a crash cannot leave the
    // final filename pointing at a truncated or empty file.
    output_file
        .file_mut()?
        .sync_all()
        .context("Write File Error: Failed to finalize output file.")?;

    for _ in 0..MAX_COMMIT_ATTEMPTS {
        let output_path = find_available_recovery_path(base_name)?;
        if !output_file.publish(&output_path)? {
            continue;
        }
        if let Err(err) = output_file.close() {
            let _ = fs::remove_file(&output_path);
            return Err(err);
        }
        fsync_parent_directory_no_throw(&output_path);
        return Ok(output_path);
    }
    bail!("Write File Error: Unable to create a unique output filename.");
}

/// The payload fingerprint plus enough ciphertext to actually decrypt. Conceal's
/// stripping predicate deliberately omits the length half; see
/// has_pdvrdt_profile_markers().
fn is_recoverable_profile(profile: &[u8], offsets: &ProfileOffsets) -> bool {
    has_pdvrdt_profile_markers(profile, offsets)
        && span_has_range(
            profile,
            offsets.encrypted_file,
            minimum_stream_cipher_size(),
        )
}

#[derive(Default)]
struct PayloadDiscovery {
    streamed: Option<StreamedProfile>,
    mastodon: Option<MastodonProfile>,
    seen_iccp: bool,
}

impl PayloadDiscovery {
    fn check_header(&mut self, kind: &[u8]) -> Result<()> {
        if kind == TYPE_IHDR {
            bail!("Image File Error: Corrupt PNG structure. Duplicate IHDR.");
        }
        if kind == TYPE_ICCP && std::mem::replace(&mut self.seen_iccp, true) {
            bail!("Image File Error: Corrupt PNG structure. Duplicate iCCP chunk.");
        }
        Ok(())
    }

    fn require_only_payload(&self) -> Result<()> {
        if self.streamed.is_some() || self.mastodon.is_some() {
            bail!("Image File Error: Multiple embedded payloads detected.");
        }
        Ok(())
    }

    fn inspect_iccp(&mut self, data: &[u8]) -> Result<()> {
        if let Some(profile) = try_extract_mastodon_profile_from_iccp(data) {
            self.require_only_payload()?;
            self.mastodon = Some(MastodonProfile {
                profile,
                chunk_size: data.len(),
            });
        }
        Ok(())
    }

    fn inspect_iccp_from_file(
        &mut self,
        file: &fs::File,
        data_offset: usize,
        length: usize,
    ) -> Result<()> {
        if let Some(profile) = try_extract_mastodon_profile_from_iccp_file(file, data_offset, length)? {
            self.require_only_payload()?;
            self.mastodon = Some(MastodonProfile {
                profile,
                chunk_size: length,
            });
        }
        Ok(())
    }

    // The streamed scan reads just the prefix and profile markers.
    fn inspect_idat(&mut self, head: &[u8], offset: usize, length: usize) -> Result<bool> {
        let prefix = PDVRDT_IDAT_PREFIX.len();
        if length < prefix + DEFAULT_OFFSETS.encrypted_file + minimum_stream_cipher_size()
            || !head
                .strip_prefix(PDVRDT_IDAT_PREFIX)
                .is_some_and(|profile| has_pdvrdt_profile_markers(profile, &DEFAULT_OFFSETS))
        {
            return Ok(false);
        }
        self.require_only_payload()?;
        self.streamed = Some(StreamedProfile {
            chunk_offset: offset,
            chunk_length: length,
            profile_offset: offset + 8 + prefix,
            profile_length: length - prefix,
        });
        Ok(true)
    }
}

fn try_extract_mastodon_profile_from_iccp(iccp_data: &[u8]) -> Option<Vec<u8>> {
    // The cheap prefix-only identification is shared with conceal's stripping path.
    // A matching candidate is then inflated fully under the 64 MiB recovery ceiling.
    let compressed_profile = find_pdvrdt_iccp_payload(iccp_data)?;
    zlib_inflate_span_bounded(compressed_profile, MAX_MASTODON_PROFILE_BYTES)
        .ok()
        .filter(|profile| is_recoverable_profile(profile, &MASTODON_OFFSETS))
}

fn try_extract_mastodon_profile_from_iccp_file(
    file: &fs::File,
    data_offset: usize,
    length: usize,
) -> Result<Option<Vec<u8>>> {
    let profile_prefix_size = MASTODON_OFFSETS.pdv_signature + PDVRDT_SIG.len();
    if length <= PDVRDT_ICCP_PREFIX.len() {
        return Ok(None);
    }
    let mut prefix = [0u8; 5];
    pread_exact(file, &mut prefix, data_offset)?;
    if &prefix != PDVRDT_ICCP_PREFIX {
        return Ok(None);
    }
    let profile = zlib_inflate_file_bounded(
        file,
        data_offset + PDVRDT_ICCP_PREFIX.len(),
        length - PDVRDT_ICCP_PREFIX.len(),
        MAX_MASTODON_PROFILE_BYTES,
        profile_prefix_size,
        |head| has_pdvrdt_profile_markers(head, &MASTODON_OFFSETS),
    )?;
    Ok(profile.filter(|profile| is_recoverable_profile(profile, &MASTODON_OFFSETS)))
}

/// The Mastodon payload of an image that `scan_for_streamed_profile` declined,
/// or `None` if it has none.
fn locate_mastodon_profile(png_vec: &mut Vec<u8>) -> Result<Option<MastodonProfile>> {
    if !png_vec.starts_with(PNG_SIGNATURE) {
        bail!("Image File Error: This is not a pdvrdt image.");
    }

    let mut found = PayloadDiscovery::default();
    let mut has_iend = false;
    let mut has_ihdr = false;
    let mut end_offset = 0usize;

    let mut pos = PNG_SIGNATURE.len();
    while pos < png_vec.len() {
        require_span_range(
            png_vec,
            pos,
            8,
            "Image File Error: Corrupt PNG chunk header.",
        )?;

        let chunk_len = get_value(png_vec, pos, 4)?;
        let type_index = pos + 4;
        let data_index = type_index + 4;
        if chunk_len > PNG_MAX_CHUNK_DATA_SIZE
            || chunk_len > png_vec.len().saturating_sub(data_index)
            || 4 > png_vec.len().saturating_sub(data_index + chunk_len)
        {
            bail!("Image File Error: Corrupt PNG chunk length.");
        }

        let crc_index = data_index + chunk_len;
        require_span_range(
            png_vec,
            data_index,
            chunk_len,
            "Image File Error: Corrupt PNG chunk length.",
        )?;
        require_span_range(
            png_vec,
            crc_index,
            4,
            "Image File Error: Corrupt PNG chunk CRC.",
        )?;

        let stored_crc = get_value(png_vec, crc_index, 4)? as u32;
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&png_vec[type_index..type_index + 4 + chunk_len]);
        let computed_crc = hasher.finalize();
        if stored_crc != computed_crc {
            bail!("Image File Error: Corrupt PNG chunk CRC.");
        }

        let chunk_type = &png_vec[type_index..type_index + 4];
        let chunk_data = &png_vec[data_index..data_index + chunk_len];

        if !has_ihdr {
            if chunk_type != &TYPE_IHDR[..] || chunk_len != 13 {
                bail!("Image File Error: Corrupt PNG structure. Missing IHDR.");
            }
            has_ihdr = true;
        } else {
            found.check_header(chunk_type)?;
        }
        if chunk_type == &TYPE_IEND[..] && chunk_len != 0 {
            bail!("Image File Error: Corrupt PNG structure. Invalid IEND.");
        }

        if chunk_type == TYPE_ICCP {
            found.inspect_iccp(chunk_data)?;
        } else if chunk_type == TYPE_IDAT {
            found.inspect_idat(chunk_data, pos, chunk_len)?;
        }

        if chunk_type == &TYPE_IEND[..] {
            has_iend = true;
            end_offset = crc_index + 4;
            break;
        }

        pos = crc_index + 4;
    }

    if !has_iend {
        bail!("Image File Error: Corrupt PNG structure. Missing IEND.");
    }
    // The scan accepts every sound image with one default-mode payload, so it can
    // only have failed to read this one.
    if found.streamed.is_some() {
        bail!("File Recovery Error: Unable to read the image's default-mode payload.");
    }
    // Drop anything past IEND rather than refusing the image, matching conceal:
    // compact_chunks_after_ihdr truncates a cover there without comment. Those
    // bytes are not part of the image and not part of the payload -- the chunk
    // carrying it sits before IEND and its CRC has already been checked -- so
    // failing on them only made an otherwise intact file unrecoverable. The
    // Reddit carrier below reads pixels, which the same reasoning covers.
    if end_offset != png_vec.len() {
        png_vec.truncate(end_offset);
    }

    Ok(found.mastodon)
}

// ------------------------------- step output -------------------------------
//
// Recover reports its steps as conceal does: Locating hidden data, the KEY,
// Deriving key, Decrypting, Decompressing, Writing output file.

const KEY_DERIVATION_RESULT: &str = "Argon2id from the 128-bit recovery KEY.";
const DECRYPTION_RESULT: &str = "XChaCha20-Poly1305, authenticated.";
const REDDIT_CARRIER_RESULT: &str =
    "Reddit mode, adaptive (1,15,4) matrix embedding in the least significant bits of keyed RGB samples.";
const WRONG_KEY_ERROR: &str = "File Recovery Error: Invalid recovery KEY or file is corrupt.";

/// Payloads above this size get the wait note on the Decrypting step.
const LARGE_PAYLOAD_SIZE: usize = 300 * 1024 * 1024;

/// Conceal stores an already-compressed file instead of deflating it, and only
/// that stored stream starts with this zlib header (FLEVEL 0); deflated
/// payloads start 78 9C. A stored payload was never compressed, so it gets no
/// Decompressing step, as in jdvrif.
fn is_stored_zlib_stream(payload: &[u8]) -> bool {
    payload.starts_with(&crate::compression::ZLIB_STORED_HEADER)
}

fn decompression_result(compressed_size: usize, output_size: usize) -> String {
    format!(
        "{} -> {}.",
        format_size_precise(compressed_size),
        format_size_precise(output_size)
    )
}

/// The KEY, then the blank line before the next step.
fn take_recovery_key(recovery_key: &mut RecoveryKey) -> Result<()> {
    get_recovery_key(recovery_key)?;
    print_line("")
}

/// The two steps around one decrypt call: Deriving key until the Argon2id run
/// ends (`key_derived`), then Decrypting until the caller reports the outcome.
struct DecryptSteps {
    large_payload: bool,
    wait: Option<WaitNote>,
}

impl DecryptSteps {
    fn begin(large_payload: bool) -> Result<Self> {
        begin_step("Deriving key")?;
        Ok(Self {
            large_payload,
            wait: None,
        })
    }

    fn key_derived(&mut self) -> Result<()> {
        end_step(KEY_DERIVATION_RESULT)?;
        begin_step("Decrypting")?;
        self.wait = Some(WaitNote::show(self.large_payload)?);
        Ok(())
    }

    fn succeeded(mut self) -> Result<()> {
        match self.wait.take() {
            Some(wait) => wait.finish(DECRYPTION_RESULT),
            None => end_step(DECRYPTION_RESULT),
        }
    }

    /// Ends the step as failed; returns the error to report.
    fn failed(mut self, result: &str, error: &str) -> anyhow::Error {
        let cleared = match self.wait.as_mut() {
            Some(wait) => wait.clear(),
            None => Ok(()),
        };
        match cleared.and_then(|()| fail_step(result)) {
            Ok(()) => anyhow!("{error}"),
            Err(err) => err,
        }
    }
}

/// Writing output file: give the flushed output its name, then report it.
fn finish_recovery(
    output_file: &mut OutputFile,
    base_name: &Path,
    recovered_size: usize,
) -> Result<()> {
    begin_step("Writing output file")?;
    let output_path = publish_recovered_output(output_file, base_name)?;
    // The name came from the image, so escape anything a terminal might act
    // on.
    end_step(&format!(
        "{} ({}).",
        printable_filename(output_path.as_os_str().as_bytes()),
        format_size_precise(recovered_size)
    ))?;
    print_line("\nComplete! Please check your file.\n")
}

/// Decompressing (unless the payload was stored) and Writing output file for a
/// payload decrypted in memory.
fn write_recovered_payload(compressed_payload: &[u8], base_name: &Path) -> Result<()> {
    // Unnamed until published, so an interrupted inflate leaves no partial
    // plaintext behind (see OutputFile).
    let mut output_file = OutputFile::create_in_current_directory()?;
    let stored = is_stored_zlib_stream(compressed_payload);
    if !stored {
        begin_step("Decompressing")?;
    }
    let recovered_size = zlib_inflate_to_file(compressed_payload, output_file.file_mut()?)?;
    if !stored {
        end_step(&decompression_result(
            compressed_payload.len(),
            recovered_size,
        ))?;
    }
    finish_recovery(&mut output_file, base_name, recovered_size)
}

// ------------------------ streamed default-mode recovery ------------------------
//
// As in the C++ build: a default-mode image can hold a 2 GiB payload in one
// IDAT chunk, so it is located by walking the chunk headers in the file and
// then read once, frame by frame -- each frame authenticated, decrypted and
// inflated straight into the unnamed output, which is only named once the
// stream has authenticated, the inflate has ended cleanly and the chunk CRC
// has matched. A validated Mastodon profile is retained for decryption.
// Other cases go through the size-limited whole-file path.

struct StreamedProfile {
    chunk_offset: usize,
    chunk_length: usize,
    profile_offset: usize,
    profile_length: usize,
}

/// A Mastodon payload's chunk is never larger: the whole image is limited to
/// this.
const MAX_MASTODON_CHUNK_BYTES: usize = 16 * 1024 * 1024;
const SCAN_RETAIN_MAX_BYTES: usize = 32 * 1024 * 1024;
const STREAM_READ_BYTES: usize = 4 * 1024 * 1024;
const TYPE_IHDR: &[u8; 4] = b"IHDR";
const TYPE_IDAT: &[u8; 4] = b"IDAT";
const TYPE_ICCP: &[u8; 4] = b"iCCP";
const TYPE_IEND: &[u8; 4] = b"IEND";

#[derive(Default)]
struct ScanOutcome {
    streamed: Option<StreamedProfile>,
    mastodon: Option<MastodonProfile>,
    retained_png: Vec<u8>,
    chunks_validated: bool,
}

/// Scan a PNG's chunk sequence from `input`, validating every non-payload
/// chunk's CRC. For files within `SCAN_RETAIN_MAX_BYTES` with no metadata
/// payload, retains the already-read validated bytes so Reddit recovery avoids
/// a duplicate file read and 3 redundant CRC passes.
fn scan_for_streamed_profile(input: &OpenInputFile) -> Result<ScanOutcome> {
    let mut outcome = ScanOutcome::default();
    let file = input.file();
    let size = input.size();
    let mut head = [0u8; 8 + 25];
    if size < head.len() {
        return Ok(outcome);
    }
    pread_exact(file, &mut head, 0)?;
    if &head[..8] != PNG_SIGNATURE
        || &head[12..16] != TYPE_IHDR
        || u32::from_be_bytes(head[8..12].try_into()?) != 13
        || crc32fast::hash(&head[12..29]) != u32::from_be_bytes(head[29..33].try_into()?)
    {
        return Ok(outcome);
    }

    let mut retain = size <= SCAN_RETAIN_MAX_BYTES;
    let mut retained = if retain {
        let mut buf = Vec::with_capacity(size);
        buf.extend_from_slice(&head);
        buf
    } else {
        Vec::new()
    };

    let mut found = PayloadDiscovery::default();
    let mut block = Vec::new();
    let mut pos = head.len();
    let mut profile_head = vec![0u8; PDVRDT_IDAT_PREFIX.len() + DEFAULT_OFFSETS.encrypted_file];
    loop {
        if size - pos < 12 {
            return Ok(outcome);
        }
        let mut header = [0u8; 8];
        pread_exact(file, &mut header, pos)?;
        let length = u32::from_be_bytes(header[..4].try_into()?) as usize;
        let kind: [u8; 4] = header[4..].try_into()?;
        if length > PNG_MAX_CHUNK_DATA_SIZE || length > size - pos - 12 {
            return Ok(outcome);
        }
        let mut stored_crc = [0u8; 4];
        pread_exact(file, &mut stored_crc, pos + 8 + length)?;

        if &kind == TYPE_IDAT && length >= profile_head.len() + minimum_stream_cipher_size() {
            pread_exact(file, &mut profile_head, pos + 8)?;
            if found.inspect_idat(&profile_head, pos, length)? {
                if retain {
                    retain = false;
                    retained = Vec::new();
                }
                // The payload CRC is checked during streamed recovery.
                pos += 12 + length;
                continue;
            }
        }

        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&kind);
        if &kind == TYPE_ICCP && length <= MAX_MASTODON_CHUNK_BYTES {
            let mut data = vec![0u8; length];
            pread_exact(file, &mut data, pos + 8)?;
            hasher.update(&data);
            if hasher.finalize() != u32::from_be_bytes(stored_crc) {
                return Ok(outcome);
            }
            found.check_header(&kind)?;
            found.inspect_iccp(&data)?;
            if found.mastodon.is_some() {
                if retain {
                    retain = false;
                    retained = Vec::new();
                }
            } else if retain {
                retained.extend_from_slice(&header);
                retained.extend_from_slice(&data);
                retained.extend_from_slice(&stored_crc);
            }
        } else if retain {
            let chunk_start = retained.len();
            retained.resize(chunk_start + 12 + length, 0);
            retained[chunk_start..chunk_start + 8].copy_from_slice(&header);
            if length > 0 {
                let data_slice = &mut retained[chunk_start + 8..chunk_start + 8 + length];
                pread_exact(file, data_slice, pos + 8)?;
                hasher.update(data_slice);
            }
            retained[chunk_start + 8 + length..chunk_start + 12 + length]
                .copy_from_slice(&stored_crc);
            if hasher.finalize() != u32::from_be_bytes(stored_crc) {
                return Ok(outcome);
            }
            found.check_header(&kind)?;
            if &kind == TYPE_ICCP {
                found.inspect_iccp(&retained[chunk_start + 8..chunk_start + 8 + length])?;
                if found.mastodon.is_some() {
                    retain = false;
                    retained = Vec::new();
                }
            }
        } else {
            if block.len() < length.min(STREAM_READ_BYTES) {
                block.resize(length.min(STREAM_READ_BYTES), 0);
            }
            let mut at = 0;
            while at < length {
                let take = (length - at).min(block.len());
                pread_exact(file, &mut block[..take], pos + 8 + at)?;
                hasher.update(&block[..take]);
                at += take;
            }
            if hasher.finalize() != u32::from_be_bytes(stored_crc) {
                return Ok(outcome);
            }
            found.check_header(&kind)?;
            if &kind == TYPE_ICCP {
                found.inspect_iccp_from_file(file, pos + 8, length)?;
            }
        }
        if &kind == TYPE_IEND {
            if length != 0 {
                return Ok(outcome);
            }
            outcome.streamed = found.streamed;
            outcome.mastodon = found.mastodon;
            outcome.chunks_validated = true;
            if retain && outcome.streamed.is_none() && outcome.mastodon.is_none() {
                outcome.retained_png = retained;
            }
            return Ok(outcome);
        }
        pos += 12 + length;
    }
}

/// Buffered ciphertext reader folding every byte read into the chunk CRC.
/// Sized to 2 MiB + 4 KiB so two full 1 MiB secretstream frames fit per
/// `pread_exact` call with zero frame copies and ~4 KiB tail shift per refill.
struct CiphertextReader<'a> {
    file: &'a fs::File,
    start_offset: usize,
    total_length: usize,
    next: usize,
    left_in_file: usize,
    buffer: Vec<u8>,
    filled: usize,
    at: usize,
    initial_hasher: crc32fast::Hasher,
    hasher: crc32fast::Hasher,
}

impl CiphertextReader<'_> {
    const BUFFER_BYTES: usize = 2 * 1024 * 1024 + 4096;

    fn finish_crc(&self) -> u32 {
        self.hasher.clone().finalize()
    }

    fn reset(&mut self) {
        self.next = self.start_offset;
        self.left_in_file = self.total_length;
        self.filled = 0;
        self.at = 0;
        self.hasher = self.initial_hasher.clone();
    }
}

impl CipherSource for CiphertextReader<'_> {
    fn next(&mut self, count: usize) -> Result<&[u8]> {
        if count > self.buffer.len() {
            bail!("File Recovery Error: Embedded profile is corrupt.");
        }
        if self.filled - self.at < count {
            let keep = self.filled - self.at;
            if keep > 0 && self.at > 0 {
                self.buffer.copy_within(self.at..self.filled, 0);
            }
            self.at = 0;
            self.filled = keep;
            let need = count - keep;
            if need > self.left_in_file {
                bail!("File Recovery Error: Embedded profile is corrupt.");
            }
            let take = self.left_in_file.min(self.buffer.len() - keep);
            pread_exact(self.file, &mut self.buffer[keep..keep + take], self.next)?;
            self.hasher.update(&self.buffer[keep..keep + take]);
            self.next += take;
            self.left_in_file -= take;
            self.filled += take;
        }
        let start = self.at;
        self.at += count;
        Ok(&self.buffer[start..self.at])
    }
}

fn recover_streamed_profile(input: &OpenInputFile, found: &StreamedProfile) -> Result<()> {
    let file = input.file();
    let mut head = vec![0u8; DEFAULT_OFFSETS.encrypted_file];
    pread_exact(file, &mut head, found.profile_offset)?;
    if kdf_metadata_version_at(&head, DEFAULT_OFFSETS.kdf_metadata) != KdfMetadataVersion::KeyV3 {
        bail!("{UNSUPPORTED_FORMAT_ERROR}");
    }
    let mut recovery_key = RecoveryKey::default();
    take_recovery_key(&mut recovery_key)?;

    // The chunk CRC covers its type and all of its data: the prefix, the
    // profile head and the ciphertext, which the reader adds as it goes.
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(TYPE_IDAT);
    hasher.update(PDVRDT_IDAT_PREFIX);
    hasher.update(&head);
    let ciphertext_length = found.profile_length - head.len();
    let start_offset = found.profile_offset + head.len();
    let mut reader = CiphertextReader {
        file,
        start_offset,
        total_length: ciphertext_length,
        next: start_offset,
        left_in_file: ciphertext_length,
        buffer: vec![0u8; ciphertext_length.min(CiphertextReader::BUFFER_BYTES)],
        filled: 0,
        at: 0,
        initial_hasher: hasher.clone(),
        hasher,
    };

    let mut stored_crc = [0u8; 4];
    pread_exact(
        file,
        &mut stored_crc,
        found.chunk_offset + 8 + found.chunk_length,
    )?;
    let expected_crc = u32::from_be_bytes(stored_crc);

    // Output file creation is deferred until Pass 1 authenticates every frame
    // through TAG_FINAL and the IDAT CRC matches, so no unverified plaintext
    // ever touches disk (nor an anonymous tmpfile).
    let mut output_file: Option<OutputFile> = None;
    let mut base_name: Option<PathBuf> = None;
    // The zlib header's two bytes, to tell a stored payload from a deflated one.
    let mut zlib_head = [0u8; crate::compression::ZLIB_STORED_HEADER.len()];
    let mut compressed_size = 0usize;
    let mut recovered_size = 0usize;
    let mut crc_mismatch = false;

    let mut steps = DecryptSteps::begin(ciphertext_length > LARGE_PAYLOAD_SIZE)?;
    let authenticated = decrypt_stream_with_key(
        &head,
        ciphertext_length,
        &recovery_key,
        &mut || steps.key_derived(),
        &mut reader,
        |reader, run_pass2| {
            if reader.finish_crc() != expected_crc {
                crc_mismatch = true;
                return Ok(true);
            }
            reader.reset();

            let mut out = OutputFile::create_in_current_directory()?;
            let mut inflater = ZlibInflateToFile::new(out.file_mut()?);
            // The plaintext starts with the filename: a length byte, then the name.
            let mut filename = Zeroizing::new(Vec::new());
            let mut filename_length: Option<usize> = None;
            let mut on_plaintext = |mut plaintext: &[u8]| -> Result<()> {
                if filename_length.is_none() && !plaintext.is_empty() {
                    let length = usize::from(plaintext[0]);
                    if length == 0 {
                        bail!("File Recovery Error: Embedded profile is corrupt.");
                    }
                    filename_length = Some(length);
                    plaintext = &plaintext[1..];
                }
                if let (None, Some(length)) = (&base_name, filename_length) {
                    let take = plaintext.len().min(length - filename.len());
                    filename.extend_from_slice(&plaintext[..take]);
                    plaintext = &plaintext[take..];
                    if filename.len() == length {
                        base_name = Some(validated_recovery_name(OsString::from_vec(
                            filename.to_vec(),
                        ))?);
                    }
                }
                if compressed_size < zlib_head.len() {
                    let take = plaintext.len().min(zlib_head.len() - compressed_size);
                    zlib_head[compressed_size..compressed_size + take]
                        .copy_from_slice(&plaintext[..take]);
                }
                compressed_size += plaintext.len();
                if !plaintext.is_empty() {
                    inflater.feed(plaintext)?;
                }
                Ok(())
            };
            if !run_pass2(reader, &mut on_plaintext)? {
                return Ok(false);
            }
            if reader.finish_crc() != expected_crc {
                crc_mismatch = true;
                return Ok(true);
            }
            if base_name.is_none() {
                return Ok(true);
            }
            recovered_size = inflater.finish()?;
            output_file = Some(out);
            Ok(true)
        },
    )?;
    if !authenticated {
        return Err(steps.failed("authentication failed.", WRONG_KEY_ERROR));
    }
    if crc_mismatch {
        return Err(steps.failed(
            "IDAT chunk CRC does not match.",
            "Image File Error: Corrupt PNG chunk CRC.",
        ));
    }
    let (Some(mut output_file), Some(base_name)) = (output_file, base_name) else {
        return Err(steps.failed(
            "embedded profile is corrupt.",
            "File Recovery Error: Embedded profile is corrupt.",
        ));
    };
    steps.succeeded()?;
    if !is_stored_zlib_stream(&zlib_head[..compressed_size.min(zlib_head.len())]) {
        begin_step("Decompressing")?;
        end_step(&decompression_result(compressed_size, recovered_size))?;
    }
    finish_recovery(&mut output_file, &base_name, recovered_size)
}

/// Recover from the image file at `image_path`. A default-mode payload is read
/// from the file frame by frame, never whole; any other image (Mastodon,
/// Reddit, or one with a broken structure) is read whole and handed to
/// `recover_data`.
pub fn recover_data_from_file(image_path: &Path) -> Result<()> {
    let input = open_input_file(image_path, FileTypeCheck::EmbeddedImage)?;
    let image_name = image_path.file_name().unwrap_or(image_path.as_os_str());
    print_line(&format!(
        "\nImage file: {} ({}).\n",
        printable_filename(image_name.as_bytes()),
        format_size(input.size())
    ))?;
    begin_step("Locating hidden data")?;
    let scan = scan_for_streamed_profile(&input)?;
    if let Some(found) = scan.streamed {
        end_step(&format!(
            "Default mode, IDAT chunk ({}).",
            format_size(found.chunk_length)
        ))?;
        return recover_streamed_profile(&input, &found);
    }
    if scan.mastodon.is_some() {
        let mut unused = Vec::new();
        return recover_data(&mut unused, scan.mastodon, true);
    }
    require_whole_image_readable(&input)?;
    if scan.chunks_validated && !scan.retained_png.is_empty() {
        let mut png_vec = scan.retained_png;
        return recover_data(&mut png_vec, None, true);
    }
    let mut png_vec = read_opened_file(&input)?;
    let mastodon = locate_mastodon_profile(&mut png_vec)?;
    recover_data(&mut png_vec, mastodon, true)
}

/// Only a Mastodon or Reddit image still needs reading at this point, and those
/// are at most 20 MiB as pdvrdt makes them. An image of any size could hold
/// neither, so rather than load up to 3 GiB to find out, anything past a generous
/// fixed size must be no larger than its pixels could account for (a Reddit
/// image may have been saved again with little or no compression).
fn require_whole_image_readable(input: &OpenInputFile) -> Result<()> {
    const ALWAYS_READABLE_BYTES: usize = 64 * 1024 * 1024;
    if input.size() <= ALWAYS_READABLE_BYTES {
        return Ok(());
    }
    let mut head = [0u8; 8 + 25];
    pread_exact(input.file(), &mut head, 0)?;
    if input.size() <= decode_input_bound(&head)? {
        return Ok(());
    }
    fail_step("no intact default-mode payload found.")?;
    bail!(
        "Image File Error: No intact default-mode payload was found, and the image is \
         too large to be a Mastodon or Reddit one."
    );
}

/// The whole-file recovery, run with the Locating hidden data step open.
fn recover_data(
    png_vec: &mut Vec<u8>,
    validated: Option<MastodonProfile>,
    crc_verified: bool,
) -> Result<()> {
    let outcome = (|| -> Result<()> {
        let mut is_mastodon = false;
        let mut recovery_key = RecoveryKey::default();
        if let Some(mastodon) = validated {
            // The payload is in a chunk, which is locatable without any secret,
            // so the KEY is only needed to decrypt -- and an image too old for
            // this build is reported before the user is asked for one.
            is_mastodon = true;
            end_step(&format!(
                "Mastodon mode, iCCP chunk ({}).",
                format_size(mastodon.chunk_size)
            ))?;
            *png_vec = mastodon.profile;
            if kdf_metadata_version_at(png_vec, MASTODON_OFFSETS.kdf_metadata)
                != KdfMetadataVersion::KeyV3
            {
                bail!("{UNSUPPORTED_FORMAT_ERROR}");
            }
            take_recovery_key(&mut recovery_key)?;
        } else {
            // No metadata payload, so the only place left is a Reddit pixel
            // carrier. Decoding needs no secret: an image that cannot be one, or
            // will not decode at all, is rejected before the user is asked for a
            // KEY. Past this point a missing carrier and a wrong KEY share one
            // message; recognized corruption propagates as an error.
            let Some(carrier) = decode_reddit_recovery_carrier_checked(png_vec, crc_verified)?
            else {
                fail_step("no hidden data found.")?;
                bail!("Image File Error: This is not a pdvrdt image.");
            };
            end_step("No IDAT or iCCP payload; the KEY is needed to check the pixels.")?;
            *png_vec = Vec::new(); // the pixels now live in the carrier
            take_recovery_key(&mut recovery_key)?;

            begin_step("Locating pixel carrier")?;
            match extract_reddit_png_payload(&carrier, &recovery_key)? {
                Some(profile) => *png_vec = profile,
                None => {
                    fail_step("no hidden data found for this KEY.")?;
                    bail!(
                        "File Recovery Error: Invalid recovery KEY, or this is not a pdvrdt image."
                    )
                }
            }
            end_step(REDDIT_CARRIER_RESULT)?;
        }

        let mut steps = DecryptSteps::begin(false)?; // Mastodon and Reddit payloads are small
        let result = decrypt_data_file_with_key(png_vec, &recovery_key, is_mastodon, &mut || {
            steps.key_derived()
        })?;
        let Some(decrypted_filename) = result else {
            return Err(steps.failed("authentication failed.", WRONG_KEY_ERROR));
        };
        steps.succeeded()?;

        let base_name = validated_recovery_name(decrypted_filename)?;
        write_recovered_payload(png_vec, &base_name)
    })();

    // After decryption this allocation contains the plaintext filename prefix
    // and compressed payload. Scrub it on every success and error path.
    png_vec.zeroize();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{
        KDF_ALG_ARGON2ID13, KDF_ALG_OFFSET, KDF_SENTINEL, KDF_SENTINEL_OFFSET, PDVRDT_SIG,
    };

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut chunk = Vec::with_capacity(data.len() + 12);
        chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
        chunk.extend_from_slice(kind);
        chunk.extend_from_slice(data);
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(kind);
        hasher.update(data);
        chunk.extend_from_slice(&hasher.finalize().to_be_bytes());
        chunk
    }

    fn ihdr_chunk() -> Vec<u8> {
        png_chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0])
    }

    fn default_payload_chunk() -> Vec<u8> {
        let min_ciphertext = minimum_stream_cipher_size();
        let mut profile = vec![0u8; DEFAULT_OFFSETS.encrypted_file + min_ciphertext];
        let kdf = DEFAULT_OFFSETS.kdf_metadata;
        profile[kdf..kdf + 4].copy_from_slice(b"KDF2");
        profile[kdf + KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
        profile[kdf + KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
        let sig = DEFAULT_OFFSETS.pdv_signature;
        profile[sig..sig + PDVRDT_SIG.len()].copy_from_slice(PDVRDT_SIG);
        let mut data = b"\x78\x5e\x5c".to_vec();
        data.extend_from_slice(&profile);
        png_chunk(b"IDAT", &data)
    }

    fn png_with_chunks(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        for chunk in chunks {
            png.extend_from_slice(chunk);
        }
        png
    }

    #[test]
    fn single_component_rejects_paths() {
        assert!(single_filename_component(Path::new("file.txt")).is_some());
        assert!(single_filename_component(Path::new("a/b.txt")).is_none());
        assert!(single_filename_component(Path::new("../x")).is_none());
    }

    #[test]
    fn safe_recovery_rejects_unsafe_names() {
        assert!(validated_recovery_name(OsString::from(".hidden")).is_err());
        assert!(validated_recovery_name(OsString::from("-dash")).is_err());
        assert!(validated_recovery_name(OsString::from("a/b")).is_err());
        assert!(validated_recovery_name(OsString::new()).is_err());
    }

    #[test]
    fn recovery_neutralizes_control_and_bidi_code_points() {
        let name = OsString::from_vec(b"inv\xE2\x80\xAEfdp.exe".to_vec());
        assert_eq!(
            validated_recovery_name(name).unwrap(),
            PathBuf::from("inv_fdp.exe")
        );
        let name = OsString::from_vec(b"a\xC2\x9B31mb.txt".to_vec());
        assert_eq!(
            validated_recovery_name(name).unwrap(),
            PathBuf::from("a_31mb.txt")
        );
        let name = OsString::from_vec(b"a\xE2\x80\x8B\xEF\xBB\xBF\xE2\x80\xA8\xF3\xA0\x81\xA1b.txt".to_vec());
        assert_eq!(
            validated_recovery_name(name).unwrap(),
            PathBuf::from("a____b.txt")
        );
    }

    #[test]
    fn numbered_names_stay_within_name_max() {
        assert_eq!(
            numbered_recovery_name(Path::new("file.txt"), 3),
            PathBuf::from("file_3.txt")
        );

        // A 255-byte name must still produce a usable numbered variant.
        let long = format!("{}.txt", "a".repeat(251));
        let numbered = numbered_recovery_name(Path::new(&long), 10000);
        assert_eq!(numbered.as_os_str().len(), MAX_FILENAME_BYTES);
        assert!(numbered.as_os_str().as_bytes().ends_with(b"_10000.txt"));

        // The stem is never cut inside a multi-byte UTF-8 sequence.
        // 254 bytes: "ab" then 126 two-byte 'é'. The 253-byte cut lands on the
        // second byte of an 'é', so the stem must back off to 252.
        let mut stem = b"ab".to_vec();
        stem.extend(std::iter::repeat_n(b"\xC3\xA9", 126).flatten());
        let base = PathBuf::from(OsString::from_vec(stem));
        let numbered = numbered_recovery_name(&base, 7);
        assert_eq!(numbered.as_os_str().len(), 252 + 2);
        assert!(std::str::from_utf8(numbered.as_os_str().as_bytes()).is_ok());

        // A pathologically long extension is dropped rather than overflowing.
        let long_ext = format!("a.{}", "e".repeat(252));
        let numbered = numbered_recovery_name(Path::new(&long_ext), 1);
        assert!(numbered.as_os_str().len() <= MAX_FILENAME_BYTES);

        // A cut that empties the stem must not let the fallback overflow: a
        // four-byte emoji stem with a 251-byte extension leaves 2 stem bytes.
        let emoji = format!("\u{1F600}.{}", "e".repeat(250));
        assert_eq!(emoji.len(), MAX_FILENAME_BYTES);
        assert_eq!(
            numbered_recovery_name(Path::new(&emoji), 1),
            PathBuf::from("recovered_1")
        );
    }

    #[test]
    fn locator_rejects_malformed_png_structure() {
        let iend = png_chunk(b"IEND", &[]);

        let mut missing_ihdr = png_with_chunks(&[default_payload_chunk(), iend.clone()]);
        assert!(locate_mastodon_profile(&mut missing_ihdr)
            .unwrap_err()
            .to_string()
            .contains("Missing IHDR"));

        let mut duplicate_ihdr = png_with_chunks(&[ihdr_chunk(), ihdr_chunk(), iend.clone()]);
        assert!(locate_mastodon_profile(&mut duplicate_ihdr)
            .unwrap_err()
            .to_string()
            .contains("Duplicate IHDR"));

        let mut invalid_iend = png_with_chunks(&[ihdr_chunk(), png_chunk(b"IEND", &[0])]);
        assert!(locate_mastodon_profile(&mut invalid_iend)
            .unwrap_err()
            .to_string()
            .contains("Invalid IEND"));

        // Bytes past IEND are dropped rather than rejected, matching conceal,
        // so an otherwise intact carrier stays recoverable.
        let clean = png_with_chunks(&[ihdr_chunk(), iend]);
        let mut trailing = clean.clone();
        trailing.extend_from_slice(b"TRAILING");
        assert!(locate_mastodon_profile(&mut trailing).unwrap().is_none());
        assert_eq!(trailing, clean);
    }

    #[test]
    fn locator_rejects_duplicate_iccp_and_embedded_payloads() {
        let mut duplicate_iccp = png_with_chunks(&[
            ihdr_chunk(),
            png_chunk(b"iCCP", b"ordinary\0\0profile"),
            png_chunk(b"iCCP", b"ordinary2\0\0profile"),
            png_chunk(b"IEND", &[]),
        ]);
        assert!(locate_mastodon_profile(&mut duplicate_iccp)
            .unwrap_err()
            .to_string()
            .contains("Duplicate iCCP"));

        let mut duplicate_payload = png_with_chunks(&[
            ihdr_chunk(),
            default_payload_chunk(),
            default_payload_chunk(),
            png_chunk(b"IEND", &[]),
        ]);
        assert!(locate_mastodon_profile(&mut duplicate_payload)
            .unwrap_err()
            .to_string()
            .contains("Multiple embedded payloads"));
    }
}
