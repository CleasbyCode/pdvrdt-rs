use crate::common::bytes_equal_at;
use crate::common::{require_span_range, span_has_range};
use crate::compression::{zlib_deflate_file, zlib_inflate_prefix, zlib_stored_stream_size};
use crate::crypto::argon2id13 as pwhash;
use crate::crypto::randombytes_into;
use crate::crypto::secretstream;
use crate::crypto::LockedArray;
use crate::file_utils::OpenInputFile;
use crate::key_codec::RecoveryKey;
use crate::parallel::BackgroundTask;
use anyhow::{anyhow, bail, Result};
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

pub struct ProfileOffsets {
    pub kdf_metadata: usize,
    pub encrypted_file: usize,
    /// PDVRDT_SIG, the second half of the payload fingerprint.
    pub pdv_signature: usize,
}

pub const MASTODON_OFFSETS: ProfileOffsets = ProfileOffsets {
    kdf_metadata: 0x1BE,
    encrypted_file: 0x1FE,
    pdv_signature: 502,
};

pub const DEFAULT_OFFSETS: ProfileOffsets = ProfileOffsets {
    kdf_metadata: 0x02D,
    encrypted_file: 0x06E,
    pdv_signature: 101,
};

pub const KDF_METADATA_REGION_BYTES: usize = 56;
pub const KDF_MAGIC_OFFSET: usize = 0;
pub const KDF_ALG_OFFSET: usize = 4;
pub const KDF_SENTINEL_OFFSET: usize = 5;
pub const KDF_SALT_OFFSET: usize = 8;
pub const KDF_NONCE_OFFSET: usize = 24;

pub const KDF_ALG_ARGON2ID13: u8 = 1;
pub const KDF_SENTINEL: u8 = 0xA5;

const STREAM_CHUNK_SIZE: usize = 1024 * 1024;

/// Wire format: each secretstream frame is preceded by its big-endian length in
/// this many bytes. Part of the on-disk layout, so it is public alongside the
/// offset tables rather than private to this module.
pub const STREAM_FRAME_LEN_BYTES: usize = 4;

/// Smallest ciphertext a well-formed payload can have: the stream header plus one
/// framed TAG_FINAL frame. Used by conceal/recover to reject truncated payloads.
/// Const-evaluated, so an overflow here is a compile-time error.
pub const fn minimum_stream_cipher_size() -> usize {
    secretstream::HEADERBYTES + STREAM_FRAME_LEN_BYTES + secretstream::ABYTES
}
/// KDF3: the key is Argon2id of the 16 raw bytes of the 128-bit recovery KEY.
/// It is the only format conceal writes and recover decrypts. KDF2 (a numeric
/// PIN, before pdvrdt 6.0) is still recognised, but only so that such an image
/// is reported as too old instead of being asked for a KEY, and so that conceal
/// still strips its payload from a reused cover.
const KDF_METADATA_MAGIC_V2: &[u8; 4] = b"KDF2";
const KDF_METADATA_MAGIC_V3: &[u8; 4] = b"KDF3";
pub const PDVRDT_SIG: &[u8; 7] = &[0xC6, 0x50, 0x3C, 0xEA, 0x5E, 0x9D, 0xF9];
pub const MAX_MASTODON_PROFILE_BYTES: usize = 64 * 1024 * 1024;

/// The two fixed byte strings that introduce an embedded payload: a fake zlib
/// header for the default IDAT layout, and "icc\0" + compression method 0 for
/// the Mastodon iCCP layout.
pub const PDVRDT_IDAT_PREFIX: &[u8; 3] = b"\x78\x5e\x5c";
pub const PDVRDT_ICCP_PREFIX: &[u8; 5] = b"icc\0\0";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KdfMetadataVersion {
    None,
    PreV6Pin,
    KeyV3,
}

/// Reported for a payload this build recognises but does not decrypt.
pub const UNSUPPORTED_FORMAT_ERROR: &str =
    "File Decryption Error: Unsupported encrypted file format. \
     Images made before pdvrdt 6.0 need the legacy pdvrdt release.";

fn read_frame_len(data: &[u8], index: usize) -> u32 {
    u32::from_be_bytes(
        data[index..index + STREAM_FRAME_LEN_BYTES]
            .try_into()
            .unwrap(),
    )
}

/// libsodium leaves key material in its dead stack frames, and nothing may run
/// over a finished thread's stack again, so several times what it uses is
/// cleared after Argon2id.
fn wipe_kdf_stack() {
    const KDF_STACK_WIPE_BYTES: usize = 16 * 1024;
    // SAFETY: only clears stack below the current frame.
    unsafe { alkali::libsodium_sys::sodium_stackzero(KDF_STACK_WIPE_BYTES) };
}

/// Argon2id of the 16 raw KEY bytes into `out`, for both the payload key and
/// the Reddit carrier key; `error` is reported if it cannot run (memory
/// refused).
///
/// Wire-format parameters: they are recorded nowhere in an image, so every
/// image ever made depends on these exact values. Pinned here rather than taken
/// from libsodium's INTERACTIVE presets, which are free to change between
/// releases.
fn argon2id_of_key(
    out: &mut [u8],
    recovery_key: &RecoveryKey,
    salt: &pwhash::Salt,
    error: &'static str,
) -> Result<()> {
    const OPSLIMIT: usize = 2;
    const MEMLIMIT: usize = 64 * 1024 * 1024;
    if !recovery_key.is_set {
        bail!("KDF Error: Missing recovery KEY.");
    }
    let derived = pwhash::derive_key(out, &recovery_key.key[..], salt, OPSLIMIT, MEMLIMIT);
    wipe_kdf_stack();
    derived.map_err(|_| anyhow!(error))
}

/// The payload key (KDF3), boxed and derived in place, so that handing it on
/// moves a pointer, not the key.
fn derive_key_from_recovery_key(
    recovery_key: &RecoveryKey,
    salt: &[u8; pwhash::SALTBYTES],
) -> Result<Box<secretstream::Key>> {
    let mut key = Box::new(secretstream::Key::default());
    argon2id_of_key(
        &mut key.0[..],
        recovery_key,
        &pwhash::Salt(*salt),
        "KDF Error: Unable to derive encryption key.",
    )?;
    Ok(key)
}

/// Receives an encrypted profile piece by piece, in order.
pub type ProfileSink<'a> = dyn FnMut(&[u8]) -> Result<()> + 'a;

const PROFILE_TOO_LARGE_ERROR: &str =
    "File Size Error: Compressed and encrypted payload exceeds the selected output size limit.";

/// Encrypts everything written to it as one run of plaintext, cut into frames of
/// exactly `STREAM_CHUNK_SIZE` bytes however the writes were divided; only the
/// last data frame can be shorter, and `finish` closes the stream with an empty
/// final frame. Frame lengths are stored in the clear, so a frame of its own for
/// the filename, or a short one where a write happened to end, would show anyone
/// the length of what it holds. At most `room` bytes go to `sink`.
struct FrameWriter<'a> {
    sink: &'a mut ProfileSink<'a>,
    stream: secretstream::Stream<secretstream::Push>,
    room: usize,
    pending: Zeroizing<Vec<u8>>,
    cipher: Vec<u8>,
}

impl<'a> FrameWriter<'a> {
    fn new(
        sink: &'a mut ProfileSink<'a>,
        stream: secretstream::Stream<secretstream::Push>,
        room: usize,
    ) -> Self {
        Self {
            sink,
            stream,
            room,
            pending: Zeroizing::new(Vec::with_capacity(STREAM_CHUNK_SIZE)),
            cipher: vec![0u8; STREAM_FRAME_LEN_BYTES + STREAM_CHUNK_SIZE + secretstream::ABYTES],
        }
    }

    fn write(&mut self, mut plaintext: &[u8]) -> Result<()> {
        while !plaintext.is_empty() {
            let take = plaintext.len().min(STREAM_CHUNK_SIZE - self.pending.len());
            let (now, rest) = plaintext.split_at(take);
            self.pending.extend_from_slice(now);
            plaintext = rest;
            if self.pending.len() == STREAM_CHUNK_SIZE {
                self.push(secretstream::Tag::Message)?;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        if !self.pending.is_empty() {
            self.push(secretstream::Tag::Message)?;
        }
        self.push(secretstream::Tag::Final)
    }

    /// Encrypt and emit what is pending (possibly nothing) as one framed piece
    /// `[4-byte length | ciphertext]`, avoiding per-frame allocation and extra
    /// 4-byte writes in ChunkWriter.
    fn push(&mut self, tag: secretstream::Tag) -> Result<()> {
        let framed_size = self
            .stream
            .push_framed_into(&self.pending, None, tag, &mut self.cipher)
            .map_err(|_| anyhow!("crypto_secretstream push failed."))?;
        // Keeps the allocation; it is wiped when dropped.
        self.pending.clear();

        if framed_size > self.room {
            bail!(PROFILE_TOO_LARGE_ERROR);
        }
        self.room -= framed_size;
        (self.sink)(&self.cipher[..framed_size])
    }
}

// A frame's length must fit its 32-bit field.
const _: () = assert!(STREAM_CHUNK_SIZE + secretstream::ABYTES <= u32::MAX as usize);

/// Where `pull_secret_stream` gets its ciphertext: `next(n)` returns the next
/// `n` bytes (never more than one frame), valid until the following call -- a
/// view into memory, or a buffered reader slice.
pub(crate) trait CipherSource {
    fn next(&mut self, n: usize) -> Result<&[u8]>;
}

struct SliceSource<'a> {
    data: &'a [u8],
    at: usize,
}

impl CipherSource for SliceSource<'_> {
    fn next(&mut self, n: usize) -> Result<&[u8]> {
        let bytes = &self.data[self.at..self.at + n];
        self.at += n;
        Ok(bytes)
    }
}

/// The secretstream rules every decryption shares, whatever holds the
/// ciphertext: it opens with a copy of the stream header that must match the
/// KDF metadata's; then each frame is a 4-byte length and at least an auth tag,
/// at most one plaintext chunk, and must authenticate; the stream must end
/// with a `Final` frame, and nothing may follow it. `deliver` receives each
/// frame's plaintext, which is wiped once it returns. `Ok(false)` on any rule
/// broken.
fn pull_secret_stream(
    cipher_len: usize,
    key: &secretstream::Key,
    header_bytes: &[u8; secretstream::HEADERBYTES],
    source: &mut dyn CipherSource,
    deliver: &mut dyn FnMut(&[u8]) -> Result<()>,
) -> Result<bool> {
    if cipher_len < secretstream::HEADERBYTES
        || source.next(secretstream::HEADERBYTES)? != &header_bytes[..]
    {
        return Ok(false);
    }
    let mut remaining = cipher_len - secretstream::HEADERBYTES;
    let Some(header) = secretstream::Header::from_slice(header_bytes) else {
        return Ok(false);
    };
    let Ok(mut stream) = secretstream::Stream::init_pull(&header, key) else {
        return Ok(false);
    };

    let mut plain_buf = Zeroizing::new(vec![0u8; STREAM_CHUNK_SIZE]);
    while remaining > 0 {
        if remaining < STREAM_FRAME_LEN_BYTES {
            return Ok(false);
        }
        let frame_len = read_frame_len(source.next(STREAM_FRAME_LEN_BYTES)?, 0) as usize;
        remaining -= STREAM_FRAME_LEN_BYTES;
        if frame_len < secretstream::ABYTES
            || frame_len > remaining
            || frame_len - secretstream::ABYTES > STREAM_CHUNK_SIZE
        {
            return Ok(false);
        }
        let frame = source.next(frame_len)?;
        remaining -= frame_len;

        let Ok((written, tag)) = stream.pull_into(frame, None, &mut plain_buf) else {
            return Ok(false);
        };
        if written > 0 {
            let handed = deliver(&plain_buf[..written]);
            plain_buf[..written].zeroize();
            handed?;
        }
        if tag == secretstream::Tag::Final {
            return Ok(remaining == 0);
        }
    }
    Ok(false)
}

fn decrypt_with_secretstream(
    framed_ciphertext: &[u8],
    key: &secretstream::Key,
    header_bytes: &[u8; secretstream::HEADERBYTES],
) -> Result<Option<Vec<u8>>> {
    let reserve_size = framed_ciphertext
        .len()
        .saturating_sub(secretstream::HEADERBYTES);
    let mut decrypted = Zeroizing::new(Vec::new());
    decrypted
        .try_reserve_exact(reserve_size)
        .map_err(|_| anyhow!("File Decryption Error: Unable to allocate plaintext buffer."))?;
    let mut source = SliceSource {
        data: framed_ciphertext,
        at: 0,
    };
    let ok = pull_secret_stream(
        framed_ciphertext.len(),
        key,
        header_bytes,
        &mut source,
        &mut |plain| {
            decrypted.extend_from_slice(plain);
            Ok(())
        },
    )?;
    Ok(ok.then(|| std::mem::take(&mut *decrypted)))
}

/// Fills `out_recovery_key` in place with a fresh 128-bit KEY (never all zero) rather
/// than returning the secret by value: a moved return leaves an unwiped copy of
/// it in the source slot that nothing owns.
fn generate_recovery_key(out_recovery_key: &mut RecoveryKey) {
    out_recovery_key.clear();
    out_recovery_key.is_set = true;
    while out_recovery_key.key.iter().all(|&b| b == 0) {
        randombytes_into(&mut out_recovery_key.key[..]);
    }
}

/// Extract the length-prefixed filename (raw OS bytes; not required to be UTF-8).
fn extract_filename_prefix(payload: &mut Vec<u8>) -> Result<OsString> {
    if payload.is_empty() {
        bail!(CORRUPT_PROFILE_ERROR);
    }

    let filename_len = payload[0] as usize;
    if filename_len == 0 {
        bail!(CORRUPT_PROFILE_ERROR);
    }
    let prefix_len = 1 + filename_len;
    require_span_range(payload, 0, prefix_len, CORRUPT_PROFILE_ERROR)?;

    let filename = OsString::from_vec(payload[1..prefix_len].to_vec());

    let old_len = payload.len();
    if old_len > prefix_len {
        payload.copy_within(prefix_len.., 0);
    }
    let new_len = old_len - prefix_len;
    payload[new_len..].zeroize();
    payload.truncate(new_len);
    Ok(filename)
}

pub fn kdf_metadata_version_at(data: &[u8], base_index: usize) -> KdfMetadataVersion {
    if !span_has_range(data, base_index, KDF_METADATA_REGION_BYTES) {
        return KdfMetadataVersion::None;
    }

    let has_common_fields = data[base_index + KDF_ALG_OFFSET] == KDF_ALG_ARGON2ID13
        && data[base_index + KDF_SENTINEL_OFFSET] == KDF_SENTINEL;
    if !has_common_fields {
        return KdfMetadataVersion::None;
    }

    let magic = &data[base_index + KDF_MAGIC_OFFSET..base_index + KDF_MAGIC_OFFSET + 4];
    if magic == KDF_METADATA_MAGIC_V3 {
        KdfMetadataVersion::KeyV3
    } else if magic == KDF_METADATA_MAGIC_V2 {
        KdfMetadataVersion::PreV6Pin
    } else {
        KdfMetadataVersion::None
    }
}

/// True if `profile` carries pdvrdt's KDF metadata and signature at the offsets
/// for this layout -- the payload fingerprint.
///
/// Deliberately liberal: conceal uses it to strip a stale payload out of a reused
/// cover, so it must still match one too truncated for recovery to accept. The
/// recover side adds its own length requirement on top.
pub fn has_pdvrdt_profile_markers(profile: &[u8], offsets: &ProfileOffsets) -> bool {
    kdf_metadata_version_at(profile, offsets.kdf_metadata) != KdfMetadataVersion::None
        && bytes_equal_at(profile, offsets.pdv_signature, PDVRDT_SIG)
}

/// The zlib-compressed profile inside an iCCP chunk if that chunk is a pdvrdt
/// Mastodon payload, or `None` if it is an ordinary ICC profile.
///
/// Inflates only the fixed metadata/signature prefix, so a genuine profile or a
/// decompression bomb is rejected without expanding it. Single source of truth:
/// conceal must strip such a payload when its image is reused as a cover and
/// recover must extract it, and the two can never be allowed to disagree about
/// which chunks count.
pub fn find_pdvrdt_iccp_payload(iccp_data: &[u8]) -> Option<&[u8]> {
    const PROFILE_PREFIX_SIZE: usize = MASTODON_OFFSETS.pdv_signature + PDVRDT_SIG.len();

    if !iccp_data.starts_with(PDVRDT_ICCP_PREFIX) {
        return None;
    }
    let compressed = &iccp_data[PDVRDT_ICCP_PREFIX.len()..];
    if compressed.is_empty() {
        return None;
    }

    let profile_prefix = zlib_inflate_prefix(compressed, PROFILE_PREFIX_SIZE).ok()?;
    if profile_prefix.len() != PROFILE_PREFIX_SIZE
        || !has_pdvrdt_profile_markers(&profile_prefix, &MASTODON_OFFSETS)
    {
        return None;
    }
    Some(compressed)
}

const FRAME_OVERHEAD: usize = STREAM_FRAME_LEN_BYTES + secretstream::ABYTES;

/// Bytes `FrameWriter` emits for `plaintext_size` bytes of plaintext, before the
/// final frame: the data plus a length field and auth tag per frame.
fn framed_size(plaintext_size: usize) -> Result<usize> {
    if plaintext_size == 0 {
        return Ok(0);
    }
    let frame_count = 1 + (plaintext_size - 1) / STREAM_CHUNK_SIZE;
    let overhead = frame_count
        .checked_mul(FRAME_OVERHEAD)
        .ok_or_else(|| anyhow!("File Size Error: Encrypted output overflow."))?;
    plaintext_size
        .checked_add(overhead)
        .ok_or_else(|| anyhow!("File Size Error: Encrypted output overflow."))
}

/// Exact size of the profile `encrypt_payload` builds from a template
/// of `template_size` bytes, a `payload_size`-byte payload and a filename of
/// `filename_length` bytes: stream header, the frames holding the filename and
/// then the payload as one run, and the empty final frame.
fn encrypted_profile_size(
    template_size: usize,
    payload_size: usize,
    filename_length: usize,
) -> Result<usize> {
    let plaintext_size = (1 + filename_length)
        .checked_add(payload_size)
        .ok_or_else(|| anyhow!("File Size Error: Encrypted output overflow."))?;
    let data_frames_size = framed_size(plaintext_size)?;

    template_size
        .checked_add(secretstream::HEADERBYTES)
        .and_then(|size| size.checked_add(data_frames_size))
        .and_then(|size| size.checked_add(FRAME_OVERHEAD))
        .ok_or_else(|| anyhow!("File Size Error: Encrypted output overflow."))
}

const _: () = assert!(
    KDF_SALT_OFFSET + pwhash::SALTBYTES <= KDF_NONCE_OFFSET
        && KDF_NONCE_OFFSET + secretstream::HEADERBYTES <= KDF_METADATA_REGION_BYTES
);

/// Fills the template's KDF metadata region: random padding, magic, algorithm,
/// sentinel, salt and stream header. The caller has checked that the whole
/// region is in range.
fn write_kdf_metadata(
    template: &mut [u8],
    offsets: &ProfileOffsets,
    salt: &[u8; pwhash::SALTBYTES],
    stream_header: &[u8; secretstream::HEADERBYTES],
) {
    let region =
        &mut template[offsets.kdf_metadata..offsets.kdf_metadata + KDF_METADATA_REGION_BYTES];
    randombytes_into(region);
    region[KDF_MAGIC_OFFSET..KDF_MAGIC_OFFSET + 4].copy_from_slice(KDF_METADATA_MAGIC_V3);
    region[KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
    region[KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
    region[KDF_SALT_OFFSET..KDF_SALT_OFFSET + salt.len()].copy_from_slice(salt);
    region[KDF_NONCE_OFFSET..KDF_NONCE_OFFSET + stream_header.len()].copy_from_slice(stream_header);
}

/// Encrypts a payload into the profile whose template is `template`: the
/// template, with its KDF metadata filled in, and then the ciphertext are
/// handed to `sink` in order. `produce_payload` feeds the payload to the handler
/// it is given. Returns the number of payload bytes encrypted.
#[allow(clippy::too_many_arguments)]
fn encrypt_payload<'a>(
    keys: &mut ConcealKeys,
    template: &[u8],
    offsets: &ProfileOffsets,
    data_filename: &[u8],
    max_profile_size: usize,
    exact_size: Option<usize>,
    sink: &'a mut ProfileSink<'a>,
    produce_payload: impl FnOnce(&mut ProfileSink<'_>) -> Result<()>,
) -> Result<usize> {
    const CORRUPT_TEMPLATE_ERROR: &str = "Internal Error: Corrupt profile template.";

    require_span_range(
        template,
        offsets.kdf_metadata,
        KDF_METADATA_REGION_BYTES,
        CORRUPT_TEMPLATE_ERROR,
    )?;
    if offsets.encrypted_file != template.len() {
        bail!(CORRUPT_TEMPLATE_ERROR);
    }
    if template.len() > max_profile_size {
        bail!("File Size Error: Cover image leaves no room for an embedded payload.");
    }
    let filename_length = u8::try_from(data_filename.len())
        .ok()
        .filter(|&length| length != 0)
        .ok_or_else(|| anyhow!("Data File Error: Invalid data filename length."))?;

    // Deflated data is checked as it streams. Reject known oversize inputs up front.
    if let Some(size) = exact_size {
        if encrypted_profile_size(template.len(), size, data_filename.len())? > max_profile_size {
            bail!(PROFILE_TOO_LARGE_ERROR);
        }
    }

    let key = keys.take_payload_key()?;
    let (stream, stream_header) = secretstream::Stream::init_push(&key)
        .map_err(|_| anyhow!("crypto_secretstream init_push failed."))?;
    drop(key);

    let room = (max_profile_size - template.len())
        .checked_sub(stream_header.0.len())
        .ok_or_else(|| anyhow!(PROFILE_TOO_LARGE_ERROR))?;
    // The salt and stream header are all the head needs, so it is complete
    // before the first frame and can be streamed out ahead of the ciphertext.
    let mut head = template.to_vec();
    write_kdf_metadata(&mut head, offsets, &keys.salt, &stream_header.0);
    sink(&head)?;
    sink(&stream_header.0)?;

    let mut frames = FrameWriter::new(sink, stream, room);
    frames.write(&[filename_length])?;
    frames.write(data_filename)?;

    let mut payload_size = 0usize;
    produce_payload(&mut |chunk| {
        payload_size += chunk.len();
        frames.write(chunk)
    })?;
    if payload_size == 0 {
        bail!("File Size Error: File is zero bytes. Probable compression failure.");
    }
    frames.finish()?;
    Ok(payload_size)
}

/// Encrypts the data file under `keys`, waiting for them first; the payload key
/// is wiped before this returns. `profile_template` (the mode's; its KDF
/// metadata is filled in) and then the ciphertext go to `sink` as they are
/// produced, so memory stays bounded however large the payload. The profile's
/// size is the total handed to the sink, never over `max_profile_size`. Returns
/// the size of the zlib stream encrypted (deflated, or stored for compressed
/// input).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_compressed_file<'a>(
    keys: &mut ConcealKeys,
    profile_template: &[u8],
    is_mastodon: bool,
    data_file: &OpenInputFile,
    data_filename: &[u8],
    is_compressed_file: bool,
    max_profile_size: usize,
    sink: &'a mut ProfileSink<'a>,
) -> Result<usize> {
    encrypt_payload(
        keys,
        profile_template,
        if is_mastodon {
            &MASTODON_OFFSETS
        } else {
            &DEFAULT_OFFSETS
        },
        data_filename,
        max_profile_size,
        if is_compressed_file {
            Some(zlib_stored_stream_size(data_file.size())?)
        } else {
            None
        },
        sink,
        |consume| zlib_deflate_file(data_file, is_compressed_file, !is_mastodon, consume),
    )
}

/// Reddit has already compressed and capacity-checked its payload. Encrypt
/// those prepared zlib bytes into the default profile layout without running
/// the compressor a second time.
pub fn encrypt_prepared_data<'a>(
    keys: &mut ConcealKeys,
    profile_template: &[u8],
    prepared_data: &[u8],
    data_filename: &[u8],
    max_profile_size: usize,
    sink: &'a mut ProfileSink<'a>,
) -> Result<()> {
    encrypt_payload(
        keys,
        profile_template,
        &DEFAULT_OFFSETS,
        data_filename,
        max_profile_size,
        Some(prepared_data.len()),
        sink,
        |consume| consume(prepared_data),
    )
    .map(|_| ())
}

/// Exact size produced by `encrypt_prepared_data` for Reddit's
/// default profile layout, including its fixed prefix, stream header, data
/// frames (the filename, then the payload) and final frame.
pub fn compute_reddit_encrypted_profile_size(
    prepared_data_size: usize,
    filename_length: usize,
) -> Result<usize> {
    if filename_length == 0 || filename_length > u8::MAX as usize {
        bail!("Data File Error: Invalid data filename length.");
    }
    encrypted_profile_size(
        DEFAULT_OFFSETS.encrypted_file,
        prepared_data_size,
        filename_length,
    )
}

/// Length of the carrier ChaCha20 key.
pub const CARRIER_CHACHA_KEY_BYTES: usize = 32;

/// The key for the Reddit carrier's sample permutation and whitening (carrier
/// version 4), zeroized on drop:
///
/// ```text
/// D   = Argon2id13(the 16 KEY bytes, salt "pdvrdtcarrier-v4",
///                  two passes, 64 MiB, 32-byte output)
/// key = keyed BLAKE2b-256 of "pdvrdt carrier v4" under D
/// ```
///
/// These parameters are part of the carrier wire format and must not change
/// without a new carrier version.
#[derive(Default)]
pub struct CarrierKey {
    pub bytes: LockedArray<CARRIER_CHACHA_KEY_BYTES>,
}

/// Fill `out_key` (never returned by value, like the KEY). The encrypted
/// payload's random salt cannot be read before locating the carrier, so this
/// uses a separate, fixed domain salt: it permits work to be shared across
/// images, but each candidate still requires Argon2, and a 128-bit KEY cannot
/// be searched at all.
pub fn derive_carrier_key_from_recovery_key(
    recovery_key: &RecoveryKey,
    out_key: &mut CarrierKey,
) -> Result<()> {
    const DOMAIN_SALT: pwhash::Salt = pwhash::Salt(*b"pdvrdtcarrier-v4");
    const DOMAIN: &[u8] = b"pdvrdt carrier v4";

    let mut digest = Zeroizing::new([0u8; 32]);
    argon2id_of_key(
        &mut digest[..],
        recovery_key,
        &DOMAIN_SALT,
        "KDF Error: Unable to derive Reddit carrier key.",
    )?;
    alkali::hash::generic::hash_custom(DOMAIN, Some(&digest[..]), &mut out_key.bytes[..])
        .map_err(|_| anyhow!("KDF Error: Unable to derive Reddit carrier key."))?;
    Ok(())
}

/// The secrets of one conceal: a fresh 128-bit recovery KEY and salt, the
/// payload key and, for Reddit, the carrier key. Each Argon2id run takes longer
/// than the rest of a small conceal and depends on neither cover nor payload,
/// so they start in the background as soon as the inputs are accepted. With
/// Reddit's two at once, Argon2id's memory peaks at 128 MiB. One set encrypts
/// one payload.
pub struct ConcealKeys {
    recovery_key: Arc<RecoveryKey>,
    salt: [u8; pwhash::SALTBYTES],
    payload_key: Option<BackgroundTask<Box<secretstream::Key>>>,
    carrier_key: Option<BackgroundTask<Box<CarrierKey>>>,
}

impl ConcealKeys {
    pub fn start(with_carrier_key: bool) -> Self {
        let mut recovery_key = Arc::new(RecoveryKey::default());
        generate_recovery_key(Arc::get_mut(&mut recovery_key).expect("not shared yet"));
        let mut salt = [0u8; pwhash::SALTBYTES];
        randombytes_into(&mut salt);
        let shared = Arc::clone(&recovery_key);
        let payload_key =
            BackgroundTask::start(move || derive_key_from_recovery_key(&shared, &salt));
        let carrier_key = with_carrier_key.then(|| {
            let shared = Arc::clone(&recovery_key);
            BackgroundTask::start(move || {
                let mut key = Box::new(CarrierKey::default());
                derive_carrier_key_from_recovery_key(&shared, &mut key)?;
                Ok(key)
            })
        });
        Self {
            recovery_key,
            salt,
            payload_key: Some(payload_key),
            carrier_key,
        }
    }

    pub fn recovery_key(&self) -> &RecoveryKey {
        &self.recovery_key
    }

    fn take_payload_key(&mut self) -> Result<Box<secretstream::Key>> {
        let mut task = self
            .payload_key
            .take()
            .ok_or_else(|| anyhow!("Internal Error: Payload key already used."))?;
        // Both end before either is retried: if memory ran out for two Argon2id
        // runs at once, there may be enough for one after the other.
        task.join();
        if let Some(carrier) = &mut self.carrier_key {
            carrier.join();
        }
        task.finish()
    }

    pub fn take_carrier_key(&mut self) -> Result<Box<CarrierKey>> {
        self.carrier_key
            .take()
            .ok_or_else(|| anyhow!("Internal Error: No carrier key was derived."))?
            .finish()
    }
}

const CORRUPT_PROFILE_ERROR: &str = "File Recovery Error: Embedded profile is corrupt.";

/// The start of every decryption: reads the KDF metadata of a profile whose
/// first bytes are `profile_head` and which holds `ciphertext_length` bytes of
/// ciphertext, then derives the payload key from it and reports that. Returns
/// the key and the stream header.
fn open_profile(
    profile_head: &[u8],
    offsets: &ProfileOffsets,
    ciphertext_length: usize,
    recovery_key: &RecoveryKey,
    on_key_derived: &mut dyn FnMut() -> Result<()>,
) -> Result<(Box<secretstream::Key>, [u8; secretstream::HEADERBYTES])> {
    require_span_range(
        profile_head,
        offsets.kdf_metadata,
        KDF_METADATA_REGION_BYTES,
        CORRUPT_PROFILE_ERROR,
    )?;
    if kdf_metadata_version_at(profile_head, offsets.kdf_metadata) != KdfMetadataVersion::KeyV3 {
        bail!("{UNSUPPORTED_FORMAT_ERROR}");
    }
    let region = &profile_head[offsets.kdf_metadata..][..KDF_METADATA_REGION_BYTES];
    let mut salt = [0u8; pwhash::SALTBYTES];
    salt.copy_from_slice(&region[KDF_SALT_OFFSET..][..pwhash::SALTBYTES]);
    let mut stream_header = [0u8; secretstream::HEADERBYTES];
    stream_header.copy_from_slice(&region[KDF_NONCE_OFFSET..][..secretstream::HEADERBYTES]);

    let key = derive_key_from_recovery_key(recovery_key, &salt)?;
    on_key_derived()?;
    if ciphertext_length < minimum_stream_cipher_size() {
        bail!(CORRUPT_PROFILE_ERROR);
    }
    Ok((key, stream_header))
}

/// Decrypt embedded payload. Returns `Ok(None)` only for a wrong KEY or corrupt
/// crypto (after a well-formed entry); a payload made before pdvrdt 6.0 is
/// `Err(UNSUPPORTED_FORMAT_ERROR)`. `on_key_derived` runs once the Argon2id
/// key is ready, before anything is decrypted, so recover can report the two
/// steps apart; the streaming form below takes it too.
pub fn decrypt_data_file_with_key(
    png_vec: &mut Vec<u8>,
    recovery_key: &RecoveryKey,
    is_mastodon_file: bool,
    on_key_derived: &mut dyn FnMut() -> Result<()>,
) -> Result<Option<OsString>> {
    let offsets = if is_mastodon_file {
        &MASTODON_OFFSETS
    } else {
        &DEFAULT_OFFSETS
    };

    let ciphertext_length = png_vec
        .len()
        .checked_sub(offsets.encrypted_file)
        .ok_or_else(|| anyhow!(CORRUPT_PROFILE_ERROR))?;
    let (key, stream_header) = open_profile(
        png_vec,
        offsets,
        ciphertext_length,
        recovery_key,
        on_key_derived,
    )?;

    let framed_ciphertext = &png_vec[offsets.encrypted_file..];
    let Some(decrypted) = decrypt_with_secretstream(framed_ciphertext, &key, &stream_header)?
    else {
        return Ok(None);
    };

    *png_vec = decrypted;
    Ok(Some(extract_filename_prefix(png_vec)?))
}

/// The streaming form of `decrypt_data_file_with_key` for a default-layout
/// profile held in a file, so a payload of any size is never in memory whole.
/// Runs two passes so no unauthenticated plaintext is ever written to disk:
/// Pass 1 authenticates every frame through `TAG_FINAL` without delivering
/// plaintext; only once that succeeds is `deliver_verified` invoked to verify
/// outer framing (e.g. IDAT CRC), reset the source, allocate the output sink,
/// and run Pass 2. `Ok(false)` on a wrong KEY or failed authentication.
pub(crate) fn decrypt_stream_with_key<C, F>(
    profile_head: &[u8],
    ciphertext_length: usize,
    recovery_key: &RecoveryKey,
    on_key_derived: &mut dyn FnMut() -> Result<()>,
    source: &mut C,
    deliver_verified: F,
) -> Result<bool>
where
    C: CipherSource,
    F: FnOnce(
        &mut C,
        &mut dyn FnMut(&mut C, &mut dyn FnMut(&[u8]) -> Result<()>) -> Result<bool>,
    ) -> Result<bool>,
{
    let (key, stream_header) = open_profile(
        profile_head,
        &DEFAULT_OFFSETS,
        ciphertext_length,
        recovery_key,
        on_key_derived,
    )?;

    // Pass 1: authenticate every frame through TAG_FINAL without creating any
    // output file or writing plaintext to disk.
    if !pull_secret_stream(
        ciphertext_length,
        &key,
        &stream_header,
        source,
        &mut |_| Ok(()),
    )? {
        return Ok(false);
    }

    // Pass 2: decrypt and deliver plaintext now that the full stream has
    // authenticated.
    let mut run_pass2 = |src: &mut C, on_plaintext: &mut dyn FnMut(&[u8]) -> Result<()>| {
        pull_secret_stream(ciphertext_length, &key, &stream_header, src, on_plaintext)
    };
    deliver_verified(source, &mut run_pass2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_kdf_matches_fixed_v4_key_vectors() {
        use crate::key_codec::KEY_BYTES;
        // Frozen independently in Python (Argon2id13/2/64 MiB, salt
        // b"pdvrdtcarrier-v4", the 16 raw KEY bytes; then BLAKE2b-256 of
        // b"pdvrdt carrier v4" keyed with the digest), as in the C++ tests.
        for (key_hex, v4) in [
            (
                "000102030405060708090a0b0c0d0e0f",
                "6eba642bddf8a83f77945ef0d588a818a6810090beb97729990957f6f97e91c8",
            ),
            (
                "ffffffffffffffffffffffffffffffff",
                "fd755da59b640cc22250b5c084822637830db45618bf590a4825e79dca02cb0e",
            ),
            (
                "00000000000000000000000000000001",
                "053414080cbdeba96a730a7f0649d8408635e01a6b69649659997fda747983bf",
            ),
        ] {
            let mut key = [0u8; KEY_BYTES];
            for (i, b) in key.iter_mut().enumerate() {
                *b = u8::from_str_radix(&key_hex[2 * i..2 * i + 2], 16).unwrap();
            }
            let mut recovery_key = RecoveryKey::default();
            recovery_key.set_key(&key);
            let mut carrier_key = CarrierKey::default();
            derive_carrier_key_from_recovery_key(&recovery_key, &mut carrier_key).unwrap();
            let hex: String = carrier_key
                .bytes
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            assert_eq!(hex, v4);
        }
        let mut carrier_key = CarrierKey::default();
        assert!(
            derive_carrier_key_from_recovery_key(&RecoveryKey::default(), &mut carrier_key)
                .is_err()
        );
    }

    #[test]
    fn background_keys_match_direct_derivation() {
        crate::crypto::init().unwrap();
        let mut keys = ConcealKeys::start(true);
        let direct = derive_key_from_recovery_key(keys.recovery_key(), &keys.salt).unwrap();
        let mut carrier = CarrierKey::default();
        derive_carrier_key_from_recovery_key(keys.recovery_key(), &mut carrier).unwrap();
        assert_eq!(keys.take_payload_key().unwrap().0, direct.0);
        assert_eq!(
            keys.take_carrier_key().unwrap().bytes[..],
            carrier.bytes[..]
        );
        // One set of keys encrypts one payload, and only -r has a carrier key.
        assert!(keys.take_payload_key().is_err());
        assert!(ConcealKeys::start(false).take_carrier_key().is_err());
    }

    #[test]
    fn frame_len_roundtrip() {
        let out = 0x01020304u32.to_be_bytes().to_vec();
        assert_eq!(out, [1, 2, 3, 4]);
        assert_eq!(read_frame_len(&out, 0), 0x01020304);
    }

    #[test]
    fn extract_filename_accepts_non_utf8_bytes() {
        let mut payload = vec![3, 0xC3, 0x28, 0x41, b'Z']; // invalid UTF-8 sequence + data
                                                           // 0xC3 0x28 is invalid UTF-8; OsString still accepts the raw bytes.
        payload[0] = 3;
        let name = extract_filename_prefix(&mut payload).unwrap();
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(name.as_bytes(), &[0xC3, 0x28, 0x41]);
        assert_eq!(payload, b"Z");
    }

    #[test]
    fn reddit_encrypted_profile_size_accounts_for_frames() {
        assert_eq!(compute_reddit_encrypted_profile_size(1, 1).unwrap(), 179);
        assert_eq!(compute_reddit_encrypted_profile_size(1, 20).unwrap(), 198);
        assert_eq!(
            compute_reddit_encrypted_profile_size(STREAM_CHUNK_SIZE - 21, 20).unwrap(),
            STREAM_CHUNK_SIZE - 21 + 197
        );
        assert_eq!(
            compute_reddit_encrypted_profile_size(STREAM_CHUNK_SIZE - 20, 20).unwrap(),
            STREAM_CHUNK_SIZE - 20 + 218
        );
        assert!(compute_reddit_encrypted_profile_size(1, 0).is_err());
        assert!(compute_reddit_encrypted_profile_size(1, u8::MAX as usize + 1).is_err());
    }
}
