use crate::compression::zlib_validate_span_bounded;
use crate::encryption::{
    find_pdvrdt_iccp_payload, has_pdvrdt_profile_markers, DEFAULT_OFFSETS,
    MAX_MASTODON_PROFILE_BYTES, PDVRDT_IDAT_PREFIX,
};
use anyhow::{anyhow, bail, Context, Result};
use std::io::Cursor;

pub struct ImageCheckResult {
    pub has_bad_dims: bool,
}

const PNG_HEADER_SIZE: usize = PNG_SIGNATURE.len();
const CHUNK_OVERHEAD: usize = 12;
const IHDR_DATA_SIZE: usize = 13;
use crate::common::{MAX_DECODE_BYTES, PNG_MAX_CHUNK_DATA_SIZE, PNG_SIGNATURE};

/// Largest cover image dimension, in pixels, each conceal mode accepts. Neither
/// side may exceed the limit for the mode in use. The default and Mastodon modes
/// stop where the platforms themselves do; the Reddit carrier hides its payload
/// in the pixels, so its capacity grows with dimensions and it is given the
/// larger bound.
pub const MAX_COVER_DIMENSION: u32 = 4096;
pub const MAX_REDDIT_COVER_DIMENSION: u32 = 8192;

const INDEXED_PLTE: u8 = 3;
const TRUECOLOR_RGB: u8 = 2;
const TRUECOLOR_RGBA: u8 = 6;

const TYPE_IHDR: [u8; 4] = *b"IHDR";
const TYPE_PLTE: [u8; 4] = *b"PLTE";
const TYPE_TRNS: [u8; 4] = *b"tRNS";
const TYPE_IDAT: [u8; 4] = *b"IDAT";
const TYPE_IEND: [u8; 4] = *b"IEND";
const TYPE_CHRM: [u8; 4] = *b"cHRM";
const TYPE_GAMA: [u8; 4] = *b"gAMA";
const TYPE_ICCP: [u8; 4] = *b"iCCP";
const TYPE_SRGB: [u8; 4] = *b"sRGB";
const TYPE_SBIT: [u8; 4] = *b"sBIT";
const TYPE_CICP: [u8; 4] = *b"cICP";
const TYPE_MDCV: [u8; 4] = *b"mDCV";
const TYPE_CLLI: [u8; 4] = *b"cLLI";
const TYPE_ACTL: [u8; 4] = *b"acTL";
const TYPE_FCTL: [u8; 4] = *b"fcTL";
const TYPE_FDAT: [u8; 4] = *b"fdAT";

#[derive(Clone, Copy)]
struct PngChunk<'a> {
    offset: usize,
    total_size: usize,
    kind: [u8; 4],
    data: &'a [u8],
}

#[derive(Debug)]
struct PngPreflight {
    old_idat: bool,
    old_iccp: bool,
    end: usize,
    width: u32,
    height: u32,
    color_type: u8,
    bit_depth: u8,
    inflated_size: usize,
}

struct DecodedImage {
    pixels: Vec<u8>,
    width: u32,
    height: u32,
    png_color_type: u8,
    png_bit_depth: u8,
    raw_color_type: u8,
}

fn checked_add(lhs: usize, rhs: usize, message: &str) -> Result<usize> {
    lhs.checked_add(rhs)
        .ok_or_else(|| anyhow!(message.to_owned()))
}

fn checked_mul(lhs: usize, rhs: usize, message: &str) -> Result<usize> {
    lhs.checked_mul(rhs)
        .ok_or_else(|| anyhow!(message.to_owned()))
}

fn read_png_chunk_checked<'a>(
    png: &'a [u8],
    offset: usize,
    header_error: &str,
    length_error: &str,
    crc_error: &str,
    verify_crc: bool,
) -> Result<PngChunk<'a>> {
    let header_end = checked_add(offset, 8, header_error)?;
    if header_end > png.len() {
        bail!(header_error.to_owned());
    }

    let length = u32::from_be_bytes(
        png[offset..offset + 4]
            .try_into()
            .expect("four-byte PNG length"),
    ) as usize;
    if length > PNG_MAX_CHUNK_DATA_SIZE {
        bail!(length_error.to_owned());
    }
    let type_index = offset + 4;
    let data_index = offset + 8;
    let data_end = checked_add(data_index, length, length_error)?;
    let chunk_end = checked_add(data_end, 4, length_error)?;
    if chunk_end > png.len() {
        bail!(length_error.to_owned());
    }

    let kind: [u8; 4] = png[type_index..data_index]
        .try_into()
        .expect("four-byte PNG type");
    let data = &png[data_index..data_end];
    if verify_crc {
        let stored_crc = u32::from_be_bytes(
            png[data_end..chunk_end]
                .try_into()
                .expect("four-byte PNG CRC"),
        );
        let mut hasher = crc32fast::Hasher::new();
        hasher.update(&kind);
        hasher.update(data);
        if stored_crc != hasher.finalize() {
            bail!(crc_error.to_owned());
        }
    }

    Ok(PngChunk {
        offset,
        total_size: chunk_end - offset,
        kind,
        data,
    })
}

fn read_png_chunk<'a>(
    png: &'a [u8],
    offset: usize,
    header_error: &str,
    length_error: &str,
    crc_error: &str,
) -> Result<PngChunk<'a>> {
    read_png_chunk_checked(png, offset, header_error, length_error, crc_error, true)
}

fn require_png_signature(png: &[u8], message: &str) -> Result<()> {
    if !png.starts_with(PNG_SIGNATURE) {
        bail!(message.to_owned());
    }
    Ok(())
}

fn read_required_ihdr(png: &[u8]) -> Result<PngChunk<'_>> {
    require_png_signature(png, "PNG Error: Invalid PNG signature.")?;
    let ihdr = read_png_chunk(
        png,
        PNG_HEADER_SIZE,
        "PNG Error: Corrupt IHDR chunk header.",
        "PNG Error: Corrupt IHDR chunk length.",
        "PNG Error: Corrupt IHDR chunk CRC.",
    )?;
    if ihdr.kind != TYPE_IHDR || ihdr.data.len() != IHDR_DATA_SIZE {
        bail!("PNG Error: Missing or corrupt IHDR chunk.");
    }
    Ok(ihdr)
}

fn is_apng_chunk(kind: [u8; 4]) -> bool {
    kind == TYPE_ACTL || kind == TYPE_FCTL || kind == TYPE_FDAT
}

/// PNG spec 5.4: chunk type bytes must be ASCII letters [A-Za-z], and the
/// reserved bit (bit 5 of byte 2) must be 0 (uppercase).
fn is_valid_chunk_type(kind: [u8; 4]) -> bool {
    kind.iter().all(|b| b.is_ascii_alphabetic()) && (kind[2] & 0x20 == 0)
}

const COLOR_CHUNKS: [[u8; 4]; 8] = [
    TYPE_CHRM, TYPE_GAMA, TYPE_ICCP, TYPE_SRGB, TYPE_SBIT, TYPE_CICP, TYPE_MDCV, TYPE_CLLI,
];

fn keep_color_metadata(kind: [u8; 4], mastodon: bool) -> bool {
    COLOR_CHUNKS.contains(&kind) && !(mastodon && matches!(kind, TYPE_ICCP | TYPE_SRGB))
}

/// sBIT's length is fixed by the image's color type (PNG spec 11.3.3). Zero for
/// a color type that has no valid sBIT, which the IHDR checks have already ruled
/// out by the time this runs.
fn sbit_length_for_color_type(color_type: u8) -> usize {
    match color_type {
        0 => 1,             // greyscale
        TRUECOLOR_RGB => 3, // truecolor
        INDEXED_PLTE => 3,  // indexed -- significance of the palette's RGB samples
        4 => 2,             // greyscale + alpha
        TRUECOLOR_RGBA => 4,
        _ => 0,
    }
}

/// PNG spec 11.3.3.3 / 11.3.4.2: Latin-1 printable characters (0x20-0x7E,
/// 0xA1-0xFF), 1-79 bytes, no leading, trailing, or consecutive spaces.
fn is_valid_png_profile_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 79 || name[0] == b' ' || name[name.len() - 1] == b' ' {
        return false;
    }
    let mut previous_space = false;
    for &b in name {
        let printable = (0x20..=0x7E).contains(&b) || b >= 0xA1;
        if !printable || (b == b' ' && previous_space) {
            return false;
        }
        previous_space = b == b' ';
    }
    true
}

/// Every color-metadata chunk pdvrdt keeps is copied into the output verbatim,
/// byte range and all. The `png` crate never surfaces them and read_png_chunk
/// only checks the CRC, so without this a cover can hand pdvrdt a malformed
/// chunk that it then faithfully re-emits -- producing an image that fails PNG
/// validators through no fault of the payload, and giving the cover an
/// unvalidated channel for planting arbitrary bytes in whatever gets shared.
/// Each chunk's length (and, where it is cheap, its contents) is checked against
/// the spec here, once, in the preflight both output paths run.
fn require_valid_color_metadata_chunk(
    chunk: &PngChunk,
    color_type: u8,
    bit_depth: u8,
) -> Result<()> {
    let require_length = |expected: usize, name: &str| -> Result<()> {
        if chunk.data.len() != expected {
            bail!(
                "PNG Error: Invalid color metadata. {} chunk must be {} bytes.",
                name,
                expected
            );
        }
        Ok(())
    };

    match chunk.kind {
        TYPE_CHRM => require_length(32, "cHRM")?,
        TYPE_GAMA => {
            require_length(4, "gAMA")?;
            if u32::from_be_bytes(chunk.data[..4].try_into().expect("four-byte gAMA")) == 0 {
                bail!("PNG Error: Invalid color metadata. gAMA value must be non-zero.");
            }
        }
        TYPE_CICP => require_length(4, "cICP")?,
        TYPE_MDCV => require_length(24, "mDCV")?,
        TYPE_CLLI => require_length(8, "cLLI")?,
        TYPE_SRGB => {
            require_length(1, "sRGB")?;
            if chunk.data[0] > 3 {
                bail!("PNG Error: Invalid color metadata. sRGB rendering intent must be 0-3.");
            }
        }
        TYPE_SBIT => {
            let expected = sbit_length_for_color_type(color_type);
            if expected == 0 || chunk.data.len() != expected {
                bail!(
                    "PNG Error: Invalid color metadata. sBIT chunk must be {} bytes for color type {}.",
                    expected,
                    color_type
                );
            }
            // A palette's entries are 8-bit samples whatever the image's bit
            // depth, which is only the width of the index.
            let sample_bits = if color_type == INDEXED_PLTE {
                8
            } else {
                bit_depth
            };
            if chunk
                .data
                .iter()
                .any(|&significant_bits| significant_bits == 0 || significant_bits > sample_bits)
            {
                bail!(
                    "PNG Error: Invalid color metadata. sBIT significant-bit counts must be 1-{}.",
                    sample_bits
                );
            }
        }
        TYPE_ICCP => {
            // Profile name (1-79 bytes), NUL, compression method, deflate stream.
            match chunk.data.iter().position(|&b| b == 0) {
                Some(name_length) if (1..=79).contains(&name_length) => {
                    if !is_valid_png_profile_name(&chunk.data[..name_length]) {
                        bail!(
                            "PNG Error: Invalid color metadata. iCCP profile name contains invalid characters or spacing."
                        );
                    }
                    if chunk.data.len() < name_length + 3 {
                        bail!("PNG Error: Invalid color metadata. iCCP chunk carries no compressed profile.");
                    }
                    if chunk.data[name_length + 1] != 0 {
                        bail!("PNG Error: Invalid color metadata. iCCP compression method must be 0 (deflate).");
                    }
                    match zlib_validate_span_bounded(
                        &chunk.data[name_length + 2..],
                        MAX_MASTODON_PROFILE_BYTES,
                    ) {
                        Ok(0) => {
                            bail!("PNG Error: Invalid color metadata. iCCP compressed profile is empty.")
                        }
                        Ok(_) => {}
                        Err(_) => {
                            bail!("PNG Error: Invalid color metadata. iCCP compressed profile is not a valid zlib stream.")
                        }
                    }
                }
                _ => bail!(
                    "PNG Error: Invalid color metadata. iCCP profile name must be 1-79 bytes followed by a null separator."
                ),
            }
        }
        _ => {}
    }
    Ok(())
}

fn channels_for_color_type(color_type: u8) -> Result<usize> {
    match color_type {
        0 => Ok(1),
        TRUECOLOR_RGB => Ok(3),
        INDEXED_PLTE => Ok(1),
        4 => Ok(2),
        TRUECOLOR_RGBA => Ok(4),
        _ => bail!("PNG Error: Unsupported PNG color type."),
    }
}

fn valid_bit_depth(bit_depth: u8, color_type: u8) -> bool {
    match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        TRUECOLOR_RGB => matches!(bit_depth, 8 | 16),
        INDEXED_PLTE => matches!(bit_depth, 1 | 2 | 4 | 8),
        4 | TRUECOLOR_RGBA => matches!(bit_depth, 8 | 16),
        _ => false,
    }
}

/// Bytes the decoder inflates the IDAT stream into for a single (sub-)image: one
/// filter byte plus a byte-padded row of samples, per row.
fn filtered_image_bytes(width: usize, height: usize, bits_per_pixel: usize) -> Result<usize> {
    const OVERFLOW_ERROR: &str = "PNG Error: Inflated image size overflow.";
    if width == 0 || height == 0 {
        return Ok(0);
    }
    let row_bits = checked_mul(width, bits_per_pixel, OVERFLOW_ERROR)?;
    let row_bytes = checked_add(row_bits / 8, usize::from(row_bits % 8 != 0), OVERFLOW_ERROR)?;
    checked_mul(
        checked_add(row_bytes, 1, OVERFLOW_ERROR)?,
        height,
        OVERFLOW_ERROR,
    )
}

/// Total inflated size, honouring the interlace method. Adam7 splits the image
/// into seven sub-images, each with its own byte-padded rows and its own filter
/// byte per row, which comes to *more* than the non-interlaced layout (~1.875x
/// the filter bytes, plus per-pass row padding). Using the non-interlaced formula
/// for an interlaced cover would therefore under-count and let the safety limit
/// be exceeded, so each pass is measured.
fn inflated_image_bytes(
    width: usize,
    height: usize,
    bits_per_pixel: usize,
    interlace_method: u8,
) -> Result<usize> {
    const OVERFLOW_ERROR: &str = "PNG Error: Inflated image size overflow.";
    if interlace_method == 0 {
        return filtered_image_bytes(width, height, bits_per_pixel);
    }

    // Adam7 pass origins and strides (PNG spec, 4.7 "Interlaced data order").
    const X_START: [usize; 7] = [0, 4, 0, 2, 0, 1, 0];
    const Y_START: [usize; 7] = [0, 0, 4, 0, 2, 0, 1];
    const X_STEP: [usize; 7] = [8, 8, 4, 4, 2, 2, 1];
    const Y_STEP: [usize; 7] = [8, 8, 8, 4, 4, 2, 2];

    let mut total = 0usize;
    for pass in 0..7 {
        if width <= X_START[pass] || height <= Y_START[pass] {
            continue; // Empty pass: no rows, so no filter bytes either.
        }
        let pass_width = (width - X_START[pass]).div_ceil(X_STEP[pass]);
        let pass_height = (height - Y_START[pass]).div_ceil(Y_STEP[pass]);
        total = checked_add(
            total,
            filtered_image_bytes(pass_width, pass_height, bits_per_pixel)?,
            OVERFLOW_ERROR,
        )?;
    }
    Ok(total)
}

/// Validate the data that the pixel decoder will consume, before its allocations.
///
/// `png` 0.17's IHDR-derived inflation limit is only an allocation hint: it is
/// discarded when the stream exceeds it. Its general byte limit does not cap
/// inflation either. A bounded streaming pass enforces the exact scanline size,
/// including packed samples and Adam7, and validates palettes the crate accepts
/// without checking their lengths. The cover repair path uses this same pass.
pub(crate) fn require_valid_png_decode(png: &[u8]) -> Result<()> {
    let preflight = geometry_within_decode_limit(png)?;
    inspect_idat_stream(png, &preflight).map(|_| ())
}

fn require_valid_palette(chunk: &PngChunk<'_>, color_type: u8, bit_depth: u8) -> Result<()> {
    let length = chunk.data.len();
    if !(3..=768).contains(&length)
        || !length.is_multiple_of(3)
        || (color_type == INDEXED_PLTE && length / 3 > (1usize << bit_depth))
    {
        bail!("PNG Error: invalid PLTE size.");
    }
    Ok(())
}

/// The largest file a PNG with this geometry can reasonably be, from its first
/// bytes (the signature and IHDR): its filtered scanlines, a quarter over for a
/// poor encoder, and 1 MiB for tiny images, PLTE and odd chunking. The same bound
/// as the C++ build's `decodeInputBound`.
pub(crate) fn decode_input_bound(png_head: &[u8]) -> Result<usize> {
    let inflated_size = geometry_within_decode_limit(png_head)?.inflated_size;
    Ok(inflated_size + inflated_size / 4 + 1024 * 1024)
}

fn geometry_within_decode_limit(png: &[u8]) -> Result<PngPreflight> {
    let ihdr = read_required_ihdr(png)?;

    let width = u32::from_be_bytes(ihdr.data[0..4].try_into().expect("IHDR width"));
    let height = u32::from_be_bytes(ihdr.data[4..8].try_into().expect("IHDR height"));
    let bit_depth = ihdr.data[8];
    let color_type = ihdr.data[9];
    let compression_method = ihdr.data[10];
    let filter_method = ihdr.data[11];
    let interlace_method = ihdr.data[12];

    if width == 0
        || height == 0
        || compression_method != 0
        || filter_method != 0
        || !matches!(interlace_method, 0 | 1)
        || !valid_bit_depth(bit_depth, color_type)
    {
        bail!("PNG Error: Invalid IHDR metadata.");
    }

    let width_usize = width as usize;
    let height_usize = height as usize;
    let pixel_count = checked_mul(
        width_usize,
        height_usize,
        "PNG Error: Pixel count overflow.",
    )?;
    let decoded_rgba_size = checked_mul(pixel_count, 4, "PNG Error: Decoded image size overflow.")?;
    if decoded_rgba_size > MAX_DECODE_BYTES {
        bail!("PNG Error: Decoded image exceeds safety limit.");
    }

    let bits_per_pixel = checked_mul(
        channels_for_color_type(color_type)?,
        bit_depth as usize,
        "PNG Error: Scanline size overflow.",
    )?;
    let inflated_size =
        inflated_image_bytes(width_usize, height_usize, bits_per_pixel, interlace_method)?;
    if inflated_size > MAX_DECODE_BYTES {
        bail!("PNG Error: Inflated image exceeds safety limit.");
    }

    Ok(PngPreflight {
        old_idat: false,
        old_iccp: false,
        end: png.len(),
        width,
        height,
        color_type,
        bit_depth,
        inflated_size,
    })
}

/// Cover-image dimension policy for the mode in use. Read straight from IHDR so
/// an oversized cover is named as such before anything else weighs in: the same
/// image would otherwise trip the decoder's byte ceiling first and be reported as
/// a generic safety-limit failure, which says nothing about what to do about it.
fn require_cover_dimensions_within_limit(png: &[u8], max_dimension: u32) -> Result<()> {
    let ihdr = read_required_ihdr(png)?;

    let width = u32::from_be_bytes(ihdr.data[0..4].try_into().expect("IHDR width"));
    let height = u32::from_be_bytes(ihdr.data[4..8].try_into().expect("IHDR height"));

    if width > max_dimension || height > max_dimension {
        bail!(
            "Image File Error: Cover image dimensions of {width}x{height} exceed the maximum of {max_dimension}x{max_dimension} for this conceal mode."
        );
    }
    Ok(())
}

fn preflight_png(png: &[u8], max_cover_dimension: u32) -> Result<PngPreflight> {
    const MIN_PNG_SIZE: usize = PNG_HEADER_SIZE + CHUNK_OVERHEAD + IHDR_DATA_SIZE + CHUNK_OVERHEAD;
    if png.len() < MIN_PNG_SIZE {
        bail!("PNG Error: File too small to contain valid PNG structure.");
    }

    // Mode policy first, so it owns the error message for an oversized cover.
    require_cover_dimensions_within_limit(png, max_cover_dimension)?;

    let ihdr = read_required_ihdr(png)?;
    // read_required_ihdr has already fixed the length at IHDR_DATA_SIZE.
    let mut geometry = geometry_within_decode_limit(png)?;
    let ihdr_bit_depth = geometry.bit_depth;
    let ihdr_color_type = geometry.color_type;
    let mut pos = ihdr.offset + ihdr.total_size;
    let mut has_iend = false;
    let mut seen_color = [false; COLOR_CHUNKS.len()];
    let mut seen_plte = false;
    let mut seen_trns = false;
    let mut has_iccp = false;
    let mut has_srgb = false;
    let mut seen_idat = false;

    while pos < png.len() {
        let chunk = read_png_chunk(
            png,
            pos,
            "PNG Error: Corrupt PNG chunk header.",
            "PNG Error: Corrupt PNG chunk length.",
            "PNG Error: Corrupt PNG chunk CRC.",
        )?;

        if !is_valid_chunk_type(chunk.kind) {
            bail!("PNG Error: Invalid chunk type name.");
        }
        if is_apng_chunk(chunk.kind) {
            bail!("PNG Error: APNG covers are not supported.");
        }
        if chunk.kind == TYPE_IDAT {
            geometry.old_idat |= looks_like_pdvrdt_idat(chunk.data);
            seen_idat = true;
        } else if seen_idat && (chunk.kind == TYPE_PLTE || chunk.kind == TYPE_TRNS) {
            // PNG spec 5.6: both must precede the image data. Decoders disagree on
            // what a late one means, and keeping it would split the IDAT run the
            // default-mode payload chunk is appended to.
            bail!("PNG Error: Invalid chunk order. PLTE/tRNS chunk found after image data.");
        }
        if chunk.kind == TYPE_IHDR {
            bail!("PNG Error: Corrupt PNG structure. Duplicate IHDR.");
        }
        if chunk.kind == TYPE_PLTE {
            if matches!(ihdr_color_type, 0 | 4) {
                bail!("PNG Error: Invalid PNG structure. PLTE chunk is not allowed for grayscale images.");
            }
            if seen_plte {
                bail!("PNG Error: Invalid PNG structure. Duplicate PLTE chunk.");
            }
            seen_plte = true;
            require_valid_palette(&chunk, ihdr_color_type, ihdr_bit_depth)?;
        }
        if chunk.kind == TYPE_TRNS {
            if seen_trns {
                bail!("PNG Error: Invalid PNG structure. Duplicate tRNS chunk.");
            }
            if ihdr_color_type == INDEXED_PLTE && !seen_plte {
                bail!("PNG Error: Invalid chunk order. tRNS chunk must appear after PLTE.");
            }
            seen_trns = true;
        }
        if let Some(index) = COLOR_CHUNKS.iter().position(|kind| *kind == chunk.kind) {
            if seen_plte || seen_idat {
                bail!("PNG Error: Color metadata must precede PLTE and IDAT.");
            }
            if seen_color[index] && !matches!(chunk.kind, TYPE_ICCP | TYPE_SRGB) {
                bail!("PNG Error: Invalid color metadata. Duplicate color chunk.");
            }
            seen_color[index] = true;
            require_valid_color_metadata_chunk(&chunk, ihdr_color_type, ihdr_bit_depth)?;
        }
        if chunk.kind == TYPE_ICCP {
            if has_iccp || has_srgb {
                bail!(
                    "PNG Error: Invalid color metadata. Duplicate iCCP or conflicting sRGB chunk."
                );
            }
            geometry.old_iccp = looks_like_pdvrdt_iccp(chunk.data);
            has_iccp = true;
        } else if chunk.kind == TYPE_SRGB {
            if has_srgb || has_iccp {
                bail!(
                    "PNG Error: Invalid color metadata. Duplicate sRGB or conflicting iCCP chunk."
                );
            }
            has_srgb = true;
        }

        if chunk.kind == TYPE_IEND {
            if !chunk.data.is_empty() {
                bail!("PNG Error: Corrupt PNG structure. Invalid IEND.");
            }
            geometry.end = pos + chunk.total_size;
            has_iend = true;
            break;
        }
        pos = checked_add(
            pos,
            chunk.total_size,
            "PNG Error: Corrupt PNG chunk length.",
        )?;
    }
    if !has_iend {
        bail!("PNG Error: Missing IEND chunk.");
    }

    Ok(geometry)
}

fn looks_like_pdvrdt_idat(chunk_data: &[u8]) -> bool {
    chunk_data.starts_with(PDVRDT_IDAT_PREFIX)
        && has_pdvrdt_profile_markers(&chunk_data[PDVRDT_IDAT_PREFIX.len()..], &DEFAULT_OFFSETS)
}

/// A previous pdvrdt Mastodon payload must be removed when its image is reused as
/// a cover, while a genuine ICC profile must be preserved. find_pdvrdt_iccp_payload()
/// is the shared decision the recover side uses, so the two can never disagree.
fn looks_like_pdvrdt_iccp(chunk_data: &[u8]) -> bool {
    find_pdvrdt_iccp_payload(chunk_data).is_some()
}

struct IdatStreamInfo {
    consumed: usize,
    total: usize,
}

/// Inspect concatenated IDAT data without retaining its decompressed contents.
/// At most one byte beyond IHDR's exact filtered size is ever produced: the
/// sentinel detects overflow while allowing an exact-size stream's trailer to
/// finish. Bytes after a complete, correctly sized stream are repairable; a
/// truncated, short, or overexpanded stream is not.
fn inspect_idat_stream(png: &[u8], preflight: &PngPreflight) -> Result<IdatStreamInfo> {
    let expected = preflight.inflated_size;
    let mut decompress = flate2::Decompress::new(true);
    let mut scratch = vec![0u8; (expected + 1).min(64 * 1024)];
    let mut stream_ended = false;
    let mut consumed_total = 0usize;
    let mut idat_total = 0usize;
    let mut has_iend = false;

    let ihdr = read_required_ihdr(png)?;
    let mut pos = ihdr.offset + ihdr.total_size;
    while pos < png.len() {
        let chunk = read_png_chunk(
            png,
            pos,
            "PNG Error: Corrupt PNG chunk header.",
            "PNG Error: Corrupt PNG chunk length.",
            "PNG Error: Corrupt PNG chunk CRC.",
        )?;

        if !is_valid_chunk_type(chunk.kind) {
            bail!("PNG Error: Invalid chunk type name.");
        }
        if chunk.kind == TYPE_PLTE {
            require_valid_palette(&chunk, preflight.color_type, preflight.bit_depth)?;
        }
        if chunk.kind == TYPE_IDAT {
            idat_total = checked_add(
                idat_total,
                chunk.data.len(),
                "PNG Error: IDAT size overflow.",
            )?;
            let mut offset = 0usize;
            while !stream_ended {
                let consumed_before = decompress.total_in();
                let produced_before = decompress.total_out();
                let output_space = scratch.len().min(expected - produced_before as usize + 1);
                let status = decompress
                    .decompress(
                        &chunk.data[offset..],
                        &mut scratch[..output_space],
                        flate2::FlushDecompress::None,
                    )
                    .map_err(|_| anyhow!("PNG decode error: corrupt image data stream."))?;
                if decompress.total_out() > expected as u64 {
                    bail!("PNG decode error: inflated image exceeds IHDR scanline size.");
                }
                let consumed = (decompress.total_in() - consumed_before) as usize;
                let produced = (decompress.total_out() - produced_before) as usize;
                offset += consumed;
                consumed_total += consumed;
                if status == flate2::Status::StreamEnd {
                    stream_ended = true;
                } else if consumed == 0 && produced == 0 {
                    if offset < chunk.data.len() {
                        bail!("PNG decode error: image data stream made no progress.");
                    }
                    break;
                } else if offset == chunk.data.len() && produced < output_space {
                    // A full output buffer may leave pending output even when
                    // this chunk's input is exhausted. Drain it before waiting
                    // for the next IDAT, preserving a split zlib trailer.
                    break;
                }
            }
        }

        if chunk.kind == TYPE_IEND {
            if !chunk.data.is_empty() {
                bail!("PNG Error: Corrupt PNG structure. Invalid IEND.");
            }
            has_iend = true;
            break;
        }
        pos = checked_add(
            pos,
            chunk.total_size,
            "PNG Error: Corrupt PNG chunk length.",
        )?;
    }

    if !has_iend {
        bail!("PNG Error: Missing IEND chunk.");
    }
    if !stream_ended {
        bail!("PNG decode error: incomplete image data stream.");
    }
    if decompress.total_out() != expected as u64 {
        bail!("PNG decode error: inflated image does not match IHDR scanline size.");
    }
    Ok(IdatStreamInfo {
        consumed: consumed_total,
        total: idat_total,
    })
}

/// Drop bytes after the exact-size PNG zlib stream so cover reuse does not copy
/// foreign data into a new output. The bounded inspection also protects the
/// pixel decoder from streams whose output disagrees with their IHDR geometry.
fn strip_trailing_idat_data(png: &mut Vec<u8>) -> Result<bool> {
    let preflight = geometry_within_decode_limit(png)?;
    let stream = inspect_idat_stream(png, &preflight)?;
    let consumed_total = stream.consumed;
    if consumed_total == stream.total {
        return Ok(false);
    }
    let ihdr = read_required_ihdr(png)?;
    let first_chunk_pos = ihdr.offset + ihdr.total_size;

    // Rebuild, keeping only the first `consumed_total` bytes of IDAT payload.
    let mut kept = 0usize;
    let mut rebuilt = Vec::new();
    rebuilt
        .try_reserve_exact(png.len())
        .context("PNG Error: Unable to allocate repaired PNG.")?;
    rebuilt.extend_from_slice(&png[..first_chunk_pos]);

    let mut pos = first_chunk_pos;
    while pos < png.len() {
        let chunk = read_png_chunk(
            png,
            pos,
            "PNG Error: Corrupt PNG chunk header.",
            "PNG Error: Corrupt PNG chunk length.",
            "PNG Error: Corrupt PNG chunk CRC.",
        )?;
        let is_iend = chunk.kind == TYPE_IEND;

        if chunk.kind != TYPE_IDAT {
            rebuilt.extend_from_slice(&png[chunk.offset..chunk.offset + chunk.total_size]);
        } else {
            let take = (consumed_total - kept).min(chunk.data.len());
            kept += take;
            if take == chunk.data.len() {
                rebuilt.extend_from_slice(&png[chunk.offset..chunk.offset + chunk.total_size]);
            } else if take > 0 {
                // Partial chunk: re-emit it with a corrected length and CRC.
                rebuilt.extend_from_slice(&(take as u32).to_be_bytes());
                rebuilt.extend_from_slice(&TYPE_IDAT);
                rebuilt.extend_from_slice(&chunk.data[..take]);
                let mut hasher = crc32fast::Hasher::new();
                hasher.update(&TYPE_IDAT);
                hasher.update(&chunk.data[..take]);
                rebuilt.extend_from_slice(&hasher.finalize().to_be_bytes());
            }
        }

        if is_iend {
            break;
        }
        pos = checked_add(
            pos,
            chunk.total_size,
            "PNG Error: Corrupt PNG chunk length.",
        )?;
    }

    *png = rebuilt;
    Ok(true)
}

/// Keep only the chunks `keep` accepts, compacting `png` in place and dropping
/// anything after IEND. Every write lands at or behind the chunk being read,
/// so no second copy of the image is needed.
fn compact_chunks_after_ihdr_checked<F>(
    png: &mut Vec<u8>,
    first_chunk_pos: usize,
    mut keep: F,
    verify_crc: bool,
) -> Result<()>
where
    F: FnMut([u8; 4], &[u8]) -> bool,
{
    if first_chunk_pos > png.len() {
        bail!("PNG Error: Corrupt PNG chunk header.");
    }

    let mut pos = first_chunk_pos;
    let mut write_pos = first_chunk_pos;
    let mut has_iend = false;
    while pos < png.len() {
        let (offset, total_size, kind, kept) = {
            let chunk = read_png_chunk_checked(
                png,
                pos,
                "PNG Error: Corrupt PNG chunk header.",
                "PNG Error: Corrupt PNG chunk length.",
                "PNG Error: Corrupt PNG chunk CRC.",
                verify_crc,
            )?;
            if chunk.kind == TYPE_IEND && !chunk.data.is_empty() {
                bail!("PNG Error: Corrupt PNG structure. Invalid IEND.");
            }
            (
                chunk.offset,
                chunk.total_size,
                chunk.kind,
                keep(chunk.kind, chunk.data),
            )
        };
        if kept {
            if write_pos != offset {
                png.copy_within(offset..offset + total_size, write_pos);
            }
            write_pos += total_size;
        }

        pos = checked_add(pos, total_size, "PNG Error: Corrupt PNG chunk length.")?;
        if kind == TYPE_IEND {
            has_iend = true;
            break;
        }
    }
    if !has_iend {
        bail!("PNG Error: Missing IEND chunk.");
    }

    png.truncate(write_pos);
    Ok(())
}

fn compact_chunks_after_ihdr<F>(png: &mut Vec<u8>, first_chunk_pos: usize, keep: F) -> Result<()>
where
    F: FnMut([u8; 4], &[u8]) -> bool,
{
    compact_chunks_after_ihdr_checked(png, first_chunk_pos, keep, true)
}

/// Reduce `png`, in place, to the chunks pixel decoding uses: every critical
/// chunk (so an unknown critical chunk is still refused by the decoder) plus
/// tRNS.
pub(crate) fn retain_pixel_decode_chunks_checked(png: &mut Vec<u8>, verify_crc: bool) -> Result<()> {
    let ihdr = read_required_ihdr(png)?;
    let first_chunk_pos = ihdr.offset + ihdr.total_size;
    // Bit 5 of the first type byte clear (an uppercase letter) marks a critical
    // chunk (PNG spec 5.4).
    compact_chunks_after_ihdr_checked(
        png,
        first_chunk_pos,
        |kind, _| kind[0] & 0x20 == 0 || kind == TYPE_TRNS,
        verify_crc,
    )
}

#[cfg(test)]
pub(crate) fn retain_pixel_decode_chunks(png: &mut Vec<u8>) -> Result<()> {
    retain_pixel_decode_chunks_checked(png, true)
}

pub(crate) struct FastDecodedPng {
    pub(crate) pixels: Vec<u8>,
    pub(crate) width: u32,
    pub(crate) height: u32,
    pub(crate) color_type: u8,
}

pub(crate) enum FastDecodeOutcome {
    Decoded(FastDecodedPng),
    Fallback,
}

#[inline(always)]
fn paeth_predictor_scalar(a: i32, b: i32, c: i32) -> u8 {
    let pa = (b - c).abs();
    let pb = (a - c).abs();
    let pc = (a + b - c - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.1")]
unsafe fn unfilter_truecolor8_in_place_sse41<const BPP: usize>(
    base: &mut [u8],
    width: usize,
    height: usize,
) {
    use std::arch::x86_64::*;

    #[inline(always)]
    unsafe fn load_px(ptr: *const u8) -> __m128i {
        let mut word = 0u32;
        std::ptr::copy_nonoverlapping(ptr, &mut word as *mut u32 as *mut u8, 4);
        _mm_cvtepu8_epi16(_mm_cvtsi32_si128(word as i32))
    }

    #[inline(always)]
    unsafe fn store_px<const BPP: usize>(ptr: *mut u8, v16: __m128i, mask_ff: __m128i) {
        let v8 = _mm_packus_epi16(_mm_and_si128(v16, mask_ff), _mm_setzero_si128());
        let word = _mm_cvtsi128_si32(v8) as u32;
        if BPP == 4 {
            std::ptr::copy_nonoverlapping(&word as *const u32 as *const u8, ptr, 4);
        } else {
            *ptr = word as u8;
            *ptr.add(1) = (word >> 8) as u8;
            *ptr.add(2) = (word >> 16) as u8;
        }
    }

    let stride = width * BPP;
    let mask_ff = _mm_set1_epi16(0xFF);
    let simd_pixels = if BPP == 4 || width == 0 {
        width
    } else {
        width - 1
    };
    let ptr = base.as_mut_ptr();

    for y in 0..height {
        let src = ptr.add(y * (stride + 1) + 1);
        let filter = *ptr.add(y * (stride + 1));
        let cur = ptr.add(y * stride);
        let prev = if y > 0 { cur.sub(stride) } else { std::ptr::null() };

        match filter {
            0 => std::ptr::copy(src, cur, stride),
            1 => {
                let mut a = _mm_setzero_si128();
                for x in 0..simd_pixels {
                    let d = load_px(src.add(x * BPP));
                    a = _mm_and_si128(_mm_add_epi16(a, d), mask_ff);
                    store_px::<BPP>(cur.add(x * BPP), a, mask_ff);
                }
                for x in simd_pixels..width {
                    let off = x * BPP;
                    for c in 0..BPP {
                        let left = if x > 0 { *cur.add(off + c - BPP) } else { 0 };
                        *cur.add(off + c) = (*src.add(off + c)).wrapping_add(left);
                    }
                }
            }
            2 => {
                if !prev.is_null() {
                    let mut i = 0usize;
                    while i + 16 <= stride {
                        let s = _mm_loadu_si128(src.add(i) as *const __m128i);
                        let p = _mm_loadu_si128(prev.add(i) as *const __m128i);
                        _mm_storeu_si128(cur.add(i) as *mut __m128i, _mm_add_epi8(s, p));
                        i += 16;
                    }
                    while i < stride {
                        *cur.add(i) = (*src.add(i)).wrapping_add(*prev.add(i));
                        i += 1;
                    }
                } else {
                    std::ptr::copy(src, cur, stride);
                }
            }
            3 => {
                if !prev.is_null() {
                    let mut a = _mm_setzero_si128();
                    for x in 0..simd_pixels {
                        let b = load_px(prev.add(x * BPP));
                        let d = load_px(src.add(x * BPP));
                        let avg = _mm_srli_epi16(_mm_add_epi16(a, b), 1);
                        a = _mm_and_si128(_mm_add_epi16(d, avg), mask_ff);
                        store_px::<BPP>(cur.add(x * BPP), a, mask_ff);
                    }
                    for x in simd_pixels..width {
                        let off = x * BPP;
                        for c in 0..BPP {
                            let left = if x > 0 {
                                u16::from(*cur.add(off + c - BPP))
                            } else {
                                0
                            };
                            let up = u16::from(*prev.add(off + c));
                            *cur.add(off + c) =
                                (*src.add(off + c)).wrapping_add(((left + up) >> 1) as u8);
                        }
                    }
                } else {
                    for i in 0..BPP.min(stride) {
                        *cur.add(i) = *src.add(i);
                    }
                    for i in BPP..stride {
                        *cur.add(i) = (*src.add(i)).wrapping_add(*cur.add(i - BPP) >> 1);
                    }
                }
            }
            4 => {
                if !prev.is_null() {
                    let mut a = _mm_setzero_si128();
                    let mut c = _mm_setzero_si128();
                    for x in 0..simd_pixels {
                        let b = load_px(prev.add(x * BPP));
                        let d = load_px(src.add(x * BPP));
                        let pa = _mm_abs_epi16(_mm_sub_epi16(b, c));
                        let pb = _mm_abs_epi16(_mm_sub_epi16(a, c));
                        let pc = _mm_abs_epi16(_mm_sub_epi16(
                            _mm_add_epi16(a, b),
                            _mm_add_epi16(c, c),
                        ));
                        let pb_lt_pa = _mm_cmpgt_epi16(pa, pb);
                        let near = _mm_blendv_epi8(a, b, pb_lt_pa);
                        let near_d = _mm_min_epi16(pa, pb);
                        let pc_lt = _mm_cmpgt_epi16(near_d, pc);
                        let pred = _mm_blendv_epi8(near, c, pc_lt);
                        a = _mm_and_si128(_mm_add_epi16(d, pred), mask_ff);
                        c = b;
                        store_px::<BPP>(cur.add(x * BPP), a, mask_ff);
                    }
                    for x in simd_pixels..width {
                        let off = x * BPP;
                        for ch in 0..BPP {
                            let aa = if x > 0 {
                                i32::from(*cur.add(off + ch - BPP))
                            } else {
                                0
                            };
                            let bb = i32::from(*prev.add(off + ch));
                            let cc = if x > 0 {
                                i32::from(*prev.add(off + ch - BPP))
                            } else {
                                0
                            };
                            *cur.add(off + ch) =
                                (*src.add(off + ch)).wrapping_add(paeth_predictor_scalar(aa, bb, cc));
                        }
                    }
                } else {
                    for i in 0..BPP.min(stride) {
                        *cur.add(i) = *src.add(i);
                    }
                    for i in BPP..stride {
                        *cur.add(i) = (*src.add(i)).wrapping_add(*cur.add(i - BPP));
                    }
                }
            }
            _ => {}
        }
    }
}

fn unfilter_truecolor8_in_place_scalar<const BPP: usize>(
    base: &mut [u8],
    width: usize,
    height: usize,
) {
    let stride = width * BPP;
    for y in 0..height {
        let src_start = y * (stride + 1);
        let filter = base[src_start];
        let src_off = src_start + 1;
        let cur_off = y * stride;
        match filter {
            0 => base.copy_within(src_off..src_off + stride, cur_off),
            1 => {
                for i in 0..BPP.min(stride) {
                    base[cur_off + i] = base[src_off + i];
                }
                for i in BPP..stride {
                    base[cur_off + i] = base[src_off + i].wrapping_add(base[cur_off + i - BPP]);
                }
            }
            2 => {
                if y > 0 {
                    let prev_off = cur_off - stride;
                    for i in 0..stride {
                        base[cur_off + i] = base[src_off + i].wrapping_add(base[prev_off + i]);
                    }
                } else {
                    base.copy_within(src_off..src_off + stride, cur_off);
                }
            }
            3 => {
                if y > 0 {
                    let prev_off = cur_off - stride;
                    for i in 0..BPP.min(stride) {
                        base[cur_off + i] =
                            base[src_off + i].wrapping_add(base[prev_off + i] >> 1);
                    }
                    for i in BPP..stride {
                        let avg =
                            ((u16::from(base[cur_off + i - BPP]) + u16::from(base[prev_off + i]))
                                >> 1) as u8;
                        base[cur_off + i] = base[src_off + i].wrapping_add(avg);
                    }
                } else {
                    for i in 0..BPP.min(stride) {
                        base[cur_off + i] = base[src_off + i];
                    }
                    for i in BPP..stride {
                        base[cur_off + i] =
                            base[src_off + i].wrapping_add(base[cur_off + i - BPP] >> 1);
                    }
                }
            }
            4 => {
                if y > 0 {
                    let prev_off = cur_off - stride;
                    for i in 0..BPP.min(stride) {
                        base[cur_off + i] = base[src_off + i].wrapping_add(base[prev_off + i]);
                    }
                    for i in BPP..stride {
                        let pred = paeth_predictor_scalar(
                            i32::from(base[cur_off + i - BPP]),
                            i32::from(base[prev_off + i]),
                            i32::from(base[prev_off + i - BPP]),
                        );
                        base[cur_off + i] = base[src_off + i].wrapping_add(pred);
                    }
                } else {
                    for i in 0..BPP.min(stride) {
                        base[cur_off + i] = base[src_off + i];
                    }
                    for i in BPP..stride {
                        base[cur_off + i] =
                            base[src_off + i].wrapping_add(base[cur_off + i - BPP]);
                    }
                }
            }
            _ => {}
        }
    }
}

fn unfilter_truecolor8_in_place<const BPP: usize>(base: &mut [u8], width: usize, height: usize) {
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("sse4.1") {
        // SAFETY: SSE4.1 verified at runtime; `base` has length `height * (width * BPP + 1)`
        // and row y writes strictly behind unread row y source bytes.
        unsafe { unfilter_truecolor8_in_place_sse41::<BPP>(base, width, height) };
        return;
    }
    unfilter_truecolor8_in_place_scalar::<BPP>(base, width, height);
}

/// Fast single-pass PNG decode for non-interlaced 8-bit RGB/RGBA (and
/// validation-only non-palette/non-tRNS PNGs). Inflates once into one buffer
/// and unfilters in-place with SSE4.1 SIMD, avoiding the double inflation and
/// scalar unfiltering of `require_valid_png_decode` + `png::Decoder`.
/// Returns `Fallback` for uncommon formats or malformed inputs so the existing
/// path produces its exact error messages.
pub(crate) fn try_fast_decode_png(
    png: &[u8],
    discard: bool,
    crc_verified: bool,
) -> Result<FastDecodeOutcome> {
    if png.len() < PNG_HEADER_SIZE + CHUNK_OVERHEAD + IHDR_DATA_SIZE || !png.starts_with(PNG_SIGNATURE)
    {
        return Ok(FastDecodeOutcome::Fallback);
    }
    let Ok(ihdr) = read_png_chunk_checked(
        png,
        PNG_HEADER_SIZE,
        "header",
        "length",
        "crc",
        !crc_verified,
    ) else {
        return Ok(FastDecodeOutcome::Fallback);
    };
    if ihdr.kind != TYPE_IHDR || ihdr.data.len() != IHDR_DATA_SIZE {
        return Ok(FastDecodeOutcome::Fallback);
    }
    let width = u32::from_be_bytes(ihdr.data[0..4].try_into().expect("IHDR width"));
    let height = u32::from_be_bytes(ihdr.data[4..8].try_into().expect("IHDR height"));
    let bit_depth = ihdr.data[8];
    let color_type = ihdr.data[9];
    let compression = ihdr.data[10];
    let filter_method = ihdr.data[11];
    let interlace = ihdr.data[12];
    if width == 0
        || height == 0
        || compression != 0
        || filter_method != 0
        || interlace != 0
        || !valid_bit_depth(bit_depth, color_type)
        || color_type == INDEXED_PLTE
    {
        return Ok(FastDecodeOutcome::Fallback);
    }
    if !discard
        && (bit_depth != 8 || !matches!(color_type, 0 | TRUECOLOR_RGB | 4 | TRUECOLOR_RGBA))
    {
        return Ok(FastDecodeOutcome::Fallback);
    }

    let Ok(channels) = channels_for_color_type(color_type) else {
        return Ok(FastDecodeOutcome::Fallback);
    };
    let Ok(pixels) = checked_mul(width as usize, height as usize, "overflow") else {
        return Ok(FastDecodeOutcome::Fallback);
    };
    if checked_mul(pixels, 4, "overflow").map_or(true, |n| n > MAX_DECODE_BYTES) {
        return Ok(FastDecodeOutcome::Fallback);
    }
    let bpp_bits = channels * usize::from(bit_depth);
    let Ok(row_bits) = checked_mul(width as usize, bpp_bits, "overflow") else {
        return Ok(FastDecodeOutcome::Fallback);
    };
    let row_bytes = row_bits.div_ceil(8);
    let scanline_stride = row_bytes + 1;
    let Ok(filtered_size) = checked_mul(height as usize, scanline_stride, "overflow") else {
        return Ok(FastDecodeOutcome::Fallback);
    };
    if filtered_size > MAX_DECODE_BYTES {
        return Ok(FastDecodeOutcome::Fallback);
    }

    let mut idat_slices: Vec<&[u8]> = Vec::new();
    let mut idat_ended = false;
    let mut seen_iend = false;
    let mut pos = ihdr.offset + ihdr.total_size;
    while pos < png.len() {
        let Ok(chunk) =
            read_png_chunk_checked(png, pos, "header", "length", "crc", !crc_verified)
        else {
            return Ok(FastDecodeOutcome::Fallback);
        };
        if matches!(chunk.kind, TYPE_IHDR | TYPE_PLTE | TYPE_TRNS) {
            return Ok(FastDecodeOutcome::Fallback);
        }
        if chunk.kind == TYPE_IDAT {
            if idat_ended {
                return Ok(FastDecodeOutcome::Fallback);
            }
            idat_slices.push(chunk.data);
        } else if chunk.kind == TYPE_IEND {
            if !chunk.data.is_empty() {
                return Ok(FastDecodeOutcome::Fallback);
            }
            seen_iend = true;
            break;
        } else {
            if !idat_slices.is_empty() {
                idat_ended = true;
            }
            if !is_valid_chunk_type(chunk.kind) || chunk.kind[0] & 0x20 == 0 {
                return Ok(FastDecodeOutcome::Fallback);
            }
        }
        pos += chunk.total_size;
    }
    if !seen_iend || idat_slices.is_empty() {
        return Ok(FastDecodeOutcome::Fallback);
    }

    // Bounded single-pass inflate directly into the output buffer (or a 64 KiB
    // rolling scratch buffer when `discard == true`, keeping RSS tiny!).
    let mut decompress = flate2::Decompress::new(true);
    let mut stream_ended = false;

    if discard {
        let mut scratch = vec![0u8; (filtered_size + 1).min(64 * 1024)];
        let mut total_out = 0usize;
        for chunk in idat_slices {
            let mut off = 0usize;
            while !stream_ended {
                let in_before = decompress.total_in();
                let out_before = decompress.total_out();
                let space = scratch.len().min(filtered_size - total_out + 1);
                let Ok(status) = decompress.decompress(
                    &chunk[off..],
                    &mut scratch[..space],
                    flate2::FlushDecompress::None,
                ) else {
                    return Ok(FastDecodeOutcome::Fallback);
                };
                let consumed = (decompress.total_in() - in_before) as usize;
                let produced = (decompress.total_out() - out_before) as usize;
                if total_out + produced > filtered_size {
                    return Ok(FastDecodeOutcome::Fallback);
                }
                // Validate every scanline filter byte landing inside this chunk.
                let start = total_out;
                let end = total_out + produced;
                let mut next_filter = start.div_ceil(scanline_stride) * scanline_stride;
                while next_filter < end {
                    if scratch[next_filter - start] > 4 {
                        return Ok(FastDecodeOutcome::Fallback);
                    }
                    next_filter += scanline_stride;
                }
                total_out = end;
                off += consumed;
                if status == flate2::Status::StreamEnd {
                    stream_ended = true;
                } else if consumed == 0 && produced == 0 {
                    if off < chunk.len() {
                        return Ok(FastDecodeOutcome::Fallback);
                    }
                    break;
                } else if off == chunk.len() && produced < space {
                    break;
                }
            }
            if stream_ended && off < chunk.len() {
                return Ok(FastDecodeOutcome::Fallback);
            }
        }
        if !stream_ended || total_out != filtered_size {
            return Ok(FastDecodeOutcome::Fallback);
        }
        return Ok(FastDecodeOutcome::Decoded(FastDecodedPng {
            pixels: Vec::new(),
            width,
            height,
            color_type,
        }));
    }

    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(filtered_size)
        .map_err(|_| anyhow!("PNG Error: Unable to allocate decoded image."))?;
    buffer.resize(filtered_size, 0);
    let mut extra = [0u8; 1];
    let mut total_out = 0usize;
    for chunk in idat_slices {
        let mut off = 0usize;
        while !stream_ended {
            let in_before = decompress.total_in();
            let out_before = decompress.total_out();
            let dst: &mut [u8] = if total_out < filtered_size {
                &mut buffer[total_out..]
            } else {
                &mut extra
            };
            let Ok(status) =
                decompress.decompress(&chunk[off..], dst, flate2::FlushDecompress::None)
            else {
                return Ok(FastDecodeOutcome::Fallback);
            };
            let consumed = (decompress.total_in() - in_before) as usize;
            let produced = (decompress.total_out() - out_before) as usize;
            if total_out + produced > filtered_size {
                return Ok(FastDecodeOutcome::Fallback);
            }
            total_out += produced;
            off += consumed;
            if status == flate2::Status::StreamEnd {
                stream_ended = true;
            } else if consumed == 0 && produced == 0 {
                if off < chunk.len() {
                    return Ok(FastDecodeOutcome::Fallback);
                }
                break;
            } else if off == chunk.len() && total_out < filtered_size {
                break;
            }
        }
        if stream_ended && off < chunk.len() {
            return Ok(FastDecodeOutcome::Fallback);
        }
    }
    if !stream_ended || total_out != filtered_size {
        return Ok(FastDecodeOutcome::Fallback);
    }
    for y in 0..height as usize {
        if buffer[y * scanline_stride] > 4 {
            return Ok(FastDecodeOutcome::Fallback);
        }
    }

    match color_type {
        TRUECOLOR_RGBA => {
            unfilter_truecolor8_in_place::<4>(&mut buffer, width as usize, height as usize);
        }
        TRUECOLOR_RGB => {
            unfilter_truecolor8_in_place::<3>(&mut buffer, width as usize, height as usize);
        }
        4 => {
            unfilter_truecolor8_in_place_scalar::<2>(&mut buffer, width as usize, height as usize);
        }
        0 => {
            unfilter_truecolor8_in_place_scalar::<1>(&mut buffer, width as usize, height as usize);
        }
        _ => unreachable!(),
    }
    buffer.truncate(height as usize * row_bytes);
    Ok(FastDecodeOutcome::Decoded(FastDecodedPng {
        pixels: buffer,
        width,
        height,
        color_type,
    }))
}

fn remove_existing_pdvrdt_payload_chunks(png: &mut Vec<u8>, old_iccp: bool) -> Result<()> {
    let ihdr = read_required_ihdr(png)?;
    let first_chunk_pos = ihdr.offset + ihdr.total_size;
    compact_chunks_after_ihdr(png, first_chunk_pos, |kind, data| {
        !((kind == TYPE_IDAT && looks_like_pdvrdt_idat(data)) || (kind == TYPE_ICCP && old_iccp))
    })
}

fn make_png_chunk(kind: [u8; 4], data: &[u8]) -> Result<Vec<u8>> {
    let length = u32::try_from(data.len())
        .map_err(|_| anyhow!("PNG Error: Chunk payload exceeds PNG chunk size limit."))?;
    let total_size = checked_add(
        data.len(),
        CHUNK_OVERHEAD,
        "PNG Error: Chunk size overflow.",
    )?;
    let mut chunk = Vec::new();
    chunk
        .try_reserve_exact(total_size)
        .context("PNG Error: Unable to allocate metadata chunk.")?;
    chunk.extend_from_slice(&length.to_be_bytes());
    chunk.extend_from_slice(&kind);
    chunk.extend_from_slice(data);

    let mut hasher = crc32fast::Hasher::new();
    hasher.update(&kind);
    hasher.update(data);
    chunk.extend_from_slice(&hasher.finalize().to_be_bytes());
    Ok(chunk)
}

fn palette_sbit_chunk(rgba_sbit: &[u8]) -> Result<Vec<u8>> {
    if rgba_sbit.len() != 4 {
        bail!("PNG Error: Invalid RGBA sBIT metadata.");
    }
    make_png_chunk(TYPE_SBIT, &rgba_sbit[..3])
}

fn collect_color_metadata(png: &[u8], palette_from_rgba: bool, mastodon: bool) -> Result<Vec<u8>> {
    let ihdr = read_required_ihdr(png)?;
    let mut metadata = Vec::new();
    let mut pos = ihdr.offset + ihdr.total_size;

    while pos < png.len() {
        // Preflight already checked the entire IDAT stream's chunk CRCs.
        if png.get(pos + 4..pos + 8) == Some(&TYPE_IDAT) {
            break;
        }
        let chunk = read_png_chunk_checked(
            png,
            pos,
            "PNG Error: Corrupt PNG chunk header.",
            "PNG Error: Corrupt PNG chunk length.",
            "PNG Error: Corrupt PNG chunk CRC.",
            false,
        )?;
        // As in strip_and_copy_chunks: a stale pdvrdt iCCP payload was already
        // removed by remove_existing_pdvrdt_payload_chunks(), so no re-test here.
        // Colour metadata after the image data is out of place (PNG spec 5.6)
        // and ignored by conforming decoders, so it is not carried forward.
        if keep_color_metadata(chunk.kind, mastodon) {
            if palette_from_rgba && chunk.kind == TYPE_SBIT {
                metadata.extend_from_slice(&palette_sbit_chunk(chunk.data)?);
            } else {
                metadata.extend_from_slice(&png[chunk.offset..chunk.offset + chunk.total_size]);
            }
        }
        pos = checked_add(
            pos,
            chunk.total_size,
            "PNG Error: Corrupt PNG chunk length.",
        )?;
        if chunk.kind == TYPE_IEND {
            break;
        }
    }
    Ok(metadata)
}

fn insert_color_metadata_after_ihdr(png: &mut Vec<u8>, metadata: &[u8]) -> Result<()> {
    if metadata.is_empty() {
        return Ok(());
    }
    let ihdr = read_required_ihdr(png)?;
    let insert_pos = ihdr.offset + ihdr.total_size;
    let final_size = checked_add(
        png.len(),
        metadata.len(),
        "PNG Error: Encoded image size overflow.",
    )?;
    let mut with_metadata = Vec::new();
    with_metadata
        .try_reserve_exact(final_size)
        .context("PNG Error: Unable to allocate encoded image.")?;
    with_metadata.extend_from_slice(&png[..insert_pos]);
    with_metadata.extend_from_slice(metadata);
    with_metadata.extend_from_slice(&png[insert_pos..]);
    *png = with_metadata;
    Ok(())
}

#[cfg(test)]
fn decode_image(png: &[u8], preflight: &PngPreflight, retain_pixels: bool) -> Result<DecodedImage> {
    if let FastDecodeOutcome::Decoded(fast) = try_fast_decode_png(png, !retain_pixels, true)? {
        if (fast.width, fast.height) != (preflight.width, preflight.height) {
            bail!("PNG Error: Decoded image metadata does not match IHDR.");
        }
        return Ok(DecodedImage {
            pixels: fast.pixels,
            width: fast.width,
            height: fast.height,
            png_color_type: preflight.color_type,
            png_bit_depth: preflight.bit_depth,
            raw_color_type: fast.color_type,
        });
    }
    decode_image_fallback(png, preflight, retain_pixels)
}

fn decode_image_fallback(
    png: &[u8],
    preflight: &PngPreflight,
    retain_pixels: bool,
) -> Result<DecodedImage> {

    let mut decoder = png::Decoder::new(Cursor::new(png));
    decoder.set_limits(png::Limits {
        bytes: MAX_DECODE_BYTES,
    });
    // Only an 8-bit truecolor cover can be palettized, and only that case reads
    // the decoded pixels. Every other cover is decoded purely to validate it, so
    // keep its native format -- no expansion pass, and a smaller buffer --
    // unless its native samples are wider than RGBA8, where converting keeps
    // the buffer smaller.
    let may_palettize = preflight.bit_depth == 8
        && (preflight.color_type == TRUECOLOR_RGB || preflight.color_type == TRUECOLOR_RGBA);
    let native_format = !may_palettize
        && channels_for_color_type(preflight.color_type)? * usize::from(preflight.bit_depth) <= 32;
    if native_format {
        decoder.set_transformations(png::Transformations::IDENTITY);
    } else {
        // Match LodePNG's default RGBA8-style statistics input closely enough
        // for palette decisions: expand tRNS/palette samples and strip 16-bit
        // decoded samples. Source bit depth still controls whether a rewrite is
        // permitted.
        decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    }
    let mut reader = decoder.read_info().context("PNG decode error")?;
    let output_size = reader.output_buffer_size();
    if output_size > MAX_DECODE_BYTES {
        bail!("PNG Error: Decoded image exceeds safety limit.");
    }

    if !retain_pixels {
        let (width, height) = reader.info().size();
        if (width, height) != (preflight.width, preflight.height) {
            bail!("PNG Error: Decoded image metadata does not match IHDR.");
        }
        while reader.next_row().context("PNG decode error")?.is_some() {}
        return Ok(DecodedImage {
            pixels: Vec::new(),
            width,
            height,
            png_color_type: preflight.color_type,
            png_bit_depth: preflight.bit_depth,
            raw_color_type: preflight.color_type,
        });
    }
    let mut pixels = Vec::new();
    pixels
        .try_reserve_exact(output_size)
        .context("PNG Error: Unable to allocate decoded image.")?;
    pixels.resize(output_size, 0);
    let output_info = reader.next_frame(&mut pixels).context("PNG decode error")?;
    pixels.truncate(output_info.buffer_size());

    let color_type = match output_info.color_type {
        png::ColorType::Grayscale => 0,
        png::ColorType::Rgb => TRUECOLOR_RGB,
        png::ColorType::Indexed => INDEXED_PLTE,
        png::ColorType::GrayscaleAlpha => 4,
        png::ColorType::Rgba => TRUECOLOR_RGBA,
    };
    let raw_bit_depth = match output_info.bit_depth {
        png::BitDepth::One => 1,
        png::BitDepth::Two => 2,
        png::BitDepth::Four => 4,
        png::BitDepth::Eight => 8,
        png::BitDepth::Sixteen => 16,
    };

    if output_info.width != preflight.width || output_info.height != preflight.height {
        bail!("PNG Error: Decoded image metadata does not match IHDR.");
    }
    // Native-format pixels are never read, so only the converted path must be 8-bit.
    if !native_format && raw_bit_depth != 8 {
        bail!("PNG Error: Decoder did not produce 8-bit optimization pixels.");
    }

    Ok(DecodedImage {
        pixels,
        width: output_info.width,
        height: output_info.height,
        png_color_type: preflight.color_type,
        png_bit_depth: preflight.bit_depth,
        raw_color_type: color_type,
    })
}

/// An 8-bit truecolour image as palette indexes: the distinct colours (RGBA) in
/// order of first appearance, and each pixel's index into them.
struct PaletteImage {
    colors: Vec<[u8; 4]>,
    indexes: Vec<u8>,
}

/// The palette form of `image`, or `None` as soon as it shows more than 256
/// colours, as a photograph usually does within its first rows. One pass finds
/// the colours and maps the pixels: an open-addressing hash holds the colours
/// seen so far, never more than 1/4 full, and runs of one colour skip it.
fn build_palette_image<const CHANNELS: usize>(image: &[u8]) -> Result<Option<PaletteImage>> {
    const MAX_PALETTE_SIZE: usize = 256;
    const SLOTS: usize = 1024;
    const EMPTY: u16 = u16::MAX;
    let mut keys = [0u32; SLOTS];
    let mut values = [EMPTY; SLOTS];
    let mut colors: Vec<[u8; 4]> = Vec::with_capacity(MAX_PALETTE_SIZE);
    let mut indexes = Vec::new();
    indexes
        .try_reserve_exact(image.len() / CHANNELS)
        .context("Image Error: Unable to allocate indexed image.")?;
    let mut previous = None;
    let mut index = 0u8;
    for pixel in image.as_chunks::<CHANNELS>().0 {
        let color = [
            pixel[0],
            pixel[1],
            pixel[2],
            if CHANNELS == 4 { pixel[3] } else { 255 },
        ];
        let key = u32::from_be_bytes(color);
        if previous != Some(key) {
            previous = Some(key);
            let mut slot = mix_color_key(key) as usize % SLOTS;
            while values[slot] != EMPTY && keys[slot] != key {
                slot = (slot + 1) % SLOTS;
            }
            if values[slot] == EMPTY {
                if colors.len() == MAX_PALETTE_SIZE {
                    return Ok(None);
                }
                keys[slot] = key;
                values[slot] = colors.len() as u16;
                colors.push(color);
            }
            index = values[slot] as u8;
        }
        indexes.push(index);
    }
    Ok(Some(PaletteImage { colors, indexes }))
}

/// A full-avalanche 32-bit mixer (lowbias32): every input bit affects every
/// output bit, so its low bits make an even slot choice.
fn mix_color_key(mut key: u32) -> u32 {
    key ^= key >> 16;
    key = key.wrapping_mul(0x7feb_352d);
    key ^= key >> 15;
    key = key.wrapping_mul(0x846c_a68b);
    key ^ (key >> 16)
}

fn encode_palette_image(
    palette_image: &PaletteImage,
    width: u32,
    height: u32,
    color_metadata: &[u8],
) -> Result<Vec<u8>> {
    let mut palette = Vec::with_capacity(palette_image.colors.len() * 3);
    let mut transparency = Vec::with_capacity(palette_image.colors.len());
    for &[red, green, blue, alpha] in &palette_image.colors {
        palette.extend_from_slice(&[red, green, blue]);
        transparency.push(alpha);
    }
    let has_transparency = transparency.iter().any(|&alpha| alpha != 255);

    let mut output = Vec::new();
    {
        let mut encoder = png::Encoder::new(Cursor::new(&mut output), width, height);
        encoder.set_color(png::ColorType::Indexed);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_palette(palette);
        if has_transparency {
            encoder.set_trns(transparency);
        }
        let mut writer = encoder.write_header().context("PNG encode error")?;
        writer
            .write_image_data(&palette_image.indexes)
            .context("PNG encode error")?;
        writer.finish().context("PNG encode error")?;
    }
    insert_color_metadata_after_ihdr(&mut output, color_metadata)?;
    Ok(output)
}

fn strip_and_copy_chunks(
    image_file_vec: &mut Vec<u8>,
    color_type: u8,
    mastodon: bool,
) -> Result<()> {
    let ihdr = read_required_ihdr(image_file_vec)?;
    let first_chunk_pos = ihdr.offset + ihdr.total_size;
    // Preflight already checked every chunk CRC, rejects late colour metadata,
    // and clean_cover removes stale payloads.
    compact_chunks_after_ihdr_checked(
        image_file_vec,
        first_chunk_pos,
        |kind, _| {
            matches!(kind, TYPE_IDAT | TYPE_IEND | TYPE_TRNS)
                || (kind == TYPE_PLTE && color_type == INDEXED_PLTE)
                || keep_color_metadata(kind, mastodon)
        },
        false,
    )
}

fn has_unsupported_share_dimensions(width: u32, height: u32, max_dimension: u32) -> bool {
    const MIN_DIMENSION: u32 = 68;
    width < MIN_DIMENSION
        || height < MIN_DIMENSION
        || width > max_dimension
        || height > max_dimension
}

/// Validation-only cover preparation for the Reddit carrier.
///
/// Applies the same cover policy as `optimize_image` -- geometry bound, chunk
/// validation, APNG rejection -- and strips any stale pdvrdt payload from a
/// reused cover, then stops. It deliberately does NOT decode, palettize or
/// re-encode: the carrier decodes the cover itself, so everything
/// `optimize_image` builds past this point is discarded unread. On a low-colour
/// cover that discarded work is a full palette conversion plus a complete PNG
/// re-encode.
pub fn prepare_cover_for_reddit_carrier(image_file_vec: &mut Vec<u8>) -> Result<()> {
    let preflight = preflight_png(image_file_vec, MAX_REDDIT_COVER_DIMENSION)?;
    clean_cover(image_file_vec, &preflight)
}

fn clean_cover(png: &mut Vec<u8>, info: &PngPreflight) -> Result<()> {
    if info.old_idat || info.old_iccp {
        remove_existing_pdvrdt_payload_chunks(png, info.old_iccp)?;
    } else {
        png.truncate(info.end);
    }
    Ok(())
}

pub fn optimize_image(image_file_vec: &mut Vec<u8>) -> Result<ImageCheckResult> {
    optimize_image_for_mode(image_file_vec, false)
}

pub(crate) fn optimize_image_for_mode(
    image_file_vec: &mut Vec<u8>,
    mastodon: bool,
) -> Result<ImageCheckResult> {
    const MAX_PALETTE_DIMENSION: u32 = 4096;
    const MAX_TRUECOLOR_DIMENSION: u32 = 900;

    let preflight = preflight_png(image_file_vec, MAX_COVER_DIMENSION)?;
    clean_cover(image_file_vec, &preflight)?;
    if mastodon && matches!(preflight.color_type, 0 | 4) {
        let fast_pixels = if preflight.bit_depth == 8 {
            match try_fast_decode_png(image_file_vec, false, true)? {
                FastDecodeOutcome::Decoded(fast) => {
                    if (fast.width, fast.height) != (preflight.width, preflight.height) {
                        bail!("PNG Error: Decoded image metadata does not match IHDR.");
                    }
                    Some(fast.pixels)
                }
                FastDecodeOutcome::Fallback => None,
            }
        } else {
            None
        };
        if fast_pixels.is_none() && strip_trailing_idat_data(image_file_vec)? {
            println!(" Note: removed a stray IDAT chunk left in the cover image by another tool.");
        }
        // Decode the original pixels once (or reuse fast-decoded pixels), before stripping metadata.
        convert_greyscale_to_truecolor(image_file_vec, fast_pixels)?;
        return Ok(ImageCheckResult {
            has_bad_dims: has_unsupported_share_dimensions(
                preflight.width,
                preflight.height,
                MAX_TRUECOLOR_DIMENSION,
            ),
        });
    }
    let needs_pixels =
        preflight.bit_depth == 8 && matches!(preflight.color_type, TRUECOLOR_RGB | TRUECOLOR_RGBA);
    // Try single-pass fast decode first; it validates zero trailing IDAT bytes
    // in the same inflate pass, avoiding a separate strip_trailing_idat_data pass
    // on clean covers. Any trailing IDAT or uncommon format falls back to repair
    // + png::Decoder.
    let decoded = match try_fast_decode_png(image_file_vec, !needs_pixels, true)? {
        FastDecodeOutcome::Decoded(fast) => {
            if (fast.width, fast.height) != (preflight.width, preflight.height) {
                bail!("PNG Error: Decoded image metadata does not match IHDR.");
            }
            DecodedImage {
                pixels: fast.pixels,
                width: fast.width,
                height: fast.height,
                png_color_type: preflight.color_type,
                png_bit_depth: preflight.bit_depth,
                raw_color_type: fast.color_type,
            }
        }
        FastDecodeOutcome::Fallback => {
            // A cover carrying a spare IDAT appended by some other tool is usable: the
            // bytes past the end of its zlib stream are not part of the picture, so drop
            // them rather than refusing the image.
            if strip_trailing_idat_data(image_file_vec)? {
                println!(
                    " Note: removed a stray IDAT chunk left in the cover image by another tool."
                );
            }
            decode_image_fallback(image_file_vec, &preflight, needs_pixels)?
        }
    };

    let is_truecolor =
        decoded.png_color_type == TRUECOLOR_RGB || decoded.png_color_type == TRUECOLOR_RGBA;
    let can_palettize = is_truecolor && decoded.png_bit_depth == 8;
    if can_palettize {
        let channels = channels_for_color_type(decoded.raw_color_type)?;
        let expected_size = checked_mul(
            checked_mul(
                decoded.width as usize,
                decoded.height as usize,
                "Image Error: Pixel count overflow.",
            )?,
            channels,
            "Image Error: Decoded image size overflow.",
        )?;
        if decoded.pixels.len() != expected_size {
            bail!("Image Error: Decoded image size does not match PNG dimensions.");
        }
        let palette_image = match channels {
            3 => build_palette_image::<3>(&decoded.pixels)?,
            4 => build_palette_image::<4>(&decoded.pixels)?,
            _ => bail!("Image Error: Decoder did not produce RGB or RGBA pixels."),
        };
        if let Some(palette_image) = palette_image {
            let metadata = collect_color_metadata(
                image_file_vec,
                decoded.png_color_type == TRUECOLOR_RGBA,
                mastodon,
            )?;
            let indexed =
                encode_palette_image(&palette_image, decoded.width, decoded.height, &metadata)?;
            strip_and_copy_chunks(image_file_vec, decoded.png_color_type, mastodon)?;
            let rgb_excluded = has_unsupported_share_dimensions(
                decoded.width,
                decoded.height,
                MAX_TRUECOLOR_DIMENSION,
            );
            let indexed_excluded = has_unsupported_share_dimensions(
                decoded.width,
                decoded.height,
                MAX_PALETTE_DIMENSION,
            );
            // Keep the smaller representation unless indexing enables sharing at this resolution.
            if indexed.len() <= image_file_vec.len() || (rgb_excluded && !indexed_excluded) {
                *image_file_vec = indexed;
                return Ok(ImageCheckResult {
                    has_bad_dims: indexed_excluded,
                });
            }
            return Ok(ImageCheckResult {
                has_bad_dims: rgb_excluded,
            });
        }
    }

    strip_and_copy_chunks(image_file_vec, decoded.png_color_type, mastodon)?;
    let max_dimension = if decoded.png_color_type == INDEXED_PLTE {
        MAX_PALETTE_DIMENSION
    } else {
        MAX_TRUECOLOR_DIMENSION
    };
    Ok(ImageCheckResult {
        has_bad_dims: has_unsupported_share_dimensions(
            decoded.width,
            decoded.height,
            max_dimension,
        ),
    })
}

/// Mastodon's payload travels in an RGB ICC profile, and PNG does not allow an
/// RGB profile on a greyscale image: libpng, for one, drops it -- and the
/// payload with it. So a greyscale cover is re-encoded as truecolor, RGB or
/// (with an alpha channel) RGBA, at the same sample depth; 1-, 2- and 4-bit
/// greyscale become 8-bit, scaled the way every decoder displays them. The
/// pixels look the same. tRNS and sBIT are rewritten for the new colour type;
/// every other kept colour chunk means the same for either type. Mirrors the
/// C++ convertGreyscaleToTruecolor().
fn convert_greyscale_to_truecolor(
    image_file_vec: &mut Vec<u8>,
    fast_pixels: Option<Vec<u8>>,
) -> Result<()> {
    const GREYSCALE: u8 = 0;
    const GREYSCALE_ALPHA: u8 = 4;

    let ihdr = read_required_ihdr(image_file_vec)?;
    let ihdr_width = u32::from_be_bytes(ihdr.data[0..4].try_into().expect("IHDR width"));
    let ihdr_height = u32::from_be_bytes(ihdr.data[4..8].try_into().expect("IHDR height"));
    let bit_depth = ihdr.data[8];
    let color_type = ihdr.data[9];
    if color_type != GREYSCALE && color_type != GREYSCALE_ALPHA {
        return Ok(());
    }
    let has_alpha = color_type == GREYSCALE_ALPHA;
    let wide = bit_depth == 16;

    // The colour chunks (they precede the image data), sBIT widened to one entry
    // per colour channel, and the greyscale tRNS key if there is one.
    let mut color_metadata = Vec::new();
    let mut grey_key: Option<u16> = None;
    let mut pos = ihdr.offset + ihdr.total_size;
    while pos < image_file_vec.len() {
        // Preflight already checked the entire IDAT stream's chunk CRCs.
        if image_file_vec.get(pos + 4..pos + 8) == Some(&TYPE_IDAT) {
            break;
        }
        let chunk = read_png_chunk_checked(
            image_file_vec,
            pos,
            "PNG Error: Corrupt PNG chunk header.",
            "PNG Error: Corrupt PNG chunk length.",
            "PNG Error: Corrupt PNG chunk CRC.",
            false,
        )?;
        if chunk.kind == TYPE_TRNS && !has_alpha {
            if chunk.data.len() != 2 {
                bail!("PNG Error: Invalid greyscale tRNS chunk.");
            }
            grey_key = Some(u16::from_be_bytes([chunk.data[0], chunk.data[1]]));
        } else if keep_color_metadata(chunk.kind, true) {
            if chunk.kind == TYPE_SBIT {
                // Validated: one byte (grey), or two (grey, alpha). A 1/2/4-bit
                // count stays valid once the samples are 8-bit.
                let grey = chunk.data[0];
                let widened: &[u8] = if has_alpha {
                    &[grey, grey, grey, chunk.data[1]]
                } else {
                    &[grey, grey, grey]
                };
                color_metadata.extend_from_slice(&make_png_chunk(TYPE_SBIT, widened)?);
            } else {
                color_metadata.extend_from_slice(
                    &image_file_vec[chunk.offset..chunk.offset + chunk.total_size],
                );
            }
        }
        pos = checked_add(
            pos,
            chunk.total_size,
            "PNG Error: Corrupt PNG chunk length.",
        )?;
        if chunk.kind == TYPE_IEND {
            break;
        }
    }

    let (native, width, height, line_size) = if let Some(pixels) = fast_pixels {
        let line_size = ihdr_width as usize * if has_alpha { 2 } else { 1 };
        (pixels, ihdr_width, ihdr_height, line_size)
    } else {
        let mut decoder = png::Decoder::new(Cursor::new(image_file_vec.as_slice()));
        decoder.set_limits(png::Limits {
            bytes: MAX_DECODE_BYTES,
        });
        decoder.set_transformations(png::Transformations::IDENTITY);
        let mut reader = decoder.read_info().context("PNG decode error")?;
        let output_size = reader.output_buffer_size();
        if output_size > MAX_DECODE_BYTES {
            bail!("PNG Error: Decoded image exceeds safety limit.");
        }
        let mut native = Vec::new();
        native
            .try_reserve_exact(output_size)
            .context("PNG Error: Unable to allocate decoded image.")?;
        native.resize(output_size, 0);
        let info = reader.next_frame(&mut native).context("PNG decode error")?;
        (native, info.width, info.height, info.line_size)
    };

    // Bytes per output sample, and output samples per pixel.
    let sample_bytes = if wide { 2 } else { 1 };
    let channels = if has_alpha { 4 } else { 3 };
    let out_size = checked_mul(
        checked_mul(
            width as usize,
            height as usize,
            "Image Error: Pixel count overflow.",
        )?,
        channels * sample_bytes,
        "Image Error: Decoded image size overflow.",
    )?;
    if out_size > MAX_DECODE_BYTES {
        bail!("PNG Error: Decoded image exceeds safety limit.");
    }
    let mut truecolor = Vec::new();
    truecolor
        .try_reserve_exact(out_size)
        .context("PNG Error: Unable to allocate converted image.")?;

    if bit_depth == 8 && !has_alpha && line_size == width as usize {
        truecolor.resize(out_size, 0);
        for (dst, &grey) in truecolor
            .as_chunks_mut::<3>()
            .0
            .iter_mut()
            .zip(native.iter().take((width as usize) * (height as usize)))
        {
            dst[0] = grey;
            dst[1] = grey;
            dst[2] = grey;
        }
    } else if bit_depth == 8 && has_alpha && line_size == width as usize * 2 {
        truecolor.resize(out_size, 0);
        for (dst, src) in truecolor.as_chunks_mut::<4>().0.iter_mut().zip(
            native
                .as_chunks::<2>()
                .0
                .iter()
                .take((width as usize) * (height as usize)),
        ) {
            let grey = src[0];
            dst[0] = grey;
            dst[1] = grey;
            dst[2] = grey;
            dst[3] = src[1];
        }
    } else {
        let low_depth = u32::from(bit_depth);
        let low_max = (1u32 << low_depth.min(8)) - 1;
        for row in native.chunks_exact(line_size).take(height as usize) {
            for x in 0..width as usize {
                match (bit_depth, has_alpha) {
                    (16, false) => {
                        let grey = &row[x * 2..x * 2 + 2];
                        for _ in 0..3 {
                            truecolor.extend_from_slice(grey);
                        }
                    }
                    (16, true) => {
                        let pixel = &row[x * 4..x * 4 + 4];
                        for _ in 0..3 {
                            truecolor.extend_from_slice(&pixel[..2]);
                        }
                        truecolor.extend_from_slice(&pixel[2..]);
                    }
                    (8, false) => truecolor.extend_from_slice(&[row[x]; 3]),
                    (8, true) => {
                        let grey = row[x * 2];
                        truecolor.extend_from_slice(&[grey, grey, grey, row[x * 2 + 1]]);
                    }
                    _ => {
                        // 1/2/4-bit greyscale, packed high bits first.
                        let bit = x * bit_depth as usize;
                        let shift = 8 - bit_depth as usize - (bit % 8);
                        let value = (u32::from(row[bit / 8]) >> shift) & low_max;
                        let scaled = (value * 255 / low_max) as u8;
                        truecolor.extend_from_slice(&[scaled; 3]);
                    }
                }
            }
        }
    }
    drop(native);
    if truecolor.len() != out_size {
        bail!("Image Error: Greyscale conversion produced an unexpected buffer size.");
    }

    let scaled_trns_rgb: Option<[u16; 3]> = grey_key.and_then(|key| {
        // The greyscale key becomes the equivalent RGB key, scaled with the
        // samples (an 8-bit-or-wider key keeps its value). A key outside the
        // source bit depth's sample range matches no pixel in the cover; omit
        // it instead of writing an out-of-range or wrapped RGB key.
        let max_sample = (1u32 << bit_depth) - 1;
        if u32::from(key) <= max_sample {
            let scaled = if bit_depth < 8 {
                (u32::from(key) * 255 / max_sample) as u16
            } else {
                key
            };
            Some([scaled, scaled, scaled])
        } else {
            None
        }
    });

    if !wide {
        *image_file_vec = crate::reddit_steg::encode_truecolor_png(
            &truecolor,
            width,
            height,
            has_alpha,
            &color_metadata,
            scaled_trns_rgb,
            crate::parallel::worker_count(),
        )?;
        return Ok(());
    }

    let mut output = Vec::new();
    {
        let mut encoder = png::Encoder::new(Cursor::new(&mut output), width, height);
        encoder.set_color(if has_alpha {
            png::ColorType::Rgba
        } else {
            png::ColorType::Rgb
        });
        encoder.set_depth(png::BitDepth::Sixteen);
        if let Some([r, g, b]) = scaled_trns_rgb {
            let mut body = Vec::with_capacity(6);
            body.extend_from_slice(&r.to_be_bytes());
            body.extend_from_slice(&g.to_be_bytes());
            body.extend_from_slice(&b.to_be_bytes());
            encoder.set_trns(body);
        }
        let mut writer = encoder.write_header().context("PNG encode error")?;
        writer
            .write_image_data(&truecolor)
            .context("PNG encode error")?;
        writer.finish().context("PNG encode error")?;
    }
    insert_color_metadata_after_ihdr(&mut output, &color_metadata)?;
    *image_file_vec = output;
    Ok(())
}

pub fn prepare_image_for_mastodon_embedding(image_file_vec: &mut Vec<u8>) -> Result<()> {
    let ihdr = read_required_ihdr(image_file_vec)?;
    let first_chunk_pos = ihdr.offset + ihdr.total_size;
    compact_chunks_after_ihdr(image_file_vec, first_chunk_pos, |kind, _| {
        kind != TYPE_ICCP && kind != TYPE_SRGB
    })?;
    convert_greyscale_to_truecolor(image_file_vec, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{
        KDF_ALG_ARGON2ID13, KDF_ALG_OFFSET, KDF_SENTINEL, KDF_SENTINEL_OFFSET, MASTODON_OFFSETS,
        PDVRDT_ICCP_PREFIX, PDVRDT_SIG,
    };
    use flate2::write::ZlibEncoder;
    use flate2::Compression;
    use std::io::Write;

    fn ihdr(width: u32, height: u32, bit_depth: u8, color_type: u8) -> Vec<u8> {
        let mut data = Vec::with_capacity(IHDR_DATA_SIZE);
        data.extend_from_slice(&width.to_be_bytes());
        data.extend_from_slice(&height.to_be_bytes());
        data.extend_from_slice(&[bit_depth, color_type, 0, 0, 0]);
        data
    }

    fn structural_png(width: u32, height: u32, extra_chunks: &[Vec<u8>]) -> Vec<u8> {
        structural_png_typed(width, height, 8, TRUECOLOR_RGB, extra_chunks)
    }

    fn structural_png_typed(
        width: u32,
        height: u32,
        bit_depth: u8,
        color_type: u8,
        extra_chunks: &[Vec<u8>],
    ) -> Vec<u8> {
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend_from_slice(
            &make_png_chunk(TYPE_IHDR, &ihdr(width, height, bit_depth, color_type)).unwrap(),
        );
        for chunk in extra_chunks {
            png.extend_from_slice(chunk);
        }
        png.extend_from_slice(&make_png_chunk(TYPE_IEND, &[]).unwrap());
        png
    }

    fn mark_supported_profile(profile: &mut [u8], kdf_offset: usize, sig_offset: usize) {
        profile[kdf_offset..kdf_offset + 4].copy_from_slice(b"KDF2");
        profile[kdf_offset + KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
        profile[kdf_offset + KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
        profile[sig_offset..sig_offset + PDVRDT_SIG.len()].copy_from_slice(PDVRDT_SIG);
    }

    fn compressed_scanlines(scanlines: &[u8]) -> Vec<u8> {
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(scanlines).unwrap();
        encoder.finish().unwrap()
    }

    fn png_with_idat(
        header: &[u8],
        compressed: &[u8],
        split_at: usize,
        palette: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut png = PNG_SIGNATURE.to_vec();
        png.extend_from_slice(&make_png_chunk(TYPE_IHDR, header).unwrap());
        if let Some(palette) = palette {
            png.extend_from_slice(&make_png_chunk(TYPE_PLTE, palette).unwrap());
        }
        png.extend_from_slice(&make_png_chunk(TYPE_IDAT, &compressed[..split_at]).unwrap());
        png.extend_from_slice(&make_png_chunk(TYPE_IDAT, &compressed[split_at..]).unwrap());
        png.extend_from_slice(&make_png_chunk(TYPE_IEND, &[]).unwrap());
        png
    }

    #[test]
    fn actual_inflation_matches_packed_and_adam7_geometry() {
        // Independently counted scanline sizes, including empty Adam7 passes
        // and per-pass byte padding, rather than reusing the production formula.
        for (width, height, depth, color, interlace, expected) in [
            (1, 1, 8, TRUECOLOR_RGBA, 0, 5),
            (13, 3, 1, 0, 0, 9),
            (1, 1, 1, 0, 1, 2),
            (1, 1, 8, TRUECOLOR_RGBA, 1, 5),
            (5, 5, 1, 0, 1, 22),
            (9, 7, 8, TRUECOLOR_RGBA, 1, 266),
            (3, 2, 16, TRUECOLOR_RGB, 0, 38),
        ] {
            let mut header = ihdr(width, height, depth, color);
            header[12] = interlace;
            for count in [expected - 1, expected, expected + 1] {
                let compressed = compressed_scanlines(&vec![0; count]);
                // Every split includes boundaries inside the zlib header,
                // deflate codes, and checksum, plus empty IDAT chunks.
                for split_at in 0..=compressed.len() {
                    let png = png_with_idat(&header, &compressed, split_at, None);
                    let result = require_valid_png_decode(&png);
                    assert_eq!(result.is_ok(), count == expected,
                        "{width}x{height} depth={depth} color={color} interlace={interlace}, output={count}, split={split_at}: {result:?}");
                    if count == expected {
                        let preflight = preflight_png(&png, MAX_COVER_DIMENSION).unwrap();
                        let decoded = decode_image(&png, &preflight, true).unwrap();
                        assert_eq!((decoded.width, decoded.height), (width, height));
                        assert!(decoded.pixels.iter().all(|&value| value == 0));
                    }
                }
            }
        }
    }

    #[test]
    fn tiny_ihdr_rejects_large_inflation_before_trailing_repair() {
        let mut compressed = compressed_scanlines(&vec![0; 4 * 1024 * 1024]);
        compressed.extend_from_slice(b"repairable only after a correctly sized stream");
        let png = png_with_idat(
            &ihdr(1, 1, 8, TRUECOLOR_RGBA),
            &compressed,
            compressed.len(),
            None,
        );
        let error = require_valid_png_decode(&png).unwrap_err().to_string();
        assert!(error.contains("exceeds IHDR scanline size"), "{error}");
        let mut repaired = png.clone();
        let error = strip_trailing_idat_data(&mut repaired)
            .unwrap_err()
            .to_string();
        assert!(error.contains("exceeds IHDR scanline size"), "{error}");
        assert_eq!(repaired, png);
    }

    #[test]
    fn high_compression_images_remain_valid_across_scratch_boundaries() {
        let scanlines = vec![0; 512 * (1 + 512 * 4)];
        let compressed = compressed_scanlines(&scanlines);
        assert!(compressed.len() * 100 < scanlines.len());
        for split_at in [
            0,
            compressed.len() / 2,
            compressed.len() - 1,
            compressed.len(),
        ] {
            let png = png_with_idat(
                &ihdr(512, 512, 8, TRUECOLOR_RGBA),
                &compressed,
                split_at,
                None,
            );
            require_valid_png_decode(&png).unwrap();
            let preflight = preflight_png(&png, MAX_COVER_DIMENSION).unwrap();
            let decoded = decode_image(&png, &preflight, true).unwrap();
            assert_eq!(decoded.pixels, vec![0; 512 * 512 * 4]);
            let mut copy = png.clone();
            assert!(!strip_trailing_idat_data(&mut copy).unwrap());
            assert_eq!(copy, png);
        }
    }

    #[test]
    fn bounded_inflation_rejects_truncation_and_bad_checksum() {
        let header = ihdr(1, 1, 8, TRUECOLOR_RGBA);
        let valid = compressed_scanlines(&[0; 5]);
        for length in 0..valid.len() {
            let png = png_with_idat(&header, &valid[..length], length, None);
            assert!(
                require_valid_png_decode(&png).is_err(),
                "accepted {length} bytes"
            );
        }
        let mut corrupt = valid;
        *corrupt.last_mut().unwrap() ^= 1;
        let png = png_with_idat(&header, &corrupt, corrupt.len(), None);
        assert!(require_valid_png_decode(&png).is_err());
    }

    #[test]
    fn malformed_palettes_are_rejected_before_decode_or_copy() {
        for (depth, color) in [
            (1, INDEXED_PLTE),
            (2, INDEXED_PLTE),
            (4, INDEXED_PLTE),
            (8, INDEXED_PLTE),
            (8, TRUECOLOR_RGB),
            (16, TRUECOLOR_RGB),
            (8, TRUECOLOR_RGBA),
            (16, TRUECOLOR_RGBA),
        ] {
            let header = ihdr(1, 1, depth, color);
            let mut invalid_lengths = vec![0, 1, 2, 4, 5, 767, 769, 771];
            if color == INDEXED_PLTE {
                invalid_lengths.push(((1usize << depth) + 1) * 3);
            }
            for length in invalid_lengths {
                let png = png_with_idat(&header, &[], 0, Some(&vec![0; length]));
                for error in [
                    preflight_png(&png, MAX_COVER_DIMENSION).unwrap_err(),
                    require_valid_png_decode(&png).unwrap_err(),
                ] {
                    assert!(
                        error.to_string().contains("invalid PLTE size"),
                        "depth={depth} color={color} palette={length}: {error}"
                    );
                }
            }
        }
    }

    #[test]
    fn valid_indexed_and_suggested_palettes_decode_at_supported_depths() {
        for (depth, color) in [
            (1, INDEXED_PLTE),
            (2, INDEXED_PLTE),
            (4, INDEXED_PLTE),
            (8, INDEXED_PLTE),
            (8, TRUECOLOR_RGB),
            (16, TRUECOLOR_RGB),
            (8, TRUECOLOR_RGBA),
            (16, TRUECOLOR_RGBA),
        ] {
            let max_entries = if color == INDEXED_PLTE {
                1usize << depth
            } else {
                256
            };
            for entries in [1, max_entries] {
                let palette = vec![0; entries * 3];
                let sample_bytes =
                    (channels_for_color_type(color).unwrap() * depth as usize).div_ceil(8);
                let compressed = compressed_scanlines(&vec![0; 1 + sample_bytes]);
                let png = png_with_idat(
                    &ihdr(1, 1, depth, color),
                    &compressed,
                    compressed.len(),
                    Some(&palette),
                );
                require_valid_png_decode(&png).unwrap();
                let preflight = preflight_png(&png, MAX_COVER_DIMENSION).unwrap();
                decode_image(&png, &preflight, true).unwrap();
                let mut optimized = png;
                optimize_image(&mut optimized).unwrap();
                require_valid_png_decode(&optimized).unwrap();
            }
        }
    }

    #[test]
    fn exact_default_payload_detection_requires_fixed_markers() {
        let mut profile = vec![0u8; DEFAULT_OFFSETS.pdv_signature + PDVRDT_SIG.len()];
        mark_supported_profile(
            &mut profile,
            DEFAULT_OFFSETS.kdf_metadata,
            DEFAULT_OFFSETS.pdv_signature,
        );
        let mut idat = PDVRDT_IDAT_PREFIX.to_vec();
        idat.extend_from_slice(&profile);
        assert!(looks_like_pdvrdt_idat(&idat));

        let last = idat.len() - 1;
        idat[last] ^= 1;
        assert!(!looks_like_pdvrdt_idat(&idat));
    }

    #[test]
    fn trailing_idat_data_is_stripped_not_rejected() {
        fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
            let mut out = (data.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(kind);
            out.extend_from_slice(data);
            let mut hasher = crc32fast::Hasher::new();
            hasher.update(kind);
            hasher.update(data);
            out.extend_from_slice(&hasher.finalize().to_be_bytes());
            out
        }

        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes()); // width
        ihdr.extend_from_slice(&1u32.to_be_bytes()); // height
        ihdr.extend_from_slice(&[8, TRUECOLOR_RGB, 0, 0, 0]);

        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&[0u8, 1, 2, 3]).unwrap(); // filter byte + one RGB pixel
        let idat = encoder.finish().unwrap();

        let mut png = PNG_SIGNATURE.to_vec();
        png.extend_from_slice(&chunk(&TYPE_IHDR, &ihdr));
        png.extend_from_slice(&chunk(&TYPE_IDAT, &idat));
        let clean_len = png.len();
        png.extend_from_slice(&chunk(&TYPE_IEND, &[]));

        // A clean cover is left exactly as it is.
        let mut clean = png.clone();
        assert!(!strip_trailing_idat_data(&mut clean).unwrap());
        assert_eq!(clean, png);

        // A spliced-in second IDAT (the image stream has already ended) is
        // removed, restoring the original bytes rather than failing the cover.
        let mut tampered = png[..clean_len].to_vec();
        tampered.extend_from_slice(&chunk(&TYPE_IDAT, b"\x78\x5e\x5ctrailing"));
        tampered.extend_from_slice(&chunk(&TYPE_IEND, &[]));
        assert!(strip_trailing_idat_data(&mut tampered).unwrap());
        assert_eq!(tampered, png);

        // Junk appended inside the last real IDAT, so the stream ends mid-chunk:
        // the chunk is re-emitted truncated, with a corrected length and CRC.
        let mut partial = PNG_SIGNATURE.to_vec();
        partial.extend_from_slice(&chunk(&TYPE_IHDR, &ihdr));
        let mut fat = idat.clone();
        fat.extend_from_slice(b"\xAB\xCD\xEF");
        partial.extend_from_slice(&chunk(&TYPE_IDAT, &fat));
        partial.extend_from_slice(&chunk(&TYPE_IEND, &[]));
        assert!(strip_trailing_idat_data(&mut partial).unwrap());
        assert_eq!(partial, png);

        // A truncated stream is rejected, never silently cut down to whatever
        // happened to inflate.
        let mut truncated = PNG_SIGNATURE.to_vec();
        truncated.extend_from_slice(&chunk(&TYPE_IHDR, &ihdr));
        truncated.extend_from_slice(&chunk(&TYPE_IDAT, &idat[..idat.len() / 2]));
        truncated.extend_from_slice(&chunk(&TYPE_IEND, &[]));
        let before = truncated.clone();
        assert!(strip_trailing_idat_data(&mut truncated).is_err());
        assert_eq!(truncated, before);
    }

    #[test]
    fn exact_mastodon_payload_detection_uses_bounded_prefix() {
        let mut profile = vec![0u8; MASTODON_OFFSETS.pdv_signature + PDVRDT_SIG.len()];
        mark_supported_profile(
            &mut profile,
            MASTODON_OFFSETS.kdf_metadata,
            MASTODON_OFFSETS.pdv_signature,
        );
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&profile).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut iccp = PDVRDT_ICCP_PREFIX.to_vec();
        iccp.extend_from_slice(&compressed);
        assert!(looks_like_pdvrdt_iccp(&iccp));

        iccp.truncate(PDVRDT_ICCP_PREFIX.len() + 2);
        assert!(!looks_like_pdvrdt_iccp(&iccp));
    }

    #[test]
    fn preflight_rejects_apng_and_profile_conflicts() {
        let apng = structural_png(68, 68, &[make_png_chunk(TYPE_ACTL, &[0; 8]).unwrap()]);
        assert!(preflight_png(&apng, MAX_COVER_DIMENSION)
            .unwrap_err()
            .to_string()
            .contains("APNG covers are not supported"));

        for bad_kind in [*b"\x20\x00\x00\x00", *b"tExt"] {
            let bad = structural_png(
                68,
                68,
                &[
                    make_png_chunk(bad_kind, b"x").unwrap(),
                    make_png_chunk(TYPE_IDAT, &compressed_scanlines(&vec![0; 68 * (1 + 68 * 3)])).unwrap(),
                ],
            );
            assert!(preflight_png(&bad, MAX_COVER_DIMENSION)
                .unwrap_err()
                .to_string()
                .contains("Invalid chunk type name"));
            assert!(require_valid_png_decode(&bad)
                .unwrap_err()
                .to_string()
                .contains("Invalid chunk type name"));
            assert!(matches!(
                try_fast_decode_png(&bad, true, true).unwrap(),
                FastDecodeOutcome::Fallback
            ));
        }

        let mut iccp = b"p\0\0".to_vec();
        iccp.extend_from_slice(&compressed_scanlines(b"x"));
        let conflict = structural_png(
            68,
            68,
            &[
                make_png_chunk(TYPE_ICCP, &iccp).unwrap(),
                make_png_chunk(TYPE_SRGB, &[0]).unwrap(),
            ],
        );
        assert!(preflight_png(&conflict, MAX_COVER_DIMENSION)
            .unwrap_err()
            .to_string()
            .contains("conflicting iCCP"));
    }

    #[test]
    fn preflight_bounds_dimensions_before_decode() {
        // Over the per-mode limit: the cover-dimension policy answers first, and
        // the message names the limit that was breached.
        let png = structural_png(100_000, 100_000, &[]);
        assert!(preflight_png(&png, MAX_COVER_DIMENSION)
            .unwrap_err()
            .to_string()
            .contains("exceed the maximum of 4096x4096"));

        let png = structural_png(4097, 4097, &[]);
        assert!(preflight_png(&png, MAX_COVER_DIMENSION)
            .unwrap_err()
            .to_string()
            .contains("exceed the maximum of 4096x4096"));

        // The Reddit carrier takes the same cover as far as 8192 a side.
        let png = structural_png(8192, 8192, &[]);
        assert!(preflight_png(&png, MAX_REDDIT_COVER_DIMENSION).is_ok());

        let png = structural_png(8193, 8193, &[]);
        assert!(preflight_png(&png, MAX_REDDIT_COVER_DIMENSION)
            .unwrap_err()
            .to_string()
            .contains("exceed the maximum of 8192x8192"));
    }

    #[test]
    fn preflight_still_bounds_decode_bytes_within_the_dimension_limit() {
        // 8192x8192 at 8-bit RGBA needs 268,443,648 bytes of filtered scanlines,
        // which is what MAX_DECODE_BYTES was raised past.
        let png = structural_png_typed(8192, 8192, 8, TRUECOLOR_RGBA, &[]);
        assert!(preflight_png(&png, MAX_REDDIT_COVER_DIMENSION).is_ok());

        // The same geometry at 16-bit stays rejected: ~384 MiB of scanlines.
        let png = structural_png_typed(8192, 8192, 16, TRUECOLOR_RGB, &[]);
        assert!(preflight_png(&png, MAX_REDDIT_COVER_DIMENSION)
            .unwrap_err()
            .to_string()
            .contains("Inflated image exceeds safety limit"));
    }

    #[test]
    fn compaction_discards_bytes_after_iend() {
        let mut png = structural_png(68, 68, &[]);
        png.extend_from_slice(b"trailing garbage");
        let ihdr = read_required_ihdr(&png).unwrap();
        let first_chunk_pos = ihdr.offset + ihdr.total_size;
        compact_chunks_after_ihdr(&mut png, first_chunk_pos, |_, _| true).unwrap();
        assert!(png.ends_with(&make_png_chunk(TYPE_IEND, &[]).unwrap()));
    }

    #[test]
    fn pixel_decode_keeps_only_critical_chunks_and_trns() {
        let text = make_png_chunk(*b"tEXt", b"Comment\0hello").unwrap();
        let trns = make_png_chunk(TYPE_TRNS, &[0, 1, 0, 2, 0, 3]).unwrap();
        let idat = make_png_chunk(TYPE_IDAT, b"not really zlib").unwrap();
        let unknown_critical = make_png_chunk(*b"ABCD", b"x").unwrap();
        let mut png = structural_png(
            4,
            4,
            &[
                text.clone(),
                trns.clone(),
                idat.clone(),
                unknown_critical.clone(),
            ],
        );
        let capacity = png.capacity();
        retain_pixel_decode_chunks(&mut png).unwrap();
        assert_eq!(png, structural_png(4, 4, &[trns, idat, unknown_critical]));
        // Compacted in place: no second buffer.
        assert_eq!(png.capacity(), capacity);
    }

    #[test]
    fn rgba_sbit_is_rewritten_as_valid_palette_sbit() {
        let chunk = palette_sbit_chunk(&[8, 7, 6, 5]).unwrap();
        let parsed = read_png_chunk(&chunk, 0, "header", "length", "crc").unwrap();
        assert_eq!(parsed.kind, TYPE_SBIT);
        assert_eq!(parsed.data, &[8, 7, 6]);
        assert_eq!(parsed.total_size, chunk.len());
    }

    // Reference implementation of the Adam7 layout, written straight from the
    // spec tables rather than sharing inflated_image_bytes()' loop, so the two
    // can disagree if the real one is wrong.
    fn adam7_reference(width: usize, height: usize, bits_per_pixel: usize) -> usize {
        const PASSES: [(usize, usize, usize, usize); 7] = [
            (0, 0, 8, 8),
            (4, 0, 8, 8),
            (0, 4, 4, 8),
            (2, 0, 4, 4),
            (0, 2, 2, 4),
            (1, 0, 2, 2),
            (0, 1, 1, 2),
        ];
        let mut total = 0;
        for (x_start, y_start, x_step, y_step) in PASSES {
            if width <= x_start || height <= y_start {
                continue;
            }
            let pass_width = (width - x_start).div_ceil(x_step);
            let pass_height = (height - y_start).div_ceil(y_step);
            total += ((pass_width * bits_per_pixel).div_ceil(8) + 1) * pass_height;
        }
        total
    }

    #[test]
    fn interlaced_inflated_size_matches_adam7_layout() {
        for &(w, h) in &[
            (1usize, 1usize),
            (3, 5),
            (8, 8),
            (9, 9),
            (17, 13),
            (64, 1),
            (1, 64),
            (100, 37),
            (900, 900),
        ] {
            for &bpp in &[8usize, 24, 32] {
                let non_interlaced = inflated_image_bytes(w, h, bpp, 0).unwrap();
                let interlaced = inflated_image_bytes(w, h, bpp, 1).unwrap();

                assert_eq!(non_interlaced, ((w * bpp).div_ceil(8) + 1) * h);
                assert_eq!(interlaced, adam7_reference(w, h, bpp));
                // Adam7 always costs more than the flat layout: ~1.875x the
                // filter bytes, plus per-pass row padding. The pre-fix estimate
                // used the flat formula for both, so it under-counted here.
                assert!(
                    interlaced >= non_interlaced,
                    "{w}x{h} bpp={bpp}: interlaced {interlaced} < flat {non_interlaced}"
                );
            }
        }
    }

    #[test]
    fn inflated_size_overflow_is_reported_not_wrapped() {
        assert!(inflated_image_bytes(usize::MAX, usize::MAX, 32, 0).is_err());
        assert!(inflated_image_bytes(usize::MAX, usize::MAX, 32, 1).is_err());
        assert_eq!(inflated_image_bytes(0, 10, 32, 0).unwrap(), 0);
        assert_eq!(inflated_image_bytes(10, 0, 32, 1).unwrap(), 0);
    }
}
