use crate::common::MAX_PROGRAM_FILE_SIZE;
use crate::file_utils::{pread_exact, require_file_did_not_grow, OpenInputFile};
use anyhow::{anyhow, bail, Context, Result};
use flate2::write::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use std::cmp::{max, min};
use std::fs::File;
use std::io::{self, IoSlice, Write};
use zeroize::{Zeroize, Zeroizing};

const ZLIB_BUFSIZE: usize = 2 * 1024 * 1024;
const MIN_INFLATE_INITIAL_RESERVE: usize = 256 * 1024;
const MAX_INFLATE_INITIAL_RESERVE: usize = 64 * 1024 * 1024;

struct ChunkWriter<F> {
    on_chunk: F,
    callback_error: Option<anyhow::Error>,
}

impl<F> ChunkWriter<F> {
    fn new(on_chunk: F) -> Self {
        Self {
            on_chunk,
            callback_error: None,
        }
    }

    fn take_error(&mut self) -> Option<anyhow::Error> {
        self.callback_error.take()
    }
}

impl<F> Write for ChunkWriter<F>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        match (self.on_chunk)(buf) {
            Ok(()) => Ok(buf.len()),
            Err(err) => {
                self.callback_error = Some(err);
                Err(io::Error::other("zlib deflate output handler failed"))
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn inflate_reserve_hint(input_size: usize, max_output_size: usize) -> usize {
    if max_output_size == 0 {
        return 0;
    }

    let capped_limit = min(max_output_size, MAX_INFLATE_INITIAL_RESERVE);
    let mut hint = min(max(input_size, MIN_INFLATE_INITIAL_RESERVE), capped_limit);
    if hint <= capped_limit / 2 {
        hint *= 2;
    }
    hint
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InflateMode {
    Probe,
    Stored,
    RawFallback,
    Zlib,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StoredState {
    BlockHdr,
    BlockData,
    Adler,
}

/// A zlib stream inflated as it arrives, in pieces of any size, with each run
/// of output handed to the sink under a ceiling on the total. Bytes after the
/// end of the stream are refused, whether in the piece that ends it or a later
/// one, and `finish` refuses a stream that never ended. Whole-buffer inflation
/// is one `feed` and `finish`. (`zlib_inflate_prefix`, which stops short of
/// the end on purpose, is separate.)
///
/// Stored streams (`0x78 0x01` opening with a type-0 stored block -- what
/// conceal emits for already-compressed payloads) bypass `flate2`: block
/// headers are parsed directly, slices are handed straight to `on_output`
/// without allocating or copying through a 2 MiB scratch buffer, and Adler-32
/// runs with SIMD acceleration. A 32 KiB sliding window is maintained so a
/// mixed RFC 1950 FLEVEL-0 stream that later switches to a Huffman block falls
/// back seamlessly to raw deflate primed via a synthetic stored block.
struct IncrementalInflater {
    decoder: Option<Decompress>,
    buffer: Option<Zeroizing<Vec<u8>>>,
    window: Option<Zeroizing<Vec<u8>>>,
    window_filled: usize,
    raw_skip_primed: usize,
    max_output_size: usize,
    total_output: usize,
    probe_buf: [u8; 3],
    probe_len: usize,
    small_buf: [u8; 5],
    small_len: usize,
    block_rem: usize,
    adler: Adler32,
    mode: InflateMode,
    stored_state: StoredState,
    is_final_block: bool,
    raw_deflate_done: bool,
    ended: bool,
}

impl IncrementalInflater {
    const WINDOW_BYTES: usize = 32 * 1024;

    fn new(max_output_size: usize) -> Self {
        Self {
            decoder: None,
            buffer: None,
            window: None,
            window_filled: 0,
            raw_skip_primed: 0,
            max_output_size,
            total_output: 0,
            probe_buf: [0; 3],
            probe_len: 0,
            small_buf: [0; 5],
            small_len: 0,
            block_rem: 0,
            adler: Adler32::new(),
            mode: InflateMode::Probe,
            stored_state: StoredState::BlockHdr,
            is_final_block: false,
            raw_deflate_done: false,
            ended: false,
        }
    }

    fn enter_zlib_mode(&mut self, zlib_header: bool) {
        self.decoder = Some(Decompress::new(zlib_header));
        self.buffer = Some(Zeroizing::new(vec![0u8; ZLIB_BUFSIZE]));
        self.mode = if zlib_header {
            InflateMode::Zlib
        } else {
            InflateMode::RawFallback
        };
    }

    fn record_window(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let Some(window) = self.window.as_mut() else {
            return;
        };
        if bytes.len() >= Self::WINDOW_BYTES {
            window[..Self::WINDOW_BYTES]
                .copy_from_slice(&bytes[bytes.len() - Self::WINDOW_BYTES..]);
            self.window_filled = Self::WINDOW_BYTES;
            return;
        }
        let keep = self.window_filled.min(Self::WINDOW_BYTES - bytes.len());
        if keep > 0 {
            window.copy_within(self.window_filled - keep..self.window_filled, 0);
        }
        window[keep..keep + bytes.len()].copy_from_slice(bytes);
        self.window_filled = keep + bytes.len();
    }

    fn emit_output(
        &mut self,
        bytes: &[u8],
        on_output: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if bytes.len() > self.max_output_size.saturating_sub(self.total_output) {
            bail!("Zlib Compression Error: Inflated data exceeds maximum program size limit.");
        }
        on_output(bytes)?;
        self.total_output += bytes.len();
        Ok(())
    }

    fn consume_adler(&mut self, data: &[u8]) -> Result<()> {
        if self.ended {
            if !data.is_empty() {
                bail!("zlib inflate failed: trailing data after stream.");
            }
            return Ok(());
        }
        let need = 4 - self.small_len;
        let take = need.min(data.len());
        self.small_buf[self.small_len..self.small_len + take].copy_from_slice(&data[..take]);
        self.small_len += take;
        let rest = &data[take..];
        if self.small_len == 4 {
            let expected = u32::from_be_bytes([
                self.small_buf[0],
                self.small_buf[1],
                self.small_buf[2],
                self.small_buf[3],
            ]);
            if expected != self.adler.finish() {
                bail!("zlib inflate failed: incorrect data check.");
            }
            self.ended = true;
            if !rest.is_empty() {
                bail!("zlib inflate failed: trailing data after stream.");
            }
        }
        Ok(())
    }

    fn feed(
        &mut self,
        mut data: &[u8],
        on_output: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.ended {
            bail!("zlib inflate failed: trailing data after stream.");
        }
        if self.mode == InflateMode::Probe {
            let need = self.probe_buf.len() - self.probe_len;
            let take = need.min(data.len());
            self.probe_buf[self.probe_len..self.probe_len + take].copy_from_slice(&data[..take]);
            self.probe_len += take;
            data = &data[take..];
            if self.probe_len < self.probe_buf.len() {
                return Ok(());
            }
            if self.probe_buf[0] == ZLIB_STORED_HEADER[0]
                && self.probe_buf[1] == ZLIB_STORED_HEADER[1]
                && (self.probe_buf[2] & 0xFE) == 0
            {
                self.mode = InflateMode::Stored;
                self.stored_state = StoredState::BlockHdr;
                self.small_buf[0] = self.probe_buf[2];
                self.small_len = 1;
                self.window = Some(Zeroizing::new(vec![0u8; Self::WINDOW_BYTES]));
            } else {
                self.enter_zlib_mode(true);
                let probed = self.probe_buf;
                self.feed_zlib(&probed, false, on_output)?;
            }
            if data.is_empty() {
                return Ok(());
            }
        }

        match self.mode {
            InflateMode::Stored => self.feed_stored(data, on_output),
            InflateMode::RawFallback => self.feed_raw_fallback(data, on_output),
            InflateMode::Zlib => {
                self.feed_zlib(data, false, on_output)?;
                Ok(())
            }
            InflateMode::Probe => unreachable!(),
        }
    }

    fn feed_stored(
        &mut self,
        mut data: &[u8],
        on_output: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let mut deferred_full: &[u8] = &[];
        while !data.is_empty() {
            if self.ended {
                bail!("zlib inflate failed: trailing data after stream.");
            }
            if self.stored_state == StoredState::Adler {
                return self.consume_adler(data);
            }
            if self.stored_state == StoredState::BlockHdr {
                if self.small_len == 0 {
                    self.small_buf[0] = data[0];
                    self.small_len = 1;
                    data = &data[1..];
                }
                let btype = (self.small_buf[0] >> 1) & 3;
                if btype == 3 {
                    bail!("zlib inflate failed: invalid block type.");
                }
                if btype != 0 {
                    if !deferred_full.is_empty() {
                        self.record_window(deferred_full);
                    }
                    // Mixed RFC 1950 FLEVEL-0 stream switching to Huffman: prime
                    // a raw deflate decoder with the last 32 KiB via a synthetic
                    // non-final stored block, discarding those already-emitted bytes.
                    let first_byte = self.small_buf[0];
                    self.small_len = 0;
                    let saved_window = self.window.take();
                    let filled = self.window_filled;
                    self.enter_zlib_mode(false);
                    if let Some(win) = saved_window {
                        if filled > 0 {
                            let len = filled as u16;
                            let hdr = [
                                0u8,
                                (len & 0xff) as u8,
                                (len >> 8) as u8,
                                (!len & 0xff) as u8,
                                (!len >> 8) as u8,
                            ];
                            self.raw_skip_primed = filled;
                            self.feed_zlib(&hdr, true, on_output)?;
                            self.feed_zlib(&win[..filled], true, on_output)?;
                        }
                    }
                    self.feed_raw_fallback(&[first_byte], on_output)?;
                    if !data.is_empty() {
                        self.feed_raw_fallback(data, on_output)?;
                    }
                    return Ok(());
                }
                let need = 5 - self.small_len;
                let take = need.min(data.len());
                self.small_buf[self.small_len..self.small_len + take]
                    .copy_from_slice(&data[..take]);
                self.small_len += take;
                data = &data[take..];
                if self.small_len < 5 {
                    break;
                }
                let len = u16::from_le_bytes([self.small_buf[1], self.small_buf[2]]);
                let nlen = u16::from_le_bytes([self.small_buf[3], self.small_buf[4]]);
                if !len != nlen {
                    bail!("zlib inflate failed: invalid stored block lengths.");
                }
                self.is_final_block = (self.small_buf[0] & 1) != 0;
                self.block_rem = usize::from(len);
                self.small_len = 0;
                self.stored_state = if self.block_rem == 0 {
                    if self.is_final_block {
                        StoredState::Adler
                    } else {
                        StoredState::BlockHdr
                    }
                } else {
                    StoredState::BlockData
                };
                continue;
            }
            // StoredState::BlockData
            let take = data.len().min(self.block_rem);
            let piece = &data[..take];
            self.adler.update(piece);
            if piece.len() >= Self::WINDOW_BYTES {
                deferred_full = piece;
            } else {
                if !deferred_full.is_empty() {
                    self.record_window(deferred_full);
                    deferred_full = &[];
                }
                self.record_window(piece);
            }
            self.emit_output(piece, on_output)?;
            self.block_rem -= take;
            data = &data[take..];
            if self.block_rem == 0 {
                self.stored_state = if self.is_final_block {
                    StoredState::Adler
                } else {
                    StoredState::BlockHdr
                };
            }
        }
        if !deferred_full.is_empty() {
            self.record_window(deferred_full);
        }
        Ok(())
    }

    fn feed_raw_fallback(
        &mut self,
        data: &[u8],
        on_output: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if self.raw_deflate_done {
            return self.consume_adler(data);
        }
        let leftover = self.feed_zlib(data, true, on_output)?;
        if self.raw_deflate_done && leftover > 0 {
            self.consume_adler(&data[data.len() - leftover..])?;
        }
        Ok(())
    }

    fn feed_zlib(
        &mut self,
        mut data: &[u8],
        raw_mode: bool,
        on_output: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<usize> {
        loop {
            if self.ended {
                if !data.is_empty() {
                    bail!("zlib inflate failed: trailing data after stream.");
                }
                return Ok(0);
            }
            let (consumed, produced, status, buf_len) = {
                let decoder = self.decoder.as_mut().expect("zlib decoder initialized");
                let buffer = self.buffer.as_mut().expect("zlib scratch initialized");
                let input_before = decoder.total_in();
                let output_before = decoder.total_out();
                let status = decoder
                    .decompress(data, buffer, FlushDecompress::None)
                    .context("zlib inflate failed")?;
                let consumed = (decoder.total_in() - input_before) as usize;
                let produced = (decoder.total_out() - output_before) as usize;
                (consumed, produced, status, buffer.len())
            };
            data = &data[consumed..];

            if produced != 0 {
                let skip = self.raw_skip_primed.min(produced);
                self.raw_skip_primed -= skip;
                let emit_len = produced - skip;
                if emit_len != 0 {
                    if emit_len > self.max_output_size.saturating_sub(self.total_output) {
                        bail!("Zlib Compression Error: Inflated data exceeds maximum program size limit.");
                    }
                    let buffer = self.buffer.as_ref().expect("zlib scratch initialized");
                    let slice = &buffer[skip..produced];
                    if raw_mode {
                        self.adler.update(slice);
                    }
                    on_output(slice)?;
                    self.total_output += emit_len;
                }
            }
            if status == Status::StreamEnd {
                if raw_mode {
                    self.raw_deflate_done = true;
                    self.small_len = 0;
                    return Ok(data.len());
                }
                self.ended = true;
                continue;
            }
            // Piece used up and nothing held back (the output buffer was not
            // filled): wait for the next piece.
            if data.is_empty() && produced < buf_len {
                return Ok(0);
            }
            if consumed == 0 && produced == 0 {
                bail!("zlib inflate failed: truncated or stalled stream.");
            }
        }
    }

    /// Total bytes produced; fails unless the stream ended.
    fn finish(&self) -> Result<usize> {
        if !self.ended {
            bail!("zlib inflate failed: truncated or stalled stream.");
        }
        Ok(self.total_output)
    }
}

fn inflate_to_vec_bounded(data: &[u8], max_output_size: usize) -> Result<Vec<u8>> {
    let mut output = Zeroizing::new(Vec::new());
    output
        .try_reserve_exact(inflate_reserve_hint(data.len(), max_output_size))
        .map_err(|_| {
            anyhow::anyhow!("Zlib Compression Error: Unable to allocate inflate buffer.")
        })?;
    let mut inflater = IncrementalInflater::new(max_output_size);
    inflater.feed(data, &mut |chunk| {
        output.try_reserve(chunk.len()).map_err(|_| {
            anyhow::anyhow!("Zlib Compression Error: Unable to allocate inflate buffer.")
        })?;
        output.extend_from_slice(chunk);
        Ok(())
    })?;
    inflater.finish()?;
    Ok(std::mem::take(&mut *output))
}

/// Deflate level for a payload that is worth deflating. Level 6, not 9: level 9
/// costs substantially more time for only a marginal ratio improvement. Matches
/// the C++ implementation, which passes libdeflate level 6 here.
///
/// Inputs that already live in a compressed container gain ~0% from a second
/// deflate pass but cost real time, so they are stored instead -- see
/// `store_zlib_*` below. This holds in every mode: the Mastodon budget is the
/// tightest one, but deflating a .zip/.mp4 does not buy any of it back either.
fn payload_deflate_level() -> Compression {
    Compression::default()
}

/// Largest run of bytes a single deflate *stored* block can carry: its length is
/// a 16-bit field, so 65535 is the maximum, and taking the maximum is what makes
/// the stream below byte-identical to the C++ implementation's.
const STORED_BLOCK_MAX_BYTES: usize = 65535;

/// RFC 1950 header for a stored stream: CMF 0x78 (deflate, 32 KiB window) and
/// FLG 0x01 (FLEVEL 0, no preset dictionary, and 0x7801 % 31 == 0 as the format
/// requires).
pub(crate) const ZLIB_STORED_HEADER: [u8; 2] = [0x78, 0x01];

/// Running Adler-32, the RFC 1950 stream checksum.
///
/// Written out here rather than pulled from a crate: it is fifteen lines, and the
/// stored writer below is the only caller. `flate2` computes one internally but
/// does not expose it.
struct Adler32 {
    a: u32,
    b: u32,
}

impl Adler32 {
    /// Largest run that can be summed before `b` could overflow a u32.
    const MAX_RUN: usize = 5552;
    const MODULUS: u32 = 65521;

    fn new() -> Self {
        Self { a: 1, b: 0 }
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "ssse3")]
    unsafe fn update_ssse3(&mut self, data: &[u8]) {
        use std::arch::x86_64::*;
        let zero = _mm_setzero_si128();
        let weights = _mm_setr_epi8(16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1);
        let ones16 = _mm_set1_epi16(1);

        let mut a = self.a;
        let mut b = self.b;
        let mut offset = 0usize;
        // Process 2048-byte chunks (128 * 16 B) so every intermediate lane
        // stays far below u32::MAX/i32::MAX without needing inner modulos.
        const SIMD_RUN: usize = 2048;
        while data.len() - offset >= 16 {
            let chunk_len = ((data.len() - offset).min(SIMD_RUN)) & !15;
            let mut vs1 = _mm_cvtsi32_si128(a as i32);
            let mut vs1_acc = zero;
            let mut vs2 = zero;
            let end = offset + chunk_len;
            while offset < end {
                let bytes = _mm_loadu_si128(data.as_ptr().add(offset) as *const __m128i);
                vs1_acc = _mm_add_epi32(vs1_acc, vs1);
                let sad = _mm_sad_epu8(bytes, zero);
                vs1 = _mm_add_epi32(vs1, sad);
                let prod = _mm_maddubs_epi16(bytes, weights);
                let sums = _mm_madd_epi16(prod, ones16);
                vs2 = _mm_add_epi32(vs2, sums);
                offset += 16;
            }
            let mut s1_lanes = [0u32; 4];
            let mut acc_lanes = [0u32; 4];
            let mut s2_lanes = [0u32; 4];
            _mm_storeu_si128(s1_lanes.as_mut_ptr() as *mut __m128i, vs1);
            _mm_storeu_si128(acc_lanes.as_mut_ptr() as *mut __m128i, vs1_acc);
            _mm_storeu_si128(s2_lanes.as_mut_ptr() as *mut __m128i, vs2);
            let total_s1 = u64::from(s1_lanes[0]) + u64::from(s1_lanes[2]);
            let total_acc = u64::from(acc_lanes[0]) + u64::from(acc_lanes[2]);
            let total_weighted = u64::from(s2_lanes[0])
                + u64::from(s2_lanes[1])
                + u64::from(s2_lanes[2])
                + u64::from(s2_lanes[3]);
            a = (total_s1 % u64::from(Self::MODULUS)) as u32;
            b = ((u64::from(b) + total_acc * 16 + total_weighted) % u64::from(Self::MODULUS))
                as u32;
        }
        self.a = a;
        self.b = b;
        if offset < data.len() {
            self.update_scalar(&data[offset..]);
        }
    }

    fn update_scalar(&mut self, data: &[u8]) {
        for run in data.chunks(Self::MAX_RUN) {
            for &byte in run {
                self.a += u32::from(byte);
                self.b += self.a;
            }
            self.a %= Self::MODULUS;
            self.b %= Self::MODULUS;
        }
    }

    fn update(&mut self, data: &[u8]) {
        #[cfg(target_arch = "x86_64")]
        if data.len() >= 64 && std::is_x86_feature_detected!("ssse3") {
            // SAFETY: SSSE3 support was just verified at runtime.
            unsafe { self.update_ssse3(data) };
            return;
        }
        self.update_scalar(data);
    }

    fn finish(&self) -> u32 {
        (self.b << 16) | self.a
    }
}

/// Adler-32 of `data`, as zlib computes it.
pub(crate) fn adler32(data: &[u8]) -> u32 {
    let mut sum = Adler32::new();
    sum.update(data);
    sum.finish()
}

/// The Adler-32 of two pieces joined, from each piece's checksum and the
/// second piece's length (zlib's `adler32_combine`).
pub(crate) fn adler32_combine(first: u32, second: u32, second_len: usize) -> u32 {
    const BASE: u64 = Adler32::MODULUS as u64;
    let remainder = second_len as u64 % BASE;
    let mut sum1 = u64::from(first & 0xffff);
    let mut sum2 = (remainder * sum1) % BASE;
    sum1 += u64::from(second & 0xffff) + BASE - 1;
    sum2 += u64::from(first >> 16) + u64::from(second >> 16) + BASE - remainder;
    if sum1 >= BASE {
        sum1 -= BASE;
    }
    if sum1 >= BASE {
        sum1 -= BASE;
    }
    if sum2 >= BASE << 1 {
        sum2 -= BASE << 1;
    }
    if sum2 >= BASE {
        sum2 -= BASE;
    }
    ((sum2 << 16) | sum1) as u32
}

/// Raw-deflate one slice of a larger stream at level 6 into `out` (cleared
/// first): ended with a sync flush -- an empty stored block, so the next slice
/// can follow it -- unless it is the `last`, which finishes the stream.
/// miniz_oxide takes no preset dictionary, so each slice starts its own window.
pub(crate) fn deflate_raw_slice(input: &[u8], last: bool, out: &mut Vec<u8>) -> Result<()> {
    compress_slice(
        &mut flate2::Compress::new(Compression::new(6), false),
        input,
        last,
        out,
    )
}

fn compress_slice(
    compressor: &mut flate2::Compress,
    input: &[u8],
    last: bool,
    out: &mut Vec<u8>,
) -> Result<()> {
    use flate2::{FlushCompress, Status};
    out.clear();
    out.reserve(input.len() + input.len() / 8 + 1024);
    let flush = if last {
        FlushCompress::Finish
    } else {
        FlushCompress::Sync
    };
    loop {
        let consumed = compressor.total_in() as usize;
        if out.len() == out.capacity() {
            out.reserve(input.len() / 8 + 1024);
        }
        let status = compressor
            .compress_vec(&input[consumed..], out, flush)
            .map_err(|_| anyhow!("zlib deflate failed"))?;
        let done = compressor.total_in() as usize == input.len() && out.len() < out.capacity();
        if (last && status == Status::StreamEnd) || (!last && done) {
            return Ok(());
        }
    }
}

/// Emits a *stored* (level 0) RFC 1950 stream one block at a time.
///
/// A stored block applies no entropy coding, so once the block split is fixed the
/// encoding is fully determined: the zlib header, then each block as a one-byte
/// type field plus LEN and !LEN little-endian, then the Adler-32 of the input.
/// Only the split is a choice, and encoders do not agree on it -- libdeflate
/// fills each block to the 65535-byte maximum, while zlib stops at 65531 and can
/// add a trailing empty block, so the same bytes stored by zlib come out a few
/// bytes longer. The C++ implementation stores through libdeflate, so writing the
/// blocks here, rather than asking `flate2` for them, is what keeps the two
/// implementations' output identical rather than merely mutually readable.
///
/// Blocks are handed in as they are produced, so a payload is never buffered
/// whole: the file path below reads one block at a time.
struct StoredZlibWriter<F> {
    on_chunk: F,
    adler: Adler32,
}

impl<F> StoredZlibWriter<F>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    fn new(mut on_chunk: F) -> Result<Self> {
        on_chunk(&ZLIB_STORED_HEADER)?;
        Ok(Self {
            on_chunk,
            adler: Adler32::new(),
        })
    }

    /// Write one stored block. `block` must be at most `STORED_BLOCK_MAX_BYTES`,
    /// and every block before the final one must be exactly that size for the
    /// output to match libdeflate's.
    fn write_block(&mut self, block: &[u8], is_final: bool) -> Result<()> {
        // A real check, not debug_assert!: that is compiled out of release
        // builds, where an oversized block would be silently truncated by the
        // 16-bit LEN field below.
        let len = u16::try_from(block.len())
            .map_err(|_| anyhow!("StoredZlibWriter: stored block exceeds 65535 bytes."))?;
        let header = [
            u8::from(is_final),
            (len & 0xff) as u8,
            (len >> 8) as u8,
            (!len & 0xff) as u8,
            (!len >> 8) as u8,
        ];
        (self.on_chunk)(&header)?;

        if !block.is_empty() {
            (self.on_chunk)(block)?;
            self.adler.update(block);
        }
        Ok(())
    }

    fn finish(mut self) -> Result<()> {
        (self.on_chunk)(&self.adler.finish().to_be_bytes())
    }
}

/// Byte offsets of the blocks a stored stream of `total` bytes is split into.
/// Always yields at least one block, so empty input still produces the empty
/// final block libdeflate emits for it.
fn stored_block_spans(total: usize) -> impl Iterator<Item = (usize, usize, bool)> {
    let mut offset = 0usize;
    let mut done = false;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        let remaining = total - offset;
        let len = remaining.min(STORED_BLOCK_MAX_BYTES);
        let is_final = remaining <= STORED_BLOCK_MAX_BYTES;
        let span = (offset, len, is_final);
        offset += len;
        done = is_final;
        Some(span)
    })
}

/// Exact size of the stored stream `zlib_store_span`/`zlib_deflate_file` emit
/// for `input_size` bytes of stored input.
pub fn zlib_stored_stream_size(input_size: usize) -> Result<usize> {
    const BLOCK_HEADER_BYTES: usize = 5;
    const ADLER32_BYTES: usize = 4;
    // stored_block_spans() always yields at least one block, even for empty input.
    let blocks = input_size.div_ceil(STORED_BLOCK_MAX_BYTES).max(1);
    blocks
        .checked_mul(BLOCK_HEADER_BYTES)
        .and_then(|size| size.checked_add(input_size))
        .and_then(|size| size.checked_add(ZLIB_STORED_HEADER.len() + ADLER32_BYTES))
        .ok_or_else(|| anyhow!("Zlib Compression Error: Stored stream size overflow."))
}

/// Upper bound on what `zlib_deflate_file` emits for `input_size` bytes:
/// exact when the input is stored, generous when it is deflated.
/// Incompressible input does not stay within `zlib_stored_stream_size` once
/// deflated -- the streaming encoder falls back to smaller stored blocks than
/// 64 KiB -- so a buffer reserved to that size would have to grow once more,
/// copying the whole payload, at the very end.
pub fn zlib_payload_stream_bound(input_size: usize, is_compressed_file: bool) -> Result<usize> {
    const FIXED_SLACK: usize = 1024 * 1024;
    let stored = zlib_stored_stream_size(input_size)?;
    if is_compressed_file {
        return Ok(stored);
    }
    let deflated = input_size
        .checked_add(input_size / 1024)
        .and_then(|size| size.checked_add(FIXED_SLACK))
        .ok_or_else(|| anyhow!("Zlib Compression Error: Deflate bound overflow."))?;
    Ok(stored.max(deflated))
}

/// Wrap `data` in a *stored* (level 0) RFC 1950 stream. Used for the Mastodon
/// iCCP profile, whose contents are ciphertext: deflating it costs real time and
/// yields slightly more output than storing it.
pub fn zlib_store_span<F>(data: &[u8], on_chunk: F) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    let mut writer = StoredZlibWriter::new(on_chunk)?;
    for (offset, len, is_final) in stored_block_spans(data.len()) {
        writer.write_block(&data[offset..offset + len], is_final)?;
    }
    writer.finish()
}

/// Stored (level 0) stream for a payload file, read in 2 MiB page-aligned
/// chunks and sliced into exact 65535-byte stored blocks so the secret is never
/// held whole in memory while avoiding per-block misaligned pread() syscalls.
fn zlib_store_file<F>(input: &OpenInputFile, on_chunk: F) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    const READ_CHUNK_BYTES: usize = 2 * 1024 * 1024;
    let total = input.size();
    let mut writer = StoredZlibWriter::new(on_chunk)?;
    let mut buffer = Zeroizing::new(vec![0u8; total.min(READ_CHUNK_BYTES) + STORED_BLOCK_MAX_BYTES]);

    let mut file_offset = 0usize;
    let mut carry = 0usize;
    while file_offset < total {
        let take = READ_CHUNK_BYTES.min(total - file_offset);
        pread_exact(input.file(), &mut buffer[carry..carry + take], file_offset)?;
        file_offset += take;
        let available = carry + take;
        let remaining_in_file = total - file_offset;

        let mut pos = 0usize;
        while pos + STORED_BLOCK_MAX_BYTES < available
            || (remaining_in_file > 0 && pos + STORED_BLOCK_MAX_BYTES == available)
        {
            writer.write_block(&buffer[pos..pos + STORED_BLOCK_MAX_BYTES], false)?;
            pos += STORED_BLOCK_MAX_BYTES;
        }
        carry = available - pos;
        if carry > 0 && pos > 0 {
            buffer.copy_within(pos..available, 0);
        }
    }

    writer.write_block(&buffer[..carry], true)?;
    require_file_did_not_grow(input)?;
    writer.finish()
}

/// Above this size a payload is deflated in parallel slices.
const PARALLEL_DEFLATE_THRESHOLD: usize = 64 * 1024 * 1024;
/// The same where speed matters more than size. The slices use the same
/// compressor as the single stream, so two threads and more than two slices
/// already pay.
const PARALLEL_DEFLATE_FAST_THRESHOLD: usize = 2 * 1024 * 1024;
const PARALLEL_SLICE_BYTES: usize = 1024 * 1024;

/// RFC 1950 header for a deflate stream at the default level: CMF 0x78
/// (deflate, 32 KiB window), FLG 0x9C (FLEVEL 2, no preset dictionary).
const ZLIB_DEFAULT_HEADER: [u8; 2] = [0x78, 0x9C];

/// Deflate a large payload in parallel, as the C++ build does: the file is
/// read a window at a time and its fixed 1 MiB slices are raw-deflated at level
/// 6 on worker threads, joined by sync flushes into one stream, with their
/// Adler-32s combined. A single stream ran ~20 MB/s on one core. The bytes
/// depend only on the slice size, not the thread count; memory stays bounded by
/// the window, and every buffer holding payload bytes is zeroized. Unlike the
/// C++ build, slices are not primed with the previous 32 KiB (miniz_oxide has
/// no preset dictionary), at a small cost in ratio.
fn parallel_deflate_file<F>(input: &OpenInputFile, threads: usize, mut on_chunk: F) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    use std::sync::{Mutex, RwLock};
    let size = input.size();
    let window_bytes = size.min(threads * 2 * PARALLEL_SLICE_BYTES);
    let window = RwLock::new(Zeroizing::new(vec![0u8; window_bytes]));
    let slots = window_bytes.div_ceil(PARALLEL_SLICE_BYTES);
    let outputs: Vec<_> = (0..slots)
        .map(|_| Mutex::new((Zeroizing::new(Vec::new()), 0u32)))
        .collect();
    let workers = threads.min(slots);
    let compressors: Vec<_> = (0..workers)
        .map(|_| Mutex::new(flate2::Compress::new(Compression::new(6), false)))
        .collect();
    on_chunk(&ZLIB_DEFAULT_HEADER)?;
    let mut adler = 1u32;
    crate::parallel::run_rounds(
        workers,
        |part, length: (usize, bool)| {
            let (length, last) = length;
            let data = window.read().unwrap();
            let mut compressor = compressors[part].lock().unwrap();
            for index in (part..length.div_ceil(PARALLEL_SLICE_BYTES)).step_by(workers) {
                let start = index * PARALLEL_SLICE_BYTES;
                let end = (start + PARALLEL_SLICE_BYTES).min(length);
                let mut output = outputs[index].lock().unwrap();
                compressor.reset();
                compress_slice(
                    &mut compressor,
                    &data[start..end],
                    last && end == length,
                    &mut output.0,
                )?;
                output.1 = adler32(&data[start..end]);
            }
            Ok(())
        },
        |run| {
            let mut offset = 0;
            while offset < size {
                let length = window_bytes.min(size - offset);
                pread_exact(input.file(), &mut window.write().unwrap()[..length], offset)?;
                let last = offset + length == size;
                if last {
                    require_file_did_not_grow(input)?;
                }
                run((length, last))?;
                for (index, out) in outputs
                    .iter()
                    .take(length.div_ceil(PARALLEL_SLICE_BYTES))
                    .enumerate()
                {
                    let mut output = out.lock().unwrap();
                    on_chunk(&output.0)?;
                    output.0.zeroize();
                    let slice_len = PARALLEL_SLICE_BYTES.min(length - index * PARALLEL_SLICE_BYTES);
                    adler = adler32_combine(adler, output.1, slice_len);
                }
                offset += length;
            }
            Ok(())
        },
    )?;
    on_chunk(&adler.to_be_bytes())
}

/// The payload file as a zlib stream: stored if it is already compressed,
/// deflated otherwise.
///
/// `speed_over_size` lets payloads from a few MiB up be deflated in parallel.
/// That costs some size, so only the default mode, whose limit is far away,
/// asks for it: in the others a file could stop fitting.
pub fn zlib_deflate_file<F>(
    input: &OpenInputFile,
    is_compressed_file: bool,
    speed_over_size: bool,
    on_chunk: F,
) -> Result<()>
where
    F: FnMut(&[u8]) -> Result<()>,
{
    // An already-compressed payload is stored rather than deflated, and stored
    // framing is written directly so it matches the C++ implementation byte for
    // byte -- see StoredZlibWriter.
    if is_compressed_file {
        return zlib_store_file(input, on_chunk);
    }
    let threads = crate::parallel::worker_count();
    let threshold = if speed_over_size {
        PARALLEL_DEFLATE_FAST_THRESHOLD
    } else {
        PARALLEL_DEFLATE_THRESHOLD
    };
    if input.size() > threshold && threads >= 2 {
        return parallel_deflate_file(input, threads, on_chunk);
    }

    let mut input_buffer = Zeroizing::new(vec![0u8; ZLIB_BUFSIZE]);
    let mut encoder = ZlibEncoder::new(ChunkWriter::new(on_chunk), payload_deflate_level());
    let mut offset = 0usize;

    while offset < input.size() {
        let read_len = (input.size() - offset).min(input_buffer.len());
        pread_exact(input.file(), &mut input_buffer[..read_len], offset)?;

        if let Err(err) = encoder.write_all(&input_buffer[..read_len]) {
            if let Some(callback_error) = encoder.get_mut().take_error() {
                return Err(callback_error);
            }
            return Err(err).context("zlib deflate failed");
        }
        offset += read_len;
    }

    require_file_did_not_grow(input)?;

    if let Err(err) = encoder.try_finish() {
        if let Some(callback_error) = encoder.get_mut().take_error() {
            return Err(callback_error);
        }
        return Err(err).context("zlib deflate failed");
    }

    if let Some(callback_error) = encoder.get_mut().take_error() {
        return Err(callback_error);
    }

    Ok(())
}

pub fn zlib_inflate_span_bounded(data: &[u8], max_output_size: usize) -> Result<Vec<u8>> {
    inflate_to_vec_bounded(data, max_output_size)
}

/// Verify that `data` is a complete zlib stream expanding to at most
/// `max_output_size` bytes without retaining the inflated bytes. Returns the
/// inflated byte count.
pub fn zlib_validate_span_bounded(data: &[u8], max_output_size: usize) -> Result<usize> {
    let mut inflater = IncrementalInflater::new(max_output_size);
    inflater.feed(data, &mut |_| Ok(()))?;
    inflater.finish()
}

/// Inflate a zlib stream from `file` at `[offset, offset + length)` under
/// `max_output_size`, stopping early and returning `Ok(None)` if the stream is
/// invalid, exceeds the limit, or fails `accept_prefix` once `prefix_check_size`
/// bytes have been produced. Real read I/O errors propagate.
pub fn zlib_inflate_file_bounded(
    file: &File,
    mut offset: usize,
    length: usize,
    max_output_size: usize,
    prefix_check_size: usize,
    accept_prefix: impl Fn(&[u8]) -> bool,
) -> Result<Option<Vec<u8>>> {
    const READ_CHUNK: usize = 64 * 1024;
    let mut result = Zeroizing::new(Vec::new());
    let mut chunk = vec![0u8; length.min(READ_CHUNK)];
    let mut prefix_checked = prefix_check_size == 0;
    let mut rejected = false;
    let mut inflater = IncrementalInflater::new(max_output_size);

    let mut remaining = length;
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        pread_exact(file, &mut chunk[..take], offset)?;
        offset += take;
        remaining -= take;
        let step = inflater.feed(&chunk[..take], &mut |bytes| {
            result.try_reserve(bytes.len()).map_err(|_| {
                anyhow::anyhow!("Zlib Compression Error: Unable to allocate inflate buffer.")
            })?;
            result.extend_from_slice(bytes);
            if !prefix_checked && result.len() >= prefix_check_size {
                prefix_checked = true;
                if !accept_prefix(&result[..prefix_check_size]) {
                    rejected = true;
                    bail!("prefix rejected");
                }
            }
            Ok(())
        });
        if rejected || step.is_err() {
            return Ok(None);
        }
    }

    if !prefix_checked || inflater.finish().is_err() {
        return Ok(None);
    }
    Ok(Some(std::mem::take(&mut *result)))
}

pub fn zlib_inflate_prefix(data: &[u8], prefix_size: usize) -> Result<Vec<u8>> {
    if prefix_size == 0 {
        return Ok(Vec::new());
    }

    let mut decoder = Decompress::new(true);
    let mut prefix = Zeroizing::new(Vec::with_capacity(prefix_size));
    let mut input_offset = 0usize;

    while prefix.len() < prefix_size {
        let remaining = prefix_size - prefix.len();
        let mut buffer = Zeroizing::new(vec![0u8; remaining.min(ZLIB_BUFSIZE)]);
        let input_before = decoder.total_in();
        let output_before = decoder.total_out();
        let status = decoder
            .decompress(&data[input_offset..], &mut buffer, FlushDecompress::None)
            .context("zlib inflate prefix failed")?;
        let consumed = (decoder.total_in() - input_before) as usize;
        let produced = (decoder.total_out() - output_before) as usize;
        input_offset += consumed;
        prefix.extend_from_slice(&buffer[..produced]);

        if status == Status::StreamEnd {
            break;
        }
        if consumed == 0 && produced == 0 {
            bail!("zlib inflate prefix failed: truncated or stalled stream.");
        }
    }
    Ok(std::mem::take(&mut *prefix))
}

fn write_ranges_vectored(
    file: &mut File,
    data: &[u8],
    ranges: &[(usize, usize)],
) -> Result<()> {
    let mut iov: [IoSlice<'_>; 64] = [IoSlice::new(&[]); 64];
    let mut idx = 0usize;
    let mut partial = 0usize;
    while idx < ranges.len() {
        let count = (ranges.len() - idx).min(iov.len());
        for k in 0..count {
            let (off, len) = ranges[idx + k];
            let skip = if k == 0 { partial } else { 0 };
            iov[k] = IoSlice::new(&data[off + skip..off + len]);
        }
        let written = match file.write_vectored(&iov[..count]) {
            Ok(0) => bail!("Write File Error: Failed to write complete output file."),
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(err)
                    .context("Write File Error: Failed to write complete output file.")
            }
        };
        let mut rem = written;
        while idx < ranges.len() {
            let avail = ranges[idx].1 - partial;
            if rem >= avail {
                rem -= avail;
                idx += 1;
                partial = 0;
            } else {
                partial += rem;
                break;
            }
        }
    }
    Ok(())
}

/// The streaming form of `zlib_inflate_to_file`: the zlib stream is handed
/// over in pieces as recovery's decrypt pass produces it, and inflated
/// straight to `file`, with the same output ceiling and errors. `finish`
/// reports a stream that ended early; `feed` any bytes after its end.
pub struct ZlibInflateToFile<'a> {
    inflater: IncrementalInflater,
    file: &'a mut File,
}

impl<'a> ZlibInflateToFile<'a> {
    pub fn new(file: &'a mut File) -> Self {
        Self {
            inflater: IncrementalInflater::new(MAX_PROGRAM_FILE_SIZE),
            file,
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<()> {
        let file = &mut *self.file;
        // Record (offset, len) pairs into `data` for stored-mode slices so one
        // writev() flushes an entire decrypted frame with zero copying.
        let data_base = data.as_ptr() as usize;
        let data_end = data_base + data.len();
        let mut ranges = [(0usize, 0usize); 64];
        let mut n_ranges = 0usize;

        self.inflater.feed(data, &mut |chunk| {
            let ptr = chunk.as_ptr() as usize;
            if ptr >= data_base && ptr + chunk.len() <= data_end {
                ranges[n_ranges] = (ptr - data_base, chunk.len());
                n_ranges += 1;
                if n_ranges == ranges.len() {
                    write_ranges_vectored(file, data, &ranges[..n_ranges])?;
                    n_ranges = 0;
                }
                Ok(())
            } else {
                if n_ranges > 0 {
                    write_ranges_vectored(file, data, &ranges[..n_ranges])?;
                    n_ranges = 0;
                }
                file.write_all(chunk)
                    .context("Write File Error: Failed to write complete output file.")
            }
        })?;
        if n_ranges > 0 {
            write_ranges_vectored(file, data, &ranges[..n_ranges])?;
        }
        Ok(())
    }

    /// Bytes written; fails unless the stream ended, or if it produced nothing.
    pub fn finish(self) -> Result<usize> {
        let total_output = self.inflater.finish()?;
        if total_output == 0 {
            bail!("Zlib Compression Error: Output file is empty. Inflating file failed.");
        }
        Ok(total_output)
    }
}

pub fn zlib_inflate_to_file(data: &[u8], file: &mut File) -> Result<usize> {
    let mut inflater = ZlibInflateToFile::new(file);
    inflater.feed(data)?;
    inflater.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::ZlibEncoder as ZE;
    use flate2::Compression as C;

    #[test]
    fn parallel_deflate_is_thread_count_independent_and_inflates() {
        use crate::common::FileTypeCheck;
        use crate::file_utils::open_input_file;
        // 5.5 slices of compressible text: several windows on two threads,
        // a partial final slice, and seams the inflate must cross.
        let mut data = Vec::new();
        let mut state = 7u32;
        while data.len() < PARALLEL_SLICE_BYTES * 11 / 2 {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            data.extend_from_slice(format!("word{} ", (state >> 16) % 3000).as_bytes());
        }
        let dir = std::env::temp_dir().join(format!("pdvrdt-deflate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("payload.txt");
        std::fs::write(&path, &data).unwrap();
        let input = open_input_file(&path, FileTypeCheck::DataFile).unwrap();

        let mut streams = Vec::new();
        for threads in [2usize, 3, 7] {
            let mut stream = Vec::new();
            parallel_deflate_file(&input, threads, |chunk| {
                stream.extend_from_slice(chunk);
                Ok(())
            })
            .unwrap();
            streams.push(stream);
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(streams.windows(2).all(|pair| pair[0] == pair[1]));
        assert_eq!(
            zlib_inflate_span_bounded(&streams[0], data.len()).unwrap(),
            data
        );
    }

    #[test]
    fn inflate_roundtrip_and_bound() {
        let mut enc = ZE::new(Vec::new(), C::default());
        enc.write_all(b"pdvrdt-zlib-test").unwrap();
        let compressed = enc.finish().unwrap();
        let out = zlib_inflate_span_bounded(&compressed, 1024).unwrap();
        assert_eq!(out, b"pdvrdt-zlib-test");
        assert!(zlib_inflate_span_bounded(&compressed, 4).is_err());

        let mut trailing = compressed.clone();
        trailing.push(0);
        assert!(zlib_inflate_span_bounded(&trailing, 1024).is_err());

        let mut truncated = compressed.clone();
        truncated.pop();
        assert!(zlib_inflate_span_bounded(&truncated, 1024).is_err());

        assert_eq!(zlib_inflate_prefix(&compressed, 6).unwrap(), b"pdvrdt");
    }

    #[test]
    fn output_exactly_at_the_bound_is_accepted() {
        // The ceiling is a limit, not a fence: a stream whose output lands
        // exactly on max_output_size must decode, and only one byte more fails.
        let payload = vec![7u8; 4096];
        let mut enc = ZE::new(Vec::new(), C::default());
        enc.write_all(&payload).unwrap();
        let compressed = enc.finish().unwrap();

        assert_eq!(
            zlib_inflate_span_bounded(&compressed, payload.len())
                .unwrap()
                .len(),
            payload.len()
        );
        assert!(zlib_inflate_span_bounded(&compressed, payload.len() - 1).is_err());
    }

    #[test]
    fn stored_framing_matches_the_cpp_implementation_byte_for_byte() {
        // Reference sizes taken from libdeflate at level 0, which is what the C++
        // implementation stores through: 2-byte header + 5 bytes per block +
        // the data + 4-byte Adler-32, with blocks filled to 65535 and at least
        // one block even when there is nothing to store.
        for n in [0usize, 1, 50_000, 65_535, 65_536, 70_000, 131_070, 131_071] {
            let data: Vec<u8> = (0..n)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 16) as u8)
                .collect();
            let mut stored = Vec::new();
            zlib_store_span(&data, |chunk| {
                stored.extend_from_slice(chunk);
                Ok(())
            })
            .unwrap();

            let expected = 2 + 5 * n.div_ceil(65_535).max(1) + n + 4;
            assert_eq!(stored.len(), expected, "stored framing for {n} bytes");
            assert_eq!(
                zlib_stored_stream_size(n).unwrap(),
                expected,
                "zlib_stored_stream_size for {n} bytes"
            );
            assert_eq!(&stored[..2], &[0x78, 0x01], "zlib header for {n} bytes");
            assert_eq!(
                zlib_inflate_span_bounded(&stored, n.max(1) * 2).unwrap(),
                data,
                "stored stream for {n} bytes must inflate back"
            );
        }
    }

    #[test]
    fn stored_span_is_a_valid_zlib_stream_that_does_not_deflate() {
        // The Mastodon iCCP profile is ciphertext. zlib_store_span must emit a
        // real RFC 1950 stream (recover-side inflate reads it) whose first
        // deflate block is stored (BTYPE 00), not compressed.
        let ciphertext: Vec<u8> = (0..8192u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 16) as u8)
            .collect();
        let mut stored = Vec::new();
        zlib_store_span(&ciphertext, |chunk| {
            stored.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();

        assert_eq!(stored[0] & 0x0f, 8, "zlib CM must be 8 (deflate)");
        assert_eq!(
            (stored[2] >> 1) & 3,
            0,
            "first deflate block must be stored"
        );
        assert_eq!(
            zlib_inflate_span_bounded(&stored, ciphertext.len() * 2).unwrap(),
            ciphertext
        );
    }

    #[test]
    fn adler32_simd_matches_scalar_across_lengths() {
        fn scalar_adler(data: &[u8]) -> u32 {
            let mut a = 1u32;
            let mut b = 0u32;
            for &byte in data {
                a = (a + u32::from(byte)) % 65_521;
                b = (b + a) % 65_521;
            }
            (b << 16) | a
        }

        let max_len = 65_535usize;
        let data: Vec<u8> = (0..max_len)
            .map(|i| ((i.wrapping_mul(2_654_435_761) >> 16) ^ (i & 0xff)) as u8)
            .collect();
        for len in [
            0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 1024, 2047, 2048, 2049, 4096, 5552,
            5553, 16_384, 65_535,
        ] {
            let mut a = Adler32::new();
            a.update(&data[..len]);
            assert_eq!(a.finish(), scalar_adler(&data[..len]), "single len={len}");
        }
        // Chunked updates with adversarial all-0xFF bytes to stress overflow bounds.
        let ones = vec![0xFFu8; 70_000];
        let mut chunked = Adler32::new();
        for slice in ones.chunks(2051) {
            chunked.update(slice);
        }
        assert_eq!(chunked.finish(), scalar_adler(&ones));
    }

    #[test]
    fn incremental_inflater_handles_mixed_stored_and_huffman_flevel0_stream() {
        use flate2::read::ZlibDecoder;
        use std::io::Read;

        // Build a valid RFC 1950 stream starting with 0x78 0x01 (FLEVEL 0) whose
        // first block is a 40 KiB non-final stored block, followed by a final
        // fixed-Huffman block containing a back-reference 4000 bytes into the
        // stored block plus a literal tail.
        let stored_prefix: Vec<u8> = (0..40_000usize)
            .map(|i| b'A' + ((i * 7 + i / 251) % 26) as u8)
            .collect();
        let mut expected = stored_prefix.clone();
        // Fixed-Huffman final block: BFINAL=1, BTYPE=01 (3 bits: 0b011)
        // followed by a match of length 10 (code 264 -> 7-bit fixed Huffman
        // 0001000 reversed MSB-first = 0001000, 0 extra bits) at distance 4000
        // (distance code 23: base 3073, 10 extra bits = 927; 5-bit reversed
        // code 23 = 10111 -> 11101), then literal '!' (33 -> 8-bit 0x30+33=0x51
        // reversed = 10001010), then EOB (code 256 -> 7-bit 0000000).
        let back_start = expected.len() - 4000;
        for i in 0..10 {
            let b = expected[back_start + i];
            expected.push(b);
        }
        expected.push(b'!');

        let mut bits = Vec::<u8>::new();
        let mut cur = 0u32;
        let mut nbits = 0u32;
        let mut push_bits = |val: u32, count: u32| {
            cur |= val << nbits;
            nbits += count;
            while nbits >= 8 {
                bits.push((cur & 0xff) as u8);
                cur >>= 8;
                nbits -= 8;
            }
        };
        let rev_bits = |val: u32, count: u32| -> u32 {
            let mut out = 0u32;
            for i in 0..count {
                if (val >> i) & 1 != 0 {
                    out |= 1 << (count - 1 - i);
                }
            }
            out
        };
        // BFINAL=1, BTYPE=01 (fixed Huffman)
        push_bits(1, 1);
        push_bits(1, 2);
        // Length 10 -> symbol 264 -> fixed code (264 - 256) = 8 in 7 bits
        push_bits(rev_bits(8, 7), 7);
        // Distance 4000 -> code 23 (base 3073, 10 extra bits = 927)
        push_bits(rev_bits(23, 5), 5);
        push_bits(4000 - 3073, 10);
        // Literal '!' (33) -> fixed code (0x30 + 33) = 81 in 8 bits
        push_bits(rev_bits(0x30 + u32::from(b'!'), 8), 8);
        // End-of-block symbol 256 -> 7 zero bits
        push_bits(0, 7);
        if nbits > 0 {
            bits.push((cur & 0xff) as u8);
        }

        let mut stream = Vec::new();
        stream.extend_from_slice(&ZLIB_STORED_HEADER);
        let len = stored_prefix.len() as u16;
        stream.push(0u8); // BFINAL=0, BTYPE=00 (stored)
        stream.extend_from_slice(&len.to_le_bytes());
        stream.extend_from_slice(&(!len).to_le_bytes());
        stream.extend_from_slice(&stored_prefix);
        stream.extend_from_slice(&bits);
        let mut adler = Adler32::new();
        adler.update(&expected);
        stream.extend_from_slice(&adler.finish().to_be_bytes());

        // Sanity-check the hand-built stream against flate2's reference decoder.
        let mut ref_out = Vec::new();
        ZlibDecoder::new(stream.as_slice())
            .read_to_end(&mut ref_out)
            .unwrap();
        assert_eq!(ref_out, expected);

        // Now verify IncrementalInflater across chunk sizes (full, 13-byte, 1-byte).
        for step in [stream.len(), 4096, 13, 1] {
            let mut inf = IncrementalInflater::new(expected.len());
            let mut got = Vec::new();
            for chunk in stream.chunks(step) {
                inf.feed(chunk, &mut |out| {
                    got.extend_from_slice(out);
                    Ok(())
                })
                .unwrap();
            }
            assert_eq!(inf.finish().unwrap(), expected.len());
            assert_eq!(got, expected, "mixed stream mismatch at step={step}");
        }
    }
}
