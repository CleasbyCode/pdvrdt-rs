use crate::common::span_has_range;
use crate::compression::{adler32, adler32_combine, deflate_raw_slice};
use crate::crypto::{chacha20_ietf_keystream, CHACHA20_IETF_NONCEBYTES};
use crate::encryption::{
    derive_carrier_key_from_recovery_key, has_pdvrdt_profile_markers, minimum_stream_cipher_size,
    CarrierKey, CARRIER_CHACHA_KEY_BYTES, DEFAULT_OFFSETS,
};
use crate::image::{
    require_valid_png_decode, retain_pixel_decode_chunks_checked, try_fast_decode_png,
    FastDecodeOutcome,
};
use crate::key_codec::RecoveryKey;
use crate::parallel::{part_bounds, run_parallel, split_parts, worker_count};
use anyhow::{anyhow, bail, Context, Result};
use std::io::Cursor;
use zeroize::{Zeroize, Zeroizing};

use crate::common::{MAX_DECODE_BYTES, PNG_MAX_CHUNK_DATA_SIZE, PNG_SIGNATURE};

// Carrier keying.
//
// Every sample position and whitening bit derives from the carrier key, so
// finding the known header under a candidate key confirms that an image carries
// a payload. Version 4 keys ChaCha20 with a 256-bit key from Argon2id (see
// derive_carrier_key_from_recovery_key): the Feistel round functions are tables of
// ChaCha20 output and the whitening bits are ChaCha20 keystream, so there is no
// cheaper way to test a key than the Argon2 derivation itself. Carriers made
// before pdvrdt 6.0 (versions 1-3, keyed by a numeric PIN) are not read.
//
// This protects *position*, not contents; the payload underneath is
// secretstream-encrypted under the Argon2id key either way.
const CARRIER_MAGIC: &[u8; 8] = b"PNGSTEG1";
const CARRIER_VERSION: u8 = 4;
// Scheme 2: KeyedPermutation uses the next power-of-two domain rather than the
// next even-power one.
const CARRIER_SCHEME: u8 = 2;

const HEADER_COPIES: usize = 3;
const HEADER_SIZE: usize = 24;
const HEADER_BITS: usize = HEADER_SIZE * 8;
const HEADER_SLOTS: usize = HEADER_BITS * HEADER_COPIES;
// 15 carrier samples per 4-bit nibble, with at most one sample changed -- the
// F5/matrix-embedding reading of "(15,4)" (n samples, k bits), not the
// coding-theory (n,k) for the underlying Hamming code, which would be written
// (15,11). The syndrome is the XOR of the 1-based positions of the odd samples,
// so moving it to any target costs a single flip.
const GROUP_SAMPLES: usize = 15;

pub struct RedditPngCarrier {
    rgb: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub payload_capacity: usize,
}

#[derive(Clone, Copy)]
struct ChangeChoice {
    cost: f64,
    value: u8,
}

/// Separate ChaCha20 (IETF, RFC 8439) streams under the carrier key, told
/// apart by their 96-bit nonce, each starting at block 0. The nonce still reads
/// "PDVRDTv3": version 4 changed only the key derivation, and the nonce is part
/// of the wire format.
#[derive(Clone, Copy)]
#[repr(u8)]
enum KeyStream {
    Permutation = 1,
    Header = 2,
    Payload = 3,
    TieBreak = 4,
}

fn chacha_keystream(
    key: &[u8; CARRIER_CHACHA_KEY_BYTES],
    stream: KeyStream,
    out: &mut [u8],
) -> Result<()> {
    let mut nonce = [0u8; CHACHA20_IETF_NONCEBYTES];
    nonce[..8].copy_from_slice(b"PDVRDTv3");
    nonce[8] = stream as u8;
    chacha20_ietf_keystream(key, &nonce, out)
        .map_err(|_| anyhow!("Internal Error: Reddit carrier keystream failed."))
}

/// Exact unsigned division by a runtime 32-bit divisor for every dividend < 2^31.
/// Replaces 64-bit runtime `divq` with a 3-cycle multiply-shift.
#[derive(Clone, Copy)]
struct FastDiv32 {
    mult: u64,
    shift: u32,
}

impl FastDiv32 {
    fn new(divisor: u32) -> Self {
        if divisor <= 1 {
            return Self { mult: 1, shift: 0 };
        }
        let shift = 31 + (u32::BITS - (divisor - 1).leading_zeros());
        let mult = ((1u64 << shift) + u64::from(divisor) - 1) / u64::from(divisor);
        Self { mult, shift }
    }

    #[inline(always)]
    fn div(self, n: u32) -> u32 {
        ((u64::from(n) * self.mult) >> self.shift) as u32
    }
}

/// Eight-round Feistel permutation over the smallest power-of-two domain
/// containing the sample count. Cycle walking restricts it to the exact RGB
/// sample range without allocating a carrier-index array.
///
/// The halves are allowed to differ in width by one bit, so the domain is always
/// the next power of two rather than the next *even* power. Rounding the bit
/// count up to an even number (scheme 1) doubled the domain again whenever that
/// count was odd, and cycle walking then ran ~4 iterations per lookup instead of
/// ~2 -- a cliff an image could fall off by being one pixel wider.
///
/// An odd bit count makes the halves unequal, so their widths swap on every
/// round: even rounds take the `right_bits`-wide half and produce a
/// `left_bits`-wide one, odd rounds the reverse. The round count is even, which
/// puts them back. The round is still invertible, so this remains a permutation
/// of the whole domain. Where the bit count is even the halves are equal and the
/// swap is a no-op.
struct KeyedPermutation {
    tables: Vec<u16>,
    table_stride: usize,
    size: u64,
    right_bits: u32,
    left_mask: u32,
    right_mask: u32,
}

impl KeyedPermutation {
    const ROUNDS: usize = 8;

    fn with_geometry(size: usize) -> Result<Self> {
        let size = u64::try_from(size)
            .map_err(|_| anyhow!("Internal Error: Reddit carrier sample domain is too large."))?;
        if size < 2 {
            bail!("Internal Error: Reddit carrier sample domain is too small.");
        }
        let bits = u64::BITS - (size - 1).leading_zeros();
        let left_bits = bits / 2;
        let right_bits = bits - left_bits;
        if right_bits > 16 {
            bail!("Internal Error: Reddit carrier sample domain exceeds permutation table width.");
        }
        Ok(Self {
            tables: Vec::new(),
            table_stride: 0,
            size,
            right_bits,
            left_mask: ((1u64 << left_bits) - 1) as u32,
            right_mask: ((1u64 << right_bits) - 1) as u32,
        })
    }

    /// Each round function is a table with one entry per possible input half,
    /// filled from ChaCha20. Round r's table occupies entries
    /// `[r * 2^right_bits, (r + 1) * 2^right_bits)` of one keystream, stored as
    /// `u16` (entries are <=14 bits at 8K and fit `u16` up to 2^32 samples):
    /// 128 KiB at 4K, 256 KiB at 8K, fitting inside L2 cache.
    fn new(size: usize, key: &[u8; CARRIER_CHACHA_KEY_BYTES]) -> Result<Self> {
        let mut permutation = Self::with_geometry(size)?;
        let stride = 1usize << permutation.right_bits;
        let mut keystream = Zeroizing::new(vec![0u8; Self::ROUNDS * stride * 4]);
        chacha_keystream(key, KeyStream::Permutation, &mut keystream)?;
        permutation.table_stride = stride;
        permutation.tables = keystream
            .as_chunks::<4>()
            .0
            .iter()
            .enumerate()
            .map(|(entry, word)| {
                let mask = permutation.round_mask(entry / stride);
                (u32::from_le_bytes(*word) & mask) as u16
            })
            .collect();
        Ok(permutation)
    }

    fn round_mask(&self, round: usize) -> u32 {
        if round.is_multiple_of(2) {
            self.left_mask
        } else {
            self.right_mask
        }
    }

    #[cfg(test)]
    fn map_one(&self, ordinal: usize) -> Result<usize> {
        let mut sample = [0usize; 1];
        self.map(ordinal, &mut sample)?;
        Ok(sample[0])
    }

    /// `out[i] = permutation(first + i)`. Batched and run round-outer /
    /// sample-inner so every round's 16-32 KiB table stays L1d-resident while
    /// all 64 independent lookups overlap across cache misses.
    #[cfg(test)]
    fn map(&self, first: usize, out: &mut [usize]) -> Result<()> {
        let first = first as u64;
        if first > self.size || out.len() as u64 > self.size - first {
            bail!("Internal Error: Reddit carrier index is out of range.");
        }
        self.map_blocks_with(first, out.len(), |idx, val| out[idx] = val as usize);
        Ok(())
    }

    fn map_u32(&self, first: usize, out: &mut [u32]) -> Result<()> {
        let first = first as u64;
        if first > self.size || out.len() as u64 > self.size - first {
            bail!("Internal Error: Reddit carrier index is out of range.");
        }
        self.map_blocks_with(first, out.len(), |idx, val| out[idx] = val as u32);
        Ok(())
    }

    #[inline(always)]
    fn map_blocks_with(&self, first: u64, len: usize, mut write: impl FnMut(usize, u64)) {
        const _: () = assert!(KeyedPermutation::ROUNDS.is_multiple_of(2));
        const BLOCK: usize = 64;
        let mut lefts = Zeroizing::new([0u32; BLOCK]);
        let mut rights = Zeroizing::new([0u32; BLOCK]);
        let mut slots = [0usize; BLOCK];
        let stride = self.table_stride;
        let rbits = self.right_bits;
        let lmask = self.left_mask;
        let rmask = self.right_mask;
        let size = self.size;
        let tables = self.tables.as_slice();

        let mut base = 0usize;
        while base < len {
            let mut pending = BLOCK.min(len - base);
            for i in 0..pending {
                let value = first + (base + i) as u64;
                lefts[i] = (value >> rbits) as u32;
                rights[i] = (value as u32) & rmask;
                slots[i] = i;
            }
            while pending != 0 {
                for round in (0..Self::ROUNDS).step_by(2) {
                    let t0 = &tables[round * stride..(round + 1) * stride];
                    let t1 = &tables[(round + 1) * stride..(round + 2) * stride];
                    for i in 0..pending {
                        let r0 = rights[i];
                        let nr0 = (lefts[i] ^ u32::from(t0[r0 as usize])) & lmask;
                        let nr1 = (r0 ^ u32::from(t1[nr0 as usize])) & rmask;
                        lefts[i] = nr0;
                        rights[i] = nr1;
                    }
                }
                let mut kept = 0;
                for i in 0..pending {
                    let value = (u64::from(lefts[i]) << rbits) | u64::from(rights[i]);
                    write(base + slots[i], value);
                    lefts[kept] = lefts[i];
                    rights[kept] = rights[i];
                    slots[kept] = slots[i];
                    kept += usize::from(value >= size);
                }
                pending = kept;
            }
            base += BLOCK;
        }
    }
}

// The tables are as good as the carrier key: they locate the payload.
impl Drop for KeyedPermutation {
    fn drop(&mut self) {
        self.tables.zeroize();
    }
}

/// Header and payload whitening: the header is XORed with 24 keystream bytes
/// (bit i is bit 7 - i % 8 of byte i / 8) and each payload nibble with the
/// matching nibble of a keystream as long as the payload.
struct CarrierMasks<'a> {
    key: &'a [u8; CARRIER_CHACHA_KEY_BYTES],
    header: Zeroizing<[u8; HEADER_SIZE]>,
    payload: Zeroizing<Vec<u8>>,
}

impl<'a> CarrierMasks<'a> {
    fn new(key: &'a [u8; CARRIER_CHACHA_KEY_BYTES]) -> Result<Self> {
        let mut header = Zeroizing::new([0u8; HEADER_SIZE]);
        chacha_keystream(key, KeyStream::Header, &mut header[..])?;
        Ok(Self {
            key,
            header,
            payload: Zeroizing::new(Vec::new()),
        })
    }

    /// The payload keystream is sized once the payload length is known.
    fn prepare_payload(&mut self, payload_size: usize) -> Result<()> {
        self.payload.resize(payload_size, 0);
        chacha_keystream(self.key, KeyStream::Payload, &mut self.payload)
    }

    fn header(&self, bit_index: usize) -> usize {
        usize::from((self.header[bit_index / 8] >> (7 - (bit_index % 8))) & 1)
    }

    fn payload(&self, group_index: usize) -> usize {
        let mask = self.payload[group_index / 2];
        usize::from(if group_index & 1 == 0 {
            mask >> 4
        } else {
            mask & 0x0f
        })
    }
}

/// Conceal's tie-break between equally costly +1 and -1 changes. Recovery never
/// reads it, so it only needs to be unbiased; it is indexed by carrier ordinal,
/// the order samples are visited, so it is read sequentially rather than
/// missing cache on every tie as a per-sample table did.
struct TieBreakBits(Zeroizing<Vec<u8>>);

impl TieBreakBits {
    fn new(key: &[u8; CARRIER_CHACHA_KEY_BYTES], ordinals: usize) -> Result<Self> {
        let mut bits = Zeroizing::new(vec![0u8; ordinals.div_ceil(8)]);
        chacha_keystream(key, KeyStream::TieBreak, &mut bits)?;
        Ok(Self(bits))
    }

    fn take_higher(&self, ordinal: usize) -> bool {
        (self.0[ordinal / 8] >> (ordinal % 8)) & 1 != 0
    }
}

/// Hint the CPU to start fetching `index` while other work proceeds. A pure
/// performance hint with no memory effects: it cannot fault and cannot change
/// behaviour, so a target without the instruction simply does nothing.
#[inline(always)]
fn prefetch<T>(values: &[T], index: usize) {
    #[cfg(target_arch = "x86_64")]
    {
        if index < values.len() {
            // SAFETY: `index` is in bounds, so the pointer is valid to form.
            // _mm_prefetch is a non-faulting hint that reads nothing.
            unsafe {
                std::arch::x86_64::_mm_prefetch::<{ std::arch::x86_64::_MM_HINT_T0 }>(
                    values.as_ptr().add(index) as *const i8,
                );
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (values, index);
    }
}

fn theoretical_capacity(rgb_samples: usize) -> usize {
    if rgb_samples <= HEADER_SLOTS {
        return 0;
    }
    let groups = (rgb_samples - HEADER_SLOTS) / GROUP_SAMPLES;
    groups / 2
}

fn make_header(payload: &[u8]) -> Result<[u8; HEADER_SIZE]> {
    let payload_size = u32::try_from(payload.len()).map_err(|_| {
        anyhow!("Data File Size Error: Reddit carrier payload exceeds its format limit.")
    })?;

    let mut header = [0u8; HEADER_SIZE];
    header[..CARRIER_MAGIC.len()].copy_from_slice(CARRIER_MAGIC);
    header[8] = CARRIER_VERSION;
    header[9] = CARRIER_SCHEME;
    header[10] = HEADER_COPIES as u8;
    header[11] = 0;
    header[12..16].copy_from_slice(&payload_size.to_le_bytes());
    header[16..20].copy_from_slice(&crc32fast::hash(payload).to_le_bytes());
    let header_crc = crc32fast::hash(&header[..20]);
    header[20..24].copy_from_slice(&header_crc.to_le_bytes());
    Ok(header)
}

fn header_bit(header: &[u8; HEADER_SIZE], bit_index: usize) -> usize {
    usize::from((header[bit_index / 8] >> (7 - (bit_index % 8))) & 1)
}

fn set_header_bit(header: &mut [u8; HEADER_SIZE], bit_index: usize, bit: usize) {
    let mask = 1u8 << (7 - (bit_index % 8));
    if bit != 0 {
        header[bit_index / 8] |= mask;
    } else {
        header[bit_index / 8] &= !mask;
    }
}

/// Per-pixel 3x3 sums of the activity map (edges replicated): the input to
/// every sample's base cost. At most 9 * 255, so 16 bits hold it.
type ActivitySums = Vec<u16>;
const MAX_ACTIVITY_SUM: usize = 9 * 255;

fn alloc_zeroed<T: Copy + Default>(len: usize, what: &str) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(len)
        .map_err(|_| anyhow!("Image Size Error: Unable to allocate Reddit {what}."))?;
    v.resize(len, T::default());
    Ok(v)
}

/// Activity is the smallest of four directional luminance differences around a
/// pixel (edges replicated); its 3x3 sum is what the cost needs, so only the
/// sums are kept. Fused into one strip pass per worker using 3-row rolling
/// luma and horizontal-summed activity ring buffers (~40 KiB/thread, L1/L2
/// resident), eliminating full-frame luma and activity allocations (-32 MiB at
/// 4K, -128 MiB at 8K).
fn build_activity_sums(carrier: &RedditPngCarrier, threads: usize) -> Result<ActivitySums> {
    let width = carrier.width as usize;
    let height = carrier.height as usize;
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| anyhow!("Image Size Error: Reddit carrier pixel count overflow."))?;
    if pixels == 0 || carrier.rgb.len() != pixels * 3 {
        bail!("Internal Error: Reddit carrier geometry mismatch.");
    }
    let bounds = part_bounds(height, 64, threads);
    let mut sums = alloc_zeroed::<u16>(pixels, "activity sums")?;
    let rgb_all = carrier.rgb.as_slice();

    let score = |center: i32, first: i32, second: i32| -> i32 {
        ((center - first).abs() + (center - second).abs() + (first - second).abs()) / 3
    };

    run_parallel(
        split_parts(&mut sums, &bounds, width),
        |(first_row, out_strip)| {
            let mut luma_ring: [Vec<u8>; 3] = std::array::from_fn(|_| vec![0u8; width + 2]);
            let mut hsum_ring = vec![0u16; width * 3];
            let mut act_row = vec![0u8; width + 2];

            let compute_luma = |sy: usize, dst: &mut [u8]| {
                let rgb = &rgb_all[sy * width * 3..(sy + 1) * width * 3];
                for (d, px) in dst[1..=width].iter_mut().zip(rgb.as_chunks::<3>().0) {
                    *d = ((77 * u32::from(px[0])
                        + 150 * u32::from(px[1])
                        + 29 * u32::from(px[2])
                        + 128)
                        >> 8) as u8;
                }
                dst[0] = dst[1];
                dst[width + 1] = dst[width];
            };

            let compute_act_hsum =
                |up: &[u8], mid: &[u8], down: &[u8], act_row: &mut [u8], hsum: &mut [u16]| {
                    for x in 0..width {
                        let p = x + 1;
                        let center = i32::from(mid[p]);
                        let horizontal = score(center, i32::from(mid[p - 1]), i32::from(mid[p + 1]));
                        let vertical = score(center, i32::from(up[p]), i32::from(down[p]));
                        let diagonal_down =
                            score(center, i32::from(up[p - 1]), i32::from(down[p + 1]));
                        let diagonal_up =
                            score(center, i32::from(up[p + 1]), i32::from(down[p - 1]));
                        act_row[p] = horizontal
                            .min(vertical)
                            .min(diagonal_down)
                            .min(diagonal_up)
                            .min(255) as u8;
                    }
                    act_row[0] = act_row[1];
                    act_row[width + 1] = act_row[width];
                    for x in 0..width {
                        hsum[x] =
                            u16::from(act_row[x]) + u16::from(act_row[x + 1]) + u16::from(act_row[x + 2]);
                    }
                };

            let clamp_y = |row: isize| -> usize {
                if row < 0 {
                    0
                } else if (row as usize) >= height {
                    height - 1
                } else {
                    row as usize
                }
            };

            let ay_first = first_row.saturating_sub(1);
            compute_luma(clamp_y(ay_first as isize - 1), &mut luma_ring[0]);
            compute_luma(ay_first, &mut luma_ring[1]);
            compute_luma(clamp_y(ay_first as isize + 1), &mut luma_ring[2]);

            let mut luma_base = 0usize;
            let mut advance_act = |ay: usize, dst: &mut [u16]| {
                if ay > ay_first {
                    compute_luma(clamp_y(ay as isize + 1), &mut luma_ring[luma_base]);
                    luma_base = (luma_base + 1) % 3;
                }
                let up = &luma_ring[luma_base];
                let mid = &luma_ring[(luma_base + 1) % 3];
                let down = &luma_ring[(luma_base + 2) % 3];
                compute_act_hsum(up, mid, down, &mut act_row, dst);
            };

            let mut prev_ay: Option<usize> = None;
            for slot in 0..3 {
                let ay = clamp_y(first_row as isize + slot as isize - 1);
                if prev_ay == Some(ay) {
                    let src = (slot - 1) * width;
                    hsum_ring.copy_within(src..src + width, slot * width);
                } else {
                    advance_act(ay, &mut hsum_ring[slot * width..(slot + 1) * width]);
                    prev_ay = Some(ay);
                }
            }

            let mut hbase = 0usize;
            for (offset, out) in out_strip.chunks_exact_mut(width).enumerate() {
                let y = first_row + offset;
                if y > first_row {
                    if y + 1 < height {
                        advance_act(y + 1, &mut hsum_ring[hbase * width..(hbase + 1) * width]);
                    } else {
                        let prev_slot = (hbase + 2) % 3;
                        hsum_ring.copy_within(
                            prev_slot * width..(prev_slot + 1) * width,
                            hbase * width,
                        );
                    }
                    hbase = (hbase + 1) % 3;
                }
                let s1 = (hbase + 1) % 3;
                let s2 = (hbase + 2) % 3;
                let r0 = &hsum_ring[hbase * width..(hbase + 1) * width];
                let r1 = &hsum_ring[s1 * width..(s1 + 1) * width];
                let r2 = &hsum_ring[s2 * width..(s2 + 1) * width];
                for x in 0..width {
                    out[x] = r0[x] + r1[x] + r2[x];
                }
            }
            Ok(())
        },
    )?;
    Ok(sums)
}

const CHANNEL_WEIGHT: [f64; 3] = [1.05, 1.25, 0.90];

/// `1 + 256 / (mean activity + 4)` for every possible 3x3 sum, evaluated
/// identically to the original `f64` formula. Multiplied by `CHANNEL_WEIGHT[ch]`
/// at lookup so the table stays 18.4 KiB (L1d-resident) instead of 55.1 KiB.
fn base_cost_table() -> &'static [f64; MAX_ACTIVITY_SUM + 1] {
    static TABLE: std::sync::OnceLock<[f64; MAX_ACTIVITY_SUM + 1]> =
        std::sync::OnceLock::new();
    TABLE.get_or_init(|| {
        std::array::from_fn(|sum| {
            let local_activity = sum as f64 / 9.0;
            1.0 + 256.0 / (local_activity + 4.0)
        })
    })
}

/// The cost of changing one carrier sample by -1 or +1: a base cost from local
/// image activity and channel sensitivity, plus how far the new value would
/// sit from the same channel of its eight neighbours (edges replicated). Reads
/// the carrier as it is being changed, so earlier changes count.
struct SampleCoster<'a> {
    sums: &'a [u16],
    base: &'static [f64; MAX_ACTIVITY_SUM + 1],
    width: usize,
    height: usize,
    row_bytes: usize,
    div_width: FastDiv32,
}

impl<'a> SampleCoster<'a> {
    fn new(carrier: &RedditPngCarrier, sums: &'a [u16]) -> Result<Self> {
        if sums.len() * 3 != carrier.rgb.len() {
            bail!("Internal Error: Reddit carrier cost map mismatch.");
        }
        if sums.len() >= (1usize << 31) || carrier.rgb.len() > u32::MAX as usize {
            bail!("Image Size Error: Reddit carrier exceeds supported sample index range.");
        }
        Ok(Self {
            sums,
            base: base_cost_table(),
            width: carrier.width as usize,
            height: carrier.height as usize,
            row_bytes: carrier.width as usize * 3,
            div_width: FastDiv32::new(carrier.width),
        })
    }

    #[inline(always)]
    fn choose(&self, rgb: &[u8], sample: usize, tie_takes_higher: bool) -> ChangeChoice {
        let pixel = sample / 3;
        let channel = sample - pixel * 3;
        let y = self.div_width.div(pixel as u32) as usize;
        let x = pixel - y * self.width;
        let base_cost = self.base[usize::from(self.sums[pixel])] * CHANNEL_WEIGHT[channel];

        let original = rgb[sample];
        let neighbours = if x > 0 && x + 1 < self.width && y > 0 && y + 1 < self.height {
            let up = sample - self.row_bytes;
            let down = sample + self.row_bytes;
            [
                rgb[up - 3],
                rgb[up],
                rgb[up + 3],
                rgb[sample - 3],
                rgb[sample + 3],
                rgb[down - 3],
                rgb[down],
                rgb[down + 3],
            ]
        } else {
            let left = x.saturating_sub(1) * 3 + channel;
            let centre = x * 3 + channel;
            let right = (x + 1).min(self.width - 1) * 3 + channel;
            let up = &rgb[y.saturating_sub(1) * self.row_bytes..][..self.row_bytes];
            let mid = &rgb[y * self.row_bytes..][..self.row_bytes];
            let down = &rgb[(y + 1).min(self.height - 1) * self.row_bytes..][..self.row_bytes];
            [
                up[left],
                up[centre],
                up[right],
                mid[left],
                mid[right],
                down[left],
                down[centre],
                down[right],
            ]
        };

        let orig_i32 = i32::from(original);
        let mut sum_abs = 0u32;
        let mut less = 0u32;
        let mut greater = 0u32;
        for &neighbour in &neighbours {
            sum_abs += (orig_i32 - i32::from(neighbour)).unsigned_abs();
            less += u32::from(neighbour < original);
            greater += u32::from(neighbour > original);
        }
        let lower_total = sum_abs + 8 - 2 * less;
        let higher_total = sum_abs + 8 - 2 * greater;

        if original == 0 {
            return ChangeChoice {
                cost: base_cost + f64::from(higher_total) / 512.0,
                value: 1,
            };
        }
        if original < 255
            && (higher_total < lower_total || (higher_total == lower_total && tie_takes_higher))
        {
            return ChangeChoice {
                cost: base_cost + f64::from(higher_total) / 512.0,
                value: original + 1,
            };
        }
        ChangeChoice {
            cost: base_cost + f64::from(lower_total) / 512.0,
            value: original - 1,
        }
    }

    /// Issues the cache misses a group's costing will take, so they overlap.
    fn prefetch(&self, rgb: &[u8], samples: &[u32]) {
        for &sample in samples {
            let sample = sample as usize;
            prefetch(rgb, sample);
            if sample >= self.row_bytes {
                prefetch(rgb, sample - self.row_bytes);
            }
            prefetch(rgb, sample + self.row_bytes);
            prefetch(self.sums, sample / 3);
        }
    }
}

fn embed_header(
    carrier: &mut RedditPngCarrier,
    coster: &SampleCoster<'_>,
    permutation: &KeyedPermutation,
    masks: &CarrierMasks,
    ties: &TieBreakBits,
    header: &[u8; HEADER_SIZE],
) -> Result<()> {
    let mut samples = Zeroizing::new([0u32; HEADER_SLOTS]);
    permutation.map_u32(0, samples.as_mut_slice())?;
    for bit in 0..HEADER_BITS {
        let target = header_bit(header, bit) ^ masks.header(bit);
        for copy in 0..HEADER_COPIES {
            let ordinal = bit * HEADER_COPIES + copy;
            let sample = samples[ordinal] as usize;
            if usize::from(carrier.rgb[sample] & 1) != target {
                carrier.rgb[sample] = coster
                    .choose(&carrier.rgb, sample, ties.take_higher(ordinal))
                    .value;
            }
        }
    }
    Ok(())
}

/// Groups whose sample positions are resolved per batched permutation call.
const GROUPS_PER_BATCH: usize = 256;

const DELTA_PAIRS: [[(u8, u8); 7]; 16] = {
    let mut table = [[(0u8, 0u8); 7]; 16];
    let mut d = 1usize;
    while d < 16 {
        let mut slot = 0usize;
        let mut a = 1usize;
        while a <= 15 {
            let b = a ^ d;
            if b >= 1 && b <= 15 && a < b {
                table[d][slot] = ((a - 1) as u8, (b - 1) as u8);
                slot += 1;
            }
            a += 1;
        }
        d += 1;
    }
    table
};

/// The samples to change so that a group's syndrome moves by `delta`: the one
/// sample `delta` names, or two whose positions XOR to `delta` if together they
/// cost less (the cheapest pair; the earlier pair on a tie). `GROUP_SAMPLES`
/// marks "none".
#[inline(always)]
fn cheapest_change_costs(costs: &[f64; GROUP_SAMPLES], delta: usize) -> (u8, u8) {
    if delta == 0 {
        return (GROUP_SAMPLES as u8, GROUP_SAMPLES as u8);
    }
    let single = (delta - 1) as u8;
    let mut best_cost = costs[usize::from(single)];
    let mut best = (single, GROUP_SAMPLES as u8);
    for &(a, b) in &DELTA_PAIRS[delta] {
        let pair_cost = costs[usize::from(a)] + costs[usize::from(b)];
        if pair_cost < best_cost {
            best_cost = pair_cost;
            best = (a, b);
        }
    }
    best
}

fn payload_nibble(payload: &[u8], group: usize) -> usize {
    if group & 1 == 0 {
        usize::from(payload[group / 2] >> 4)
    } else {
        usize::from(payload[group / 2] & 0x0f)
    }
}

#[derive(Default, Clone, Copy)]
struct HotGroup {
    delta: u8,
    first: u8,
    second: u8,
    val_first: u8,
    val_second: u8,
}

#[derive(Default, Clone, Copy)]
struct ColdGroup {
    costs: [f64; GROUP_SAMPLES],
    values: [u8; GROUP_SAMPLES],
}

struct PartBuffers {
    samples: Zeroizing<Vec<u32>>,
    hot: Vec<HotGroup>,
    cold: Vec<ColdGroup>,
}

impl PartBuffers {
    fn new(groups: usize) -> Self {
        Self {
            samples: Zeroizing::new(vec![0u32; groups * GROUP_SAMPLES]),
            hot: vec![HotGroup::default(); groups],
            cold: vec![ColdGroup::default(); groups],
        }
    }
}

/// Positions, syndromes, and costings for the groups starting at `first_group`,
/// reading the carrier only. Skips all 15 sample costings whenever `delta == 0`.
#[allow(clippy::too_many_arguments)]
fn cost_groups(
    rgb: &[u8],
    coster: &SampleCoster<'_>,
    permutation: &KeyedPermutation,
    ties: &TieBreakBits,
    first_group: usize,
    masks: &CarrierMasks,
    payload: &[u8],
    len: usize,
    output: &mut PartBuffers,
) -> Result<()> {
    for batch_start in (0..len).step_by(GROUPS_PER_BATCH) {
        let batch_groups = GROUPS_PER_BATCH.min(len - batch_start);
        let batch = &mut output.samples
            [batch_start * GROUP_SAMPLES..(batch_start + batch_groups) * GROUP_SAMPLES];
        permutation.map_u32(
            HEADER_SLOTS + (first_group + batch_start) * GROUP_SAMPLES,
            batch,
        )?;
        let batch = &*batch;
        coster.prefetch(rgb, &batch[..GROUP_SAMPLES]);
        for (in_batch, samples) in batch.as_chunks::<GROUP_SAMPLES>().0.iter().enumerate() {
            let index = batch_start + in_batch;
            let group = first_group + index;
            let first_ordinal = HEADER_SLOTS + group * GROUP_SAMPLES;
            if let Some(next) =
                batch.get((in_batch + 1) * GROUP_SAMPLES..(in_batch + 2) * GROUP_SAMPLES)
            {
                coster.prefetch(rgb, next);
            }
            let mut syndrome = 0usize;
            for (position, &sample) in samples.iter().enumerate() {
                syndrome ^= usize::from(rgb[sample as usize] & 1) * (position + 1);
            }
            let delta = syndrome ^ payload_nibble(payload, group) ^ masks.payload(group);
            if delta == 0 {
                output.hot[index] = HotGroup {
                    delta: 0,
                    first: GROUP_SAMPLES as u8,
                    second: GROUP_SAMPLES as u8,
                    val_first: 0,
                    val_second: 0,
                };
                continue;
            }
            let cold = &mut output.cold[index];
            for (position, &sample) in samples.iter().enumerate() {
                let choice =
                    coster.choose(rgb, sample as usize, ties.take_higher(first_ordinal + position));
                cold.costs[position] = choice.cost;
                cold.values[position] = choice.value;
            }
            let (first, second) = cheapest_change_costs(&cold.costs, delta);
            output.hot[index] = HotGroup {
                delta: delta as u8,
                first,
                second,
                val_first: cold.values[usize::from(first)],
                val_second: if usize::from(second) != GROUP_SAMPLES {
                    cold.values[usize::from(second)]
                } else {
                    0
                },
            };
        }
    }
    Ok(())
}

/// The one-thread form of `embed_payload`: each group is costed and committed
/// in turn, with no speculation to check. Same decisions, same output.
fn embed_payload_serial(
    carrier: &mut RedditPngCarrier,
    coster: &SampleCoster<'_>,
    permutation: &KeyedPermutation,
    masks: &CarrierMasks,
    ties: &TieBreakBits,
    payload: &[u8],
) -> Result<()> {
    let nibble_count = payload.len() * 2;
    let mut positions = Zeroizing::new(vec![
        0u32;
        nibble_count.min(GROUPS_PER_BATCH) * GROUP_SAMPLES
    ]);
    for batch_start in (0..nibble_count).step_by(GROUPS_PER_BATCH) {
        let batch_groups = GROUPS_PER_BATCH.min(nibble_count - batch_start);
        let batch = &mut positions[..batch_groups * GROUP_SAMPLES];
        permutation.map_u32(HEADER_SLOTS + batch_start * GROUP_SAMPLES, batch)?;
        let batch = &*batch;
        coster.prefetch(&carrier.rgb, &batch[..GROUP_SAMPLES]);

        for (in_batch, samples) in batch.as_chunks::<GROUP_SAMPLES>().0.iter().enumerate() {
            let group = batch_start + in_batch;
            let first_ordinal = HEADER_SLOTS + group * GROUP_SAMPLES;
            if let Some(next) =
                batch.get((in_batch + 1) * GROUP_SAMPLES..(in_batch + 2) * GROUP_SAMPLES)
            {
                coster.prefetch(&carrier.rgb, next);
            }
            let mut syndrome = 0usize;
            for (position, &sample) in samples.iter().enumerate() {
                syndrome ^= usize::from(carrier.rgb[sample as usize] & 1) * (position + 1);
            }
            let delta = syndrome ^ payload_nibble(payload, group) ^ masks.payload(group);
            if delta == 0 {
                continue;
            }
            let mut costs = [0.0f64; GROUP_SAMPLES];
            let mut values = [0u8; GROUP_SAMPLES];
            for (position, &sample) in samples.iter().enumerate() {
                let choice = coster.choose(
                    &carrier.rgb,
                    sample as usize,
                    ties.take_higher(first_ordinal + position),
                );
                costs[position] = choice.cost;
                values[position] = choice.value;
            }
            let (first, second) = cheapest_change_costs(&costs, delta);
            carrier.rgb[samples[usize::from(first)] as usize] = values[usize::from(first)];
            if usize::from(second) != GROUP_SAMPLES {
                carrier.rgb[samples[usize::from(second)] as usize] = values[usize::from(second)];
            }
        }
    }
    Ok(())
}

/// Marks of carrier samples whose costing may have changed since a speculative
/// pass read them. Changing sample s can alter the costing of s itself and of
/// the same channel in the eight pixels around it -- the only carrier values a
/// costing reads -- so a change marks that 3x3 block for its channel. One bit
/// per sample.
struct StaleSamples {
    bits: Vec<u64>,
    width: usize,
    height: usize,
    div_width: FastDiv32,
}

impl StaleSamples {
    fn new(samples: usize, width: usize, height: usize) -> Self {
        Self {
            bits: vec![0; samples.div_ceil(64)],
            width,
            height,
            div_width: FastDiv32::new(width as u32),
        }
    }

    #[inline(always)]
    fn test(&self, sample: usize) -> bool {
        (self.bits[sample >> 6] >> (sample & 63)) & 1 != 0
    }

    #[inline(always)]
    fn prefetch(&self, sample: usize) {
        prefetch(&self.bits, sample >> 6);
    }

    #[inline(always)]
    fn mark_around(&mut self, sample: usize) {
        let pixel = sample / 3;
        let channel = sample - pixel * 3;
        let y = self.div_width.div(pixel as u32) as usize;
        let x = pixel - y * self.width;
        let y_end = (y + 1).min(self.height - 1);
        let x_end = (x + 1).min(self.width - 1);
        for ny in y.saturating_sub(1)..=y_end {
            let row = ny * self.width;
            for nx in x.saturating_sub(1)..=x_end {
                let target = (row + nx) * 3 + channel;
                self.bits[target >> 6] |= 1u64 << (target & 63);
            }
        }
    }
}

/// Embed the payload nibbles, a group of 15 samples per nibble, changing at
/// most two samples a group.
#[allow(clippy::too_many_arguments)]
fn embed_payload(
    carrier: &mut RedditPngCarrier,
    coster: &SampleCoster<'_>,
    permutation: &KeyedPermutation,
    masks: &CarrierMasks,
    ties: &TieBreakBits,
    payload: &[u8],
    threads: usize,
) -> Result<()> {
    let nibble_count = payload
        .len()
        .checked_mul(2)
        .ok_or_else(|| anyhow!("Data File Size Error: Reddit payload size overflow."))?;
    if nibble_count == 0 {
        return Ok(());
    }
    if threads <= 1 {
        return embed_payload_serial(carrier, coster, permutation, masks, ties, payload);
    }

    // A chunk is sized against the carrier so that the share of stale samples
    // stays near 1%: each committed change marks up to nine.
    const MAX_CHUNK_GROUPS: usize = 32768;
    const COMMIT_PREFETCH: usize = 6;
    let chunk_groups =
        nibble_count.min((carrier.rgb.len() / 1024).clamp(GROUPS_PER_BATCH, MAX_CHUNK_GROUPS));
    use std::sync::{Mutex, RwLock};
    let mut stale = StaleSamples::new(
        carrier.rgb.len(),
        carrier.width as usize,
        carrier.height as usize,
    );
    let rgb = RwLock::new(&mut carrier.rgb);
    let bounds = part_bounds(chunk_groups, GROUPS_PER_BATCH, threads);
    let parts: Vec<_> = bounds
        .windows(2)
        .map(|b| Mutex::new(PartBuffers::new(b[1] - b[0])))
        .collect();
    crate::parallel::run_rounds(
        parts.len(),
        |part, start: usize| {
            let first = start + bounds[part];
            if first >= nibble_count {
                return Ok(());
            }
            let mut output = parts[part].lock().unwrap();
            let len = output.hot.len().min(nibble_count - first);
            cost_groups(
                &rgb.read().unwrap(),
                coster,
                permutation,
                ties,
                first,
                masks,
                payload,
                len,
                &mut output,
            )
        },
        |run| {
            for start in (0..nibble_count).step_by(chunk_groups) {
                run(start)?;
                let mut rgb = rgb.write().unwrap();
                for (part, output) in parts.iter().enumerate() {
                    let first = start + bounds[part];
                    if first >= nibble_count {
                        break;
                    }
                    let mut output = output.lock().unwrap();
                    let count = output.hot.len().min(nibble_count - first);
                    let PartBuffers { samples, hot, cold } = &mut *output;
                    for index in 0..count {
                        if index + COMMIT_PREFETCH < count {
                            let ahead = hot[index + COMMIT_PREFETCH];
                            if ahead.delta != 0 {
                                let ahead_s = &samples[(index + COMMIT_PREFETCH) * GROUP_SAMPLES
                                    ..(index + COMMIT_PREFETCH + 1) * GROUP_SAMPLES];
                                for &s in ahead_s {
                                    stale.prefetch(s as usize);
                                }
                                prefetch(&rgb, ahead_s[usize::from(ahead.first)] as usize);
                                if usize::from(ahead.second) != GROUP_SAMPLES {
                                    prefetch(&rgb, ahead_s[usize::from(ahead.second)] as usize);
                                }
                            }
                        }
                        let hg = hot[index];
                        if hg.delta == 0 {
                            continue;
                        }
                        let g_samples =
                            &samples[index * GROUP_SAMPLES..(index + 1) * GROUP_SAMPLES];
                        let mut stale_mask = 0u32;
                        for (i, &s) in g_samples.iter().enumerate() {
                            stale_mask |= u32::from(stale.test(s as usize)) << i;
                        }
                        if stale_mask == 0 {
                            let s0 = g_samples[usize::from(hg.first)] as usize;
                            rgb[s0] = hg.val_first;
                            stale.mark_around(s0);
                            if usize::from(hg.second) != GROUP_SAMPLES {
                                let s1 = g_samples[usize::from(hg.second)] as usize;
                                rgb[s1] = hg.val_second;
                                stale.mark_around(s1);
                            }
                        } else {
                            let ordinal = HEADER_SLOTS + (first + index) * GROUP_SAMPLES;
                            let g_cold = &mut cold[index];
                            let mut bits = stale_mask;
                            while bits != 0 {
                                let i = bits.trailing_zeros() as usize;
                                bits &= bits - 1;
                                let sample = g_samples[i] as usize;
                                let choice =
                                    coster.choose(&rgb, sample, ties.take_higher(ordinal + i));
                                g_cold.costs[i] = choice.cost;
                                g_cold.values[i] = choice.value;
                            }
                            let (a, b) = cheapest_change_costs(&g_cold.costs, usize::from(hg.delta));
                            let s0 = g_samples[usize::from(a)] as usize;
                            rgb[s0] = g_cold.values[usize::from(a)];
                            stale.mark_around(s0);
                            if usize::from(b) != GROUP_SAMPLES {
                                let s1 = g_samples[usize::from(b)] as usize;
                                rgb[s1] = g_cold.values[usize::from(b)];
                                stale.mark_around(s1);
                            }
                        }
                    }
                }
                if start + chunk_groups < nibble_count {
                    stale.bits.fill(0);
                }
            }
            Ok(())
        },
    )
}

fn extract_header(
    carrier: &RedditPngCarrier,
    permutation: &KeyedPermutation,
    masks: &CarrierMasks,
) -> Result<[u8; HEADER_SIZE]> {
    let mut samples = Zeroizing::new([0u32; HEADER_SLOTS]);
    permutation.map_u32(0, samples.as_mut_slice())?;
    let mut header = [0u8; HEADER_SIZE];
    for bit in 0..HEADER_BITS {
        let ones: usize = samples[bit * HEADER_COPIES..(bit + 1) * HEADER_COPIES]
            .iter()
            .map(|&sample| usize::from(carrier.rgb[sample as usize] & 1))
            .sum();
        let whitened = usize::from(ones > HEADER_COPIES / 2);
        set_header_bit(&mut header, bit, whitened ^ masks.header(bit));
    }
    Ok(header)
}

fn read_le_u32(data: &[u8]) -> u32 {
    u32::from_le_bytes(data.try_into().expect("four-byte Reddit header field"))
}

fn validate_carrier_header(header: &[u8; HEADER_SIZE], payload_capacity: usize) -> Result<()> {
    const CORRUPT_HEADER: &str = "File Recovery Error: Reddit carrier header is corrupt.";
    if header[8] != CARRIER_VERSION
        || header[9] != CARRIER_SCHEME
        || header[10] != HEADER_COPIES as u8
        || header[11] != 0
    {
        bail!("File Recovery Error: Unsupported Reddit carrier format.");
    }

    let expected_crc = read_le_u32(&header[20..24]);
    let actual_crc = crc32fast::hash(&header[..20]);
    // A zero-length payload is never produced (embed_reddit_png_payload refuses
    // an empty one), so reject it here rather than leaving it to be caught
    // further downstream by the profile check: crc32 of nothing is a value an
    // attacker can put in the header, and this is the cheapest place to say no.
    let declared_size = read_le_u32(&header[12..16]) as usize;
    if expected_crc != actual_crc || declared_size == 0 || declared_size > payload_capacity {
        bail!("{}", CORRUPT_HEADER);
    }
    Ok(())
}

/// Read the payload back, a nibble per group. Groups only read the carrier, so
/// they are split across threads by payload byte (two nibbles each), and no
/// two threads write the same byte.
fn extract_payload(
    carrier: &RedditPngCarrier,
    permutation: &KeyedPermutation,
    masks: &CarrierMasks,
    payload_size: usize,
    threads: usize,
) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    payload
        .try_reserve_exact(payload_size)
        .map_err(|_| anyhow!("File Recovery Error: Unable to allocate Reddit payload."))?;
    payload.resize(payload_size, 0);
    payload_size
        .checked_mul(2)
        .ok_or_else(|| anyhow!("File Recovery Error: Reddit payload size overflow."))?;

    const PREFETCH_GROUPS: usize = 4;
    let bounds = part_bounds(payload_size, GROUPS_PER_BATCH, threads);
    run_parallel(
        split_parts(&mut payload, &bounds, 1),
        |(first_byte, out)| {
            let group_begin = first_byte * 2;
            let group_end = group_begin + out.len() * 2;
            let mut positions = Zeroizing::new(vec![
                0u32;
                (group_end - group_begin).min(GROUPS_PER_BATCH) * GROUP_SAMPLES
            ]);
            for batch_start in (group_begin..group_end).step_by(GROUPS_PER_BATCH) {
                let batch_groups = GROUPS_PER_BATCH.min(group_end - batch_start);
                let batch = &mut positions[..batch_groups * GROUP_SAMPLES];
                permutation.map_u32(HEADER_SLOTS + batch_start * GROUP_SAMPLES, batch)?;
                // Rolling prefetch window: keeps L1d line-fill buffers full
                // without overflowing them as a full-batch burst would.
                let prime = batch_groups.min(PREFETCH_GROUPS) * GROUP_SAMPLES;
                for &sample in &batch[..prime] {
                    prefetch(&carrier.rgb, sample as usize);
                }

                for (in_batch, samples) in batch.as_chunks::<GROUP_SAMPLES>().0.iter().enumerate() {
                    if in_batch + PREFETCH_GROUPS < batch_groups {
                        let ahead = &batch[(in_batch + PREFETCH_GROUPS) * GROUP_SAMPLES
                            ..(in_batch + PREFETCH_GROUPS + 1) * GROUP_SAMPLES];
                        for &sample in ahead {
                            prefetch(&carrier.rgb, sample as usize);
                        }
                    }
                    let group = batch_start + in_batch;
                    let syndrome =
                        samples
                            .iter()
                            .enumerate()
                            .fold(0usize, |syndrome, (position, &sample)| {
                                syndrome
                                    ^ (usize::from(carrier.rgb[sample as usize] & 1)
                                        * (position + 1))
                            });
                    let nibble = syndrome ^ masks.payload(group);
                    let byte = &mut out[group / 2 - first_byte];
                    if group & 1 == 0 {
                        *byte = (nibble << 4) as u8;
                    } else {
                        *byte |= nibble as u8;
                    }
                }
            }
            Ok(())
        },
    )?;
    Ok(payload)
}

fn is_pdvrdt_reddit_profile(profile: &[u8]) -> Result<bool> {
    if !has_pdvrdt_profile_markers(profile, &DEFAULT_OFFSETS) {
        return Ok(false);
    }
    if !span_has_range(
        profile,
        DEFAULT_OFFSETS.encrypted_file,
        minimum_stream_cipher_size(),
    ) {
        bail!("File Recovery Error: Reddit embedded pdvrdt profile is truncated.");
    }
    Ok(true)
}

/// PNG filtering of one 8-bit truecolor row (`BPP` = 3 for RGB, 4 for RGBA)
/// with the "minimum sum" choice lodepng (and so the C++ build) makes.
fn filter_truecolor_row<const BPP: usize>(
    row: &[u8],
    prev: &[u8],
    attempt: &mut [Vec<u8>; 4],
    out: &mut [u8],
) {
    let paeth = |a: i32, b: i32, c: i32| -> i32 {
        let pa = (b - c).abs();
        let pb = (a - c).abs();
        let pc = (a + b - c - c).abs();
        let (near, near_distance) = if pb < pa { (b, pb) } else { (a, pa) };
        if pc < near_distance {
            c
        } else {
            near
        }
    };
    let length = row.len();
    let [sub, up, average, predicted] = attempt;
    let (sub, up, average, predicted) = (
        &mut sub[..length],
        &mut up[..length],
        &mut average[..length],
        &mut predicted[..length],
    );
    let prev = &prev[..length];
    let first_end = BPP.min(length);
    for i in 0..first_end {
        let x = i32::from(row[i]);
        let b = i32::from(prev[i]);
        sub[i] = x as u8;
        up[i] = (x - b) as u8;
        average[i] = (x - (b >> 1)) as u8;
        predicted[i] = (x - paeth(0, b, 0)) as u8;
    }
    for i in first_end..length {
        let x = i32::from(row[i]);
        let a = i32::from(row[i - BPP]);
        let b = i32::from(prev[i]);
        let c = i32::from(prev[i - BPP]);
        sub[i] = (x - a) as u8;
        up[i] = (x - b) as u8;
        average[i] = (x - ((a + b) >> 1)) as u8;
        predicted[i] = (x - paeth(a, b, c)) as u8;
    }

    let signed_sum = |values: &[u8]| -> usize {
        values
            .iter()
            .map(|&v| usize::from(if v < 128 { v } else { 255 - v }))
            .sum()
    };
    let mut smallest: usize = row.iter().map(|&v| usize::from(v)).sum();
    let mut best = 0usize;
    for (index, values) in [&*sub, &*up, &*average, &*predicted]
        .into_iter()
        .enumerate()
    {
        let sum = signed_sum(values);
        if sum < smallest {
            smallest = sum;
            best = index + 1;
        }
    }
    out[0] = best as u8;
    out[1..].copy_from_slice(match best {
        0 => row,
        1 => sub,
        2 => up,
        3 => average,
        _ => predicted,
    });
}

const ZLIB_SLICE_BYTES: usize = 1 << 20;

/// Whether the PNG stream is worth compressing in slices; otherwise one level-3
/// stream (miniz_oxide's level 6 is several times slower for ~5%). The sliced
/// pass ends when its busiest thread does, and per byte that thread pays about
/// twice what the single stream does (measured on photographs, i9-9900K). So
/// slicing pays only once the stream is more than 2.5 times the busiest
/// thread's share: whole slices dealt round the threads, plus the short tail
/// slice when every thread already has the same number of full ones. At 16
/// threads that is near 2.5 MiB (a 1000x1000 cover). The same rule as the C++
/// useSlicedZlib(), so both builds pick the same path.
fn use_sliced_zlib(size: usize, threads: usize) -> bool {
    if threads < 2 || size <= ZLIB_SLICE_BYTES {
        return false;
    }
    let full_slices = size / ZLIB_SLICE_BYTES;
    let tail = size % ZLIB_SLICE_BYTES;
    let rounds = full_slices.div_ceil(threads);
    let busiest = rounds * ZLIB_SLICE_BYTES
        + if full_slices.is_multiple_of(threads) {
            tail
        } else {
            0
        };
    // size > 2.5 * busiest, in integers.
    size * 2 > busiest * 5
}

/// zlib-compress the filtered scanlines in parallel: fixed 1 MiB slices are
/// deflated at level 6, each ended with a sync flush so they concatenate into
/// one valid stream, and their Adler-32 checksums are combined. miniz_oxide
/// takes no preset dictionary, so each slice starts its own window; at 1 MiB
/// that costs well under 1%. The slice size, not the thread count, decides the
/// bytes. Returned as consecutive pieces (header, slices, checksum), so the
/// encoder can copy each into the PNG and free it, never holding the stream
/// twice.
fn zlib_compress_sliced(data: &[u8], threads: usize) -> Result<Vec<Vec<u8>>> {
    const SLICE: usize = ZLIB_SLICE_BYTES;
    let slice_count = data.len().div_ceil(SLICE).max(1);
    struct Slice {
        deflated: Vec<u8>,
        adler: u32,
        length: usize,
    }
    let mut slices: Vec<Slice> = (0..slice_count)
        .map(|_| Slice {
            deflated: Vec::new(),
            adler: 1,
            length: 0,
        })
        .collect();
    let bounds = part_bounds(slice_count, 1, threads);
    run_parallel(split_parts(&mut slices, &bounds, 1), |(first, part)| {
        for (offset, slice) in part.iter_mut().enumerate() {
            let index = first + offset;
            let input = &data[index * SLICE..][..SLICE.min(data.len() - index * SLICE)];
            let last = index + 1 == slice_count;
            deflate_raw_slice(input, last, &mut slice.deflated)?;
            slice.adler = adler32(input);
            slice.length = input.len();
        }
        Ok(())
    })?;

    let mut pieces = Vec::with_capacity(slice_count + 2);
    pieces.push(vec![0x78, 0x9C]); // deflate, 32 KiB window, default level
    let mut adler = 1u32;
    for slice in slices {
        adler = adler32_combine(adler, slice.adler, slice.length);
        pieces.push(slice.deflated);
    }
    pieces.push(adler.to_be_bytes().to_vec());
    Ok(pieces)
}

/// Encode a non-interlaced 8-bit RGB or RGBA image as a PNG with parallel row
/// filtering and parallel zlib compression (single IDAT), embedding any
/// pre-validated color metadata and optional RGB tRNS key in one pass.
pub(crate) fn encode_truecolor_png(
    pixels: &[u8],
    width: u32,
    height: u32,
    has_alpha: bool,
    color_metadata: &[u8],
    trns_rgb: Option<[u16; 3]>,
    threads: usize,
) -> Result<Vec<u8>> {
    let bpp = if has_alpha { 4usize } else { 3usize };
    let line = (width as usize)
        .checked_mul(bpp)
        .ok_or_else(|| anyhow!("Image Size Error: PNG row overflow."))?;
    let height_usize = height as usize;
    let filtered_size = (line + 1)
        .checked_mul(height_usize)
        .ok_or_else(|| anyhow!("Image Size Error: PNG data overflow."))?;
    if line == 0 || height_usize == 0 || pixels.len() != line * height_usize {
        bail!("Image Encode Error: unexpected truecolor pixel buffer size.");
    }

    let mut filtered = alloc_zeroed::<u8>(filtered_size, "PNG scanlines")?;
    let zero_row = vec![0u8; line];
    let bounds = part_bounds(height_usize, 64, threads);
    run_parallel(
        split_parts(&mut filtered, &bounds, line + 1),
        |(first_row, out)| {
            let mut attempt: [Vec<u8>; 4] = std::array::from_fn(|_| vec![0u8; line]);
            for (offset, out) in out.chunks_exact_mut(line + 1).enumerate() {
                let y = first_row + offset;
                let row = &pixels[y * line..][..line];
                let prev = if y == 0 {
                    &zero_row[..]
                } else {
                    &pixels[(y - 1) * line..][..line]
                };
                if has_alpha {
                    filter_truecolor_row::<4>(row, prev, &mut attempt, out);
                } else {
                    filter_truecolor_row::<3>(row, prev, &mut attempt, out);
                }
            }
            Ok(())
        },
    )?;

    let chunk = |out: &mut Vec<u8>, kind: &[u8; 4], body: &[u8]| {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        let start = out.len();
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let crc = crc32fast::hash(&out[start..]);
        out.extend_from_slice(&crc.to_be_bytes());
    };
    let mut ihdr = [0u8; 13];
    ihdr[..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = if has_alpha { 6 } else { 2 }; // colour type: RGBA or RGB
    let trns_bytes = if !has_alpha && trns_rgb.is_some() {
        12 + 6
    } else {
        0
    };
    let idat_at = 8 + 25 + color_metadata.len() + trns_bytes;
    let write_head = |png: &mut Vec<u8>| {
        png.extend_from_slice(PNG_SIGNATURE);
        chunk(png, b"IHDR", &ihdr);
        png.extend_from_slice(color_metadata);
        if !has_alpha {
            if let Some([r, g, b]) = trns_rgb {
                let mut body = [0u8; 6];
                body[0..2].copy_from_slice(&r.to_be_bytes());
                body[2..4].copy_from_slice(&g.to_be_bytes());
                body[4..6].copy_from_slice(&b.to_be_bytes());
                chunk(png, b"tRNS", &body);
            }
        }
        png.extend_from_slice(&[0, 0, 0, 0]);
        png.extend_from_slice(b"IDAT");
    };
    let mut png = Vec::new();

    if !use_sliced_zlib(filtered.len(), threads) {
        use std::io::Write;
        png.try_reserve(idat_at + 8 + filtered_size + filtered_size / 64 + 1024)
            .map_err(|_| anyhow!("Image Size Error: Unable to allocate the encoded PNG."))?;
        write_head(&mut png);
        {
            let mut encoder =
                flate2::write::ZlibEncoder::new(&mut png, flate2::Compression::new(3));
            encoder
                .write_all(&filtered)
                .and_then(|_| encoder.try_finish())
                .context("PNG encode error")?;
        }
        drop(filtered);
    } else {
        let pieces = zlib_compress_sliced(&filtered, threads)?;
        drop(filtered);
        let zlib_len: usize = pieces.iter().map(Vec::len).sum();
        png.try_reserve_exact(idat_at + 8 + zlib_len + 4 + 12)
            .map_err(|_| anyhow!("Image Size Error: Unable to allocate the encoded PNG."))?;
        write_head(&mut png);
        for piece in pieces {
            png.extend_from_slice(&piece);
        }
    }

    let zlib_len = png.len() - idat_at - 8;
    if zlib_len > PNG_MAX_CHUNK_DATA_SIZE {
        bail!("Internal Error: Encoded PNG stream exceeds one IDAT chunk.");
    }
    png[idat_at..idat_at + 4].copy_from_slice(&(zlib_len as u32).to_be_bytes());
    let crc = crc32fast::hash(&png[idat_at + 4..]);
    png.extend_from_slice(&crc.to_be_bytes());
    chunk(&mut png, b"IEND", &[]);
    Ok(png)
}

fn encode_rgb_png(carrier: &RedditPngCarrier, threads: usize) -> Result<Vec<u8>> {
    encode_truecolor_png(
        &carrier.rgb,
        carrier.width,
        carrier.height,
        false,
        &[],
        None,
        threads,
    )
}

struct DecodedCarrier {
    carrier: RedditPngCarrier,
    fully_opaque: bool,
}

fn decode_carrier(
    png_bytes: &[u8],
    capacity_only: bool,
    crc_verified: bool,
) -> Result<DecodedCarrier> {
    // Fast single-pass decode for non-interlaced RGB8/RGBA8 (and validation-only
    // non-alpha covers): inflates once instead of twice and unfilters in-place
    // with SIMD.
    let no_alpha_channel = png_bytes.len() >= 26 && matches!(png_bytes[25], 0 | 2);
    if let FastDecodeOutcome::Decoded(fast) = try_fast_decode_png(
        png_bytes,
        capacity_only && no_alpha_channel,
        crc_verified,
    )? {
        let pixels = (fast.width as usize)
            .checked_mul(fast.height as usize)
            .ok_or_else(|| anyhow!("Image Size Error: Reddit carrier pixel count overflow."))?;
        let rgb_size = pixels
            .checked_mul(3)
            .ok_or_else(|| anyhow!("Image Size Error: Reddit RGB buffer size overflow."))?;
        if capacity_only && no_alpha_channel {
            return Ok(DecodedCarrier {
                carrier: RedditPngCarrier {
                    rgb: Vec::new(),
                    width: fast.width,
                    height: fast.height,
                    payload_capacity: theoretical_capacity(rgb_size),
                },
                fully_opaque: true,
            });
        }
        if fast.color_type == 2 {
            let payload_capacity = theoretical_capacity(fast.pixels.len());
            return Ok(DecodedCarrier {
                carrier: RedditPngCarrier {
                    rgb: fast.pixels,
                    width: fast.width,
                    height: fast.height,
                    payload_capacity,
                },
                fully_opaque: true,
            });
        }
        if fast.color_type == 0 {
            let mut rgb = Vec::new();
            rgb.try_reserve_exact(rgb_size)
                .map_err(|_| anyhow!("PNG Error: Unable to allocate Reddit RGB image."))?;
            rgb.resize(rgb_size, 0);
            for (dst, &g) in rgb.as_chunks_mut::<3>().0.iter_mut().zip(fast.pixels.iter()) {
                dst[0] = g;
                dst[1] = g;
                dst[2] = g;
            }
            let payload_capacity = theoretical_capacity(rgb.len());
            return Ok(DecodedCarrier {
                carrier: RedditPngCarrier {
                    rgb,
                    width: fast.width,
                    height: fast.height,
                    payload_capacity,
                },
                fully_opaque: true,
            });
        }
        if fast.color_type == 4 {
            if capacity_only {
                let fully_opaque = fast.pixels.as_chunks::<2>().0.iter().all(|p| p[1] == 255);
                return Ok(DecodedCarrier {
                    carrier: RedditPngCarrier {
                        rgb: Vec::new(),
                        width: fast.width,
                        height: fast.height,
                        payload_capacity: theoretical_capacity(rgb_size),
                    },
                    fully_opaque,
                });
            }
            let mut rgb = Vec::new();
            rgb.try_reserve_exact(rgb_size)
                .map_err(|_| anyhow!("PNG Error: Unable to allocate Reddit RGB image."))?;
            rgb.resize(rgb_size, 0);
            let mut fully_opaque = true;
            for (dst, src) in rgb
                .as_chunks_mut::<3>()
                .0
                .iter_mut()
                .zip(fast.pixels.as_chunks::<2>().0)
            {
                let g = src[0];
                fully_opaque &= src[1] == 255;
                dst[0] = g;
                dst[1] = g;
                dst[2] = g;
            }
            let payload_capacity = theoretical_capacity(rgb.len());
            return Ok(DecodedCarrier {
                carrier: RedditPngCarrier {
                    rgb,
                    width: fast.width,
                    height: fast.height,
                    payload_capacity,
                },
                fully_opaque,
            });
        }
        if fast.color_type == 6 {
            if capacity_only {
                let fully_opaque = fast.pixels.as_chunks::<4>().0.iter().all(|p| p[3] == 255);
                return Ok(DecodedCarrier {
                    carrier: RedditPngCarrier {
                        rgb: Vec::new(),
                        width: fast.width,
                        height: fast.height,
                        payload_capacity: theoretical_capacity(rgb_size),
                    },
                    fully_opaque,
                });
            }
            let mut rgb = fast.pixels;
            let mut fully_opaque = true;
            for i in 0..pixels {
                let src = i * 4;
                let dst = i * 3;
                let r = rgb[src];
                let g = rgb[src + 1];
                let b = rgb[src + 2];
                fully_opaque &= rgb[src + 3] == 255;
                rgb[dst] = r;
                rgb[dst + 1] = g;
                rgb[dst + 2] = b;
            }
            rgb.truncate(rgb_size);
            let payload_capacity = theoretical_capacity(rgb.len());
            return Ok(DecodedCarrier {
                carrier: RedditPngCarrier {
                    rgb,
                    width: fast.width,
                    height: fast.height,
                    payload_capacity,
                },
                fully_opaque,
            });
        }
    }

    require_valid_png_decode(png_bytes)?;
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_limits(png::Limits {
        bytes: MAX_DECODE_BYTES,
    });
    // A 16-bit alpha channel is checked at its own precision: stripping to 8
    // bits keeps only each sample's high byte, so alpha 0xFF00-0xFFFE would read
    // as 255 and pass as opaque. The RGB is still each sample's high byte, the
    // same reduction STRIP_16 makes, so an opaque cover gets the same pixels.
    // (The IHDR was validated just above: bit depth at byte 24, colour type 25.)
    let alpha16 = png_bytes[24] == 16 && matches!(png_bytes[25], 4 | 6);
    decoder.set_transformations(if alpha16 {
        png::Transformations::EXPAND
    } else {
        png::Transformations::EXPAND | png::Transformations::STRIP_16
    });
    let mut reader = decoder.read_info().context("PNG Reddit decode error")?;
    let output_size = reader.output_buffer_size();
    if output_size > MAX_DECODE_BYTES {
        bail!("PNG Error: Decoded image exceeds safety limit.");
    }

    if capacity_only {
        // Consume every pass (including Adam7) without assembling a full frame.
        let (color, depth) = reader.output_color_type();
        let (width, height) = reader.info().size();
        let pixels = (width as usize)
            .checked_mul(height as usize)
            .filter(|&n| n <= MAX_DECODE_BYTES / 4)
            .ok_or_else(|| anyhow!("PNG Error: Decoded image exceeds safety limit."))?;
        let bytes = if depth == png::BitDepth::Sixteen {
            2
        } else {
            1
        };
        let stride = bytes * color.samples();
        let mut fully_opaque = true;
        while let Some(row) = reader.next_row().context("PNG Reddit decode error")? {
            if matches!(color, png::ColorType::GrayscaleAlpha | png::ColorType::Rgba) {
                fully_opaque &= row
                    .data()
                    .chunks_exact(stride)
                    .all(|p| p[stride - bytes..].iter().all(|&v| v == 255));
            }
        }
        return Ok(DecodedCarrier {
            carrier: RedditPngCarrier {
                rgb: Vec::new(),
                width,
                height,
                payload_capacity: theoretical_capacity(pixels * 3),
            },
            fully_opaque,
        });
    }
    let mut decoded_pixels = Vec::new();
    decoded_pixels
        .try_reserve_exact(output_size)
        .map_err(|_| anyhow!("PNG Error: Unable to allocate decoded Reddit image."))?;
    decoded_pixels.resize(output_size, 0);
    let info = reader
        .next_frame(&mut decoded_pixels)
        .context("PNG Reddit decode error")?;
    decoded_pixels.truncate(info.buffer_size());
    let expected_depth = if alpha16 {
        png::BitDepth::Sixteen
    } else {
        png::BitDepth::Eight
    };
    if info.bit_depth != expected_depth {
        bail!("Image Decode Error: Reddit carrier decoded to an unexpected sample depth.");
    }

    let pixels = (info.width as usize)
        .checked_mul(info.height as usize)
        .ok_or_else(|| anyhow!("Image Size Error: Reddit carrier pixel count overflow."))?;
    let rgba_limit = pixels
        .checked_mul(4)
        .ok_or_else(|| anyhow!("Image Size Error: Reddit RGBA buffer size overflow."))?;
    if rgba_limit > MAX_DECODE_BYTES {
        bail!("PNG Error: Decoded image exceeds safety limit.");
    }
    let rgb_size = pixels
        .checked_mul(3)
        .ok_or_else(|| anyhow!("Image Size Error: Reddit RGB buffer size overflow."))?;
    let mut rgb = Vec::new();
    if info.color_type != png::ColorType::Rgb {
        rgb.try_reserve_exact(rgb_size)
            .map_err(|_| anyhow!("PNG Error: Unable to allocate Reddit RGB image."))?;
    }
    let mut fully_opaque = true;

    match info.color_type {
        png::ColorType::GrayscaleAlpha if alpha16 => {
            if decoded_pixels.len() != pixels * 4 {
                bail!("Image Decode Error: Reddit carrier has an unexpected grayscale-alpha buffer size.");
            }
            for sample in decoded_pixels.as_chunks::<4>().0 {
                rgb.extend_from_slice(&[sample[0], sample[0], sample[0]]);
                fully_opaque &= sample[2] == 0xFF && sample[3] == 0xFF;
            }
        }
        png::ColorType::Rgba if alpha16 => {
            if decoded_pixels.len() != pixels * 8 {
                bail!("Image Decode Error: Reddit carrier has an unexpected RGBA buffer size.");
            }
            for sample in decoded_pixels.as_chunks::<8>().0 {
                rgb.extend_from_slice(&[sample[0], sample[2], sample[4]]);
                fully_opaque &= sample[6] == 0xFF && sample[7] == 0xFF;
            }
        }
        png::ColorType::Grayscale => {
            if decoded_pixels.len() != pixels {
                bail!(
                    "Image Decode Error: Reddit carrier has an unexpected grayscale buffer size."
                );
            }
            for value in decoded_pixels {
                rgb.extend_from_slice(&[value, value, value]);
            }
        }
        png::ColorType::GrayscaleAlpha => {
            if decoded_pixels.len() != pixels * 2 {
                bail!("Image Decode Error: Reddit carrier has an unexpected grayscale-alpha buffer size.");
            }
            for sample in decoded_pixels.as_chunks::<2>().0 {
                rgb.extend_from_slice(&[sample[0], sample[0], sample[0]]);
                fully_opaque &= sample[1] == 255;
            }
        }
        png::ColorType::Rgb => {
            if decoded_pixels.len() != rgb_size {
                bail!("Image Decode Error: Reddit carrier has an unexpected RGB buffer size.");
            }
            rgb = decoded_pixels;
        }
        png::ColorType::Rgba => {
            if decoded_pixels.len() != rgba_limit {
                bail!("Image Decode Error: Reddit carrier has an unexpected RGBA buffer size.");
            }
            for sample in decoded_pixels.as_chunks::<4>().0 {
                rgb.extend_from_slice(&sample[..3]);
                fully_opaque &= sample[3] == 255;
            }
        }
        png::ColorType::Indexed => {
            bail!("Image Decode Error: Reddit indexed carrier was not expanded to RGB.");
        }
    }

    let payload_capacity = theoretical_capacity(rgb.len());
    Ok(DecodedCarrier {
        carrier: RedditPngCarrier {
            rgb,
            width: info.width,
            height: info.height,
            payload_capacity,
        },
        fully_opaque,
    })
}

pub fn prepare_reddit_png_carrier(png_bytes: &[u8]) -> Result<RedditPngCarrier> {
    prepare_carrier(png_bytes, false)
}

pub(crate) fn prepare_carrier(png_bytes: &[u8], capacity_only: bool) -> Result<RedditPngCarrier> {
    let decoded = decode_carrier(png_bytes, capacity_only, true)?;
    if !decoded.fully_opaque {
        bail!("Image Format Error: Reddit cover contains transparency; flatten it first.");
    }
    Ok(decoded.carrier)
}

/// Embed with carrier version 4, keyed by `carrier_key` from
/// `derive_carrier_key_from_recovery_key`, which uses Argon2id.
pub fn embed_reddit_png_payload(
    carrier: &mut RedditPngCarrier,
    carrier_key: &CarrierKey,
    payload: &[u8],
) -> Result<Vec<u8>> {
    embed_reddit_png_payload_on(carrier, carrier_key, payload, worker_count())
}

/// `embed_reddit_png_payload` on an explicit number of threads; the embedded
/// pixels do not depend on it (the PNG stream may switch between single and
/// sliced deflate), which the tests check.
fn embed_reddit_png_payload_on(
    carrier: &mut RedditPngCarrier,
    carrier_key: &CarrierKey,
    payload: &[u8],
    threads: usize,
) -> Result<Vec<u8>> {
    if payload.is_empty() {
        bail!("Data File Size Error: Reddit carrier payload is empty.");
    }
    if payload.len() > carrier.payload_capacity {
        bail!("Data File Size Error: Encrypted Reddit payload exceeds the cover image's theoretical adaptive capacity.");
    }

    let header = make_header(payload)?;
    let permutation = KeyedPermutation::new(carrier.rgb.len(), &carrier_key.bytes)?;
    let mut masks = CarrierMasks::new(&carrier_key.bytes)?;
    masks.prepare_payload(payload.len())?;
    let ties = TieBreakBits::new(
        &carrier_key.bytes,
        HEADER_SLOTS + payload.len() * 2 * GROUP_SAMPLES,
    )?;
    {
        // Scoped so the cost map is freed before encoding, the peak.
        let sums = build_activity_sums(carrier, threads)?;
        let coster = SampleCoster::new(carrier, &sums)?;
        embed_header(carrier, &coster, &permutation, &masks, &ties, &header)?;
        embed_payload(
            carrier,
            &coster,
            &permutation,
            &masks,
            &ties,
            payload,
            threads,
        )?;
    }
    encode_rgb_png(carrier, threads)
}

// A missing magic means the KEY does not locate a carrier here. A recognized
// header with a bad version, length or CRC is an error. Returns the raw
// payload; the pdvrdt profile check is the caller's.
fn try_extract_payload(
    carrier: &RedditPngCarrier,
    carrier_key: &[u8; CARRIER_CHACHA_KEY_BYTES],
    threads: usize,
) -> Result<Option<Vec<u8>>> {
    let permutation = KeyedPermutation::new(carrier.rgb.len(), carrier_key)?;
    let mut masks = CarrierMasks::new(carrier_key)?;
    let header = extract_header(carrier, &permutation, &masks)?;
    if &header[..CARRIER_MAGIC.len()] != CARRIER_MAGIC {
        return Ok(None);
    }

    validate_carrier_header(&header, carrier.payload_capacity)?;
    let payload_size = read_le_u32(&header[12..16]) as usize;
    masks.prepare_payload(payload_size)?;
    let payload = extract_payload(carrier, &permutation, &masks, payload_size, threads)?;
    let expected_crc = read_le_u32(&header[16..20]);
    if expected_crc != crc32fast::hash(&payload) {
        bail!("File Recovery Error: Reddit embedded data is corrupt.");
    }
    Ok(Some(payload))
}

pub(crate) fn decode_reddit_recovery_carrier_checked(
    png_bytes: &mut Vec<u8>,
    crc_verified: bool,
) -> Result<Option<RedditPngCarrier>> {
    // The decoder buffers every non-IDAT chunk it meets, so everything it would
    // skip anyway is dropped first, in place. decode_carrier() then runs the
    // geometry and IDAT preflight on what is left.
    retain_pixel_decode_chunks_checked(png_bytes, !crc_verified)?;
    let decoded = decode_carrier(png_bytes, false, true)?;
    if !decoded.fully_opaque || decoded.carrier.rgb.len() <= HEADER_SLOTS {
        return Ok(None);
    }
    Ok(Some(decoded.carrier))
}

/// Decode an untrusted image for carrier recovery. Needs no secret, so recover
/// runs it before asking for the KEY: `None` for an image that cannot hold a
/// carrier (transparency, too few samples); decode failures are errors.
pub fn decode_reddit_recovery_carrier(png_bytes: &mut Vec<u8>) -> Result<Option<RedditPngCarrier>> {
    decode_reddit_recovery_carrier_checked(png_bytes, false)
}

/// Returns `None` for a carrier that does not decode under `recovery_key` (a
/// wrong KEY, no carrier, or a carrier made before pdvrdt 6.0), or a CRC-valid
/// generic PNGSTEG1 carrier that is not a pdvrdt profile. Once a header is
/// identified, structural or CRC failures are errors, and an unknown header
/// version an unsupported format. KDF failures propagate.
pub fn extract_reddit_png_payload(
    carrier: &RedditPngCarrier,
    recovery_key: &RecoveryKey,
) -> Result<Option<Vec<u8>>> {
    let mut carrier_key = CarrierKey::default();
    derive_carrier_key_from_recovery_key(recovery_key, &mut carrier_key)?;
    let payload = try_extract_payload(carrier, &carrier_key.bytes, worker_count())?;
    let Some(payload) = payload else {
        return Ok(None);
    };
    if !is_pdvrdt_reddit_profile(&payload)? {
        return Ok(None);
    }
    Ok(Some(payload))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encryption::{
        KDF_ALG_ARGON2ID13, KDF_ALG_OFFSET, KDF_SENTINEL, KDF_SENTINEL_OFFSET, PDVRDT_SIG,
    };

    const KEY: &str = "112d-rXXU-ifSr-RnXL-GbXg-8Eyf";
    const OTHER_KEY: &str = "YcVf-xkQb-6JRz-qk5k-F2tN-Lvdj";

    fn parse_key(text: &str) -> RecoveryKey {
        let mut recovery_key = RecoveryKey::default();
        crate::key_codec::parse_recovery_key_text(text.as_bytes(), &mut recovery_key).unwrap();
        assert!(recovery_key.is_set);
        recovery_key
    }

    fn carrier_key(recovery_key: &RecoveryKey) -> CarrierKey {
        let mut key = CarrierKey::default();
        derive_carrier_key_from_recovery_key(recovery_key, &mut key).unwrap();
        key
    }

    fn recover_payload(encoded: &[u8], recovery_key: &RecoveryKey) -> Result<Option<Vec<u8>>> {
        match decode_reddit_recovery_carrier(&mut encoded.to_vec())? {
            Some(carrier) => extract_reddit_png_payload(&carrier, recovery_key),
            None => Ok(None),
        }
    }

    fn test_profile() -> Vec<u8> {
        let mut profile = vec![0u8; DEFAULT_OFFSETS.encrypted_file + minimum_stream_cipher_size()];
        let kdf = DEFAULT_OFFSETS.kdf_metadata;
        profile[kdf..kdf + 4].copy_from_slice(b"KDF3");
        profile[kdf + KDF_ALG_OFFSET] = KDF_ALG_ARGON2ID13;
        profile[kdf + KDF_SENTINEL_OFFSET] = KDF_SENTINEL;
        let sig = DEFAULT_OFFSETS.pdv_signature;
        profile[sig..sig + PDVRDT_SIG.len()].copy_from_slice(PDVRDT_SIG);
        profile
    }

    #[test]
    fn theoretical_capacity_matches_reference_values() {
        assert_eq!(theoretical_capacity(1024 * 1024 * 3), 104_838);
        assert_eq!(theoretical_capacity(4096 * 4096 * 3), 1_677_702);
    }

    fn test_carrier(width: u32, height: u32) -> RedditPngCarrier {
        let mut rgb = Vec::with_capacity(width as usize * height as usize * 3);
        for y in 0..height {
            for x in 0..width {
                rgb.extend_from_slice(&[
                    (x.wrapping_mul(3).wrapping_add(y) & 0xff) as u8,
                    (y.wrapping_mul(5).wrapping_add(x) & 0xff) as u8,
                    (x.wrapping_add(y.wrapping_mul(2)) & 0xff) as u8,
                ]);
            }
        }
        RedditPngCarrier {
            payload_capacity: theoretical_capacity(rgb.len()),
            rgb,
            width,
            height,
        }
    }

    // Tie-breaks only choose between equally costly changes, never what
    // decodes, so test embeds under any key can share one fixed stream.
    fn test_ties(ordinals: usize) -> TieBreakBits {
        TieBreakBits::new(&[0u8; CARRIER_CHACHA_KEY_BYTES], ordinals).unwrap()
    }

    /// Embed a header (and optionally a payload) with any version byte -- the
    /// only way to build a carrier claiming another version, since conceal
    /// itself writes only version 4.
    fn embed_under(
        carrier: &mut RedditPngCarrier,
        key: &[u8; CARRIER_CHACHA_KEY_BYTES],
        header: &[u8; HEADER_SIZE],
        payload: &[u8],
    ) {
        let permutation = KeyedPermutation::new(carrier.rgb.len(), key).unwrap();
        let mut masks = CarrierMasks::new(key).unwrap();
        masks.prepare_payload(payload.len()).unwrap();
        let ties = test_ties(HEADER_SLOTS + payload.len() * 2 * GROUP_SAMPLES);
        let sums = build_activity_sums(carrier, worker_count()).unwrap();
        let coster = SampleCoster::new(carrier, &sums).unwrap();
        embed_header(carrier, &coster, &permutation, &masks, &ties, header).unwrap();
        if !payload.is_empty() {
            embed_payload(
                carrier,
                &coster,
                &permutation,
                &masks,
                &ties,
                payload,
                worker_count(),
            )
            .unwrap();
        }
    }

    fn header_under(
        carrier: &RedditPngCarrier,
        key: &[u8; CARRIER_CHACHA_KEY_BYTES],
    ) -> [u8; HEADER_SIZE] {
        let permutation = KeyedPermutation::new(carrier.rgb.len(), key).unwrap();
        let masks = CarrierMasks::new(key).unwrap();
        extract_header(carrier, &permutation, &masks).unwrap()
    }

    fn header_with_version(payload: &[u8], version: u8) -> [u8; HEADER_SIZE] {
        let mut header = make_header(payload).unwrap();
        header[8] = version;
        let crc = crc32fast::hash(&header[..20]);
        header[20..24].copy_from_slice(&crc.to_le_bytes());
        header
    }

    fn png_under(key: &[u8; CARRIER_CHACHA_KEY_BYTES], payload: &[u8], version: u8) -> Vec<u8> {
        let mut carrier = test_carrier(64, 64);
        embed_under(
            &mut carrier,
            key,
            &header_with_version(payload, version),
            payload,
        );
        encode_rgb_png(&carrier, worker_count()).unwrap()
    }

    #[test]
    fn carrier_v4_roundtrip_preserves_profile_and_rejects_a_wrong_key() {
        let recovery_key = parse_key(KEY);
        let key = carrier_key(&recovery_key);
        let profile = test_profile();
        for (width, height, parity) in [(64, 64, 0), (64, 96, 1)] {
            let mut carrier = test_carrier(width, height);
            assert_eq!(
                (usize::BITS - (carrier.rgb.len() - 1).leading_zeros()) % 2,
                parity
            );
            let encoded = embed_reddit_png_payload(&mut carrier, &key, &profile).unwrap();
            let header = header_under(&carrier, &key.bytes);
            assert_eq!((header[8], header[9]), (CARRIER_VERSION, 2));
            assert_eq!(
                recover_payload(&encoded, &recovery_key).unwrap(),
                Some(profile.clone())
            );
            assert!(recover_payload(&encoded, &parse_key(OTHER_KEY))
                .unwrap()
                .is_none());
        }
    }

    /// A deterministic, non-trivial cover: odd dimensions (edges on every side)
    /// and noisy texture, so the costing's edge handling and tie-breaks run.
    fn pinned_carrier(width: u32, height: u32) -> RedditPngCarrier {
        let mut state = 0x1234_5678u32;
        let mut rgb = Vec::with_capacity(width as usize * height as usize * 3);
        for y in 0..height {
            for x in 0..width {
                for channel in 0..3u32 {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    let base = (x * 2 + y * 3 + channel * 40) & 0xff;
                    rgb.push(((base + (state >> 28)) & 0xff) as u8);
                }
            }
        }
        RedditPngCarrier {
            payload_capacity: theoretical_capacity(rgb.len()),
            rgb,
            width,
            height,
        }
    }

    fn fnv1a(bytes: &[u8]) -> u64 {
        bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |hash, &byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
        })
    }

    #[test]
    fn embedding_output_is_pinned() {
        // The changed samples are a function of the cover, key and payload
        // alone -- not of the thread count, nor of which compressor wrote the
        // PNG. Pin them on a small cover (the value the one-group-at-a-time
        // algorithm has always produced; the C++ build pins the same), and
        // check that a near-capacity payload, where most groups are re-costed
        // after speculation, embeds identically on every thread count.
        let key = CarrierKey {
            bytes: crate::crypto::LockedArray::from_array(std::array::from_fn(|i| {
                (i * 7 + 3) as u8
            })),
        };
        let payload_of = |size: u32| -> Vec<u8> {
            (0..size)
                .map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8)
                .collect()
        };
        for (width, height, size, expected) in [
            (97, 61, 300, Some(PINNED_RGB_HASH)),
            (97, 61, 570, None),
            (613, 407, 20_000, None),
        ] {
            let payload = payload_of(size);
            let mut serial = 0;
            for threads in [1usize, 2, 3, 7, 16] {
                let mut carrier = pinned_carrier(width, height);
                let encoded =
                    embed_reddit_png_payload_on(&mut carrier, &key, &payload, threads).unwrap();
                let hash = fnv1a(&carrier.rgb);
                if threads == 1 {
                    serial = hash;
                    if let Some(expected) = expected {
                        assert_eq!(hash, expected, "{hash:016x}");
                    }
                }
                assert_eq!(hash, serial, "{width}x{height} on {threads} threads");
                let mut decoded = encoded.clone();
                let decoded = decode_reddit_recovery_carrier(&mut decoded)
                    .unwrap()
                    .unwrap();
                assert_eq!(decoded.rgb, carrier.rgb);
                assert_eq!(
                    try_extract_payload(&decoded, &key.bytes, threads).unwrap(),
                    Some(payload.clone())
                );
            }
        }
    }

    #[test]
    fn single_and_sliced_png_streams_decode_to_the_same_pixels() {
        // One stream on one thread; on 16 this 3.4 MiB stream is sliced (see
        // use_sliced_zlib): 1 MiB slices joined by sync flushes with a combined
        // Adler-32 -- including across slice seams.
        let carrier = pinned_carrier(1201, 977);
        for threads in [1usize, 16] {
            let mut png = encode_rgb_png(&carrier, threads).unwrap();
            let decoded = decode_reddit_recovery_carrier(&mut png).unwrap().unwrap();
            assert_eq!(decoded.rgb, carrier.rgb, "{threads} threads");
        }
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        let data: Vec<u8> = (0..100_000u32).map(|i| (i * 31 % 251) as u8).collect();
        let (left, right) = data.split_at(40_000);
        assert_eq!(
            adler32_combine(adler32(left), adler32(right), right.len()),
            adler32(&data)
        );
    }

    #[test]
    fn sliced_zlib_is_chosen_only_past_the_measured_crossover() {
        // Filtered RGB is (3 * width + 1) * height bytes.
        let filtered = |side: usize| (3 * side + 1) * side;
        assert!(!use_sliced_zlib(filtered(592), 16));
        assert!(!use_sliced_zlib(filtered(900), 16));
        assert!(use_sliced_zlib(filtered(1000), 16));
        assert!(use_sliced_zlib(filtered(1200), 4));
        assert!(!use_sliced_zlib(filtered(1200), 3));
        assert!(use_sliced_zlib(filtered(2000), 3));
        assert!(!use_sliced_zlib(filtered(3000), 2));
        assert!(!use_sliced_zlib(filtered(3000), 1));
    }

    const PINNED_RGB_HASH: u64 = 0xef67_b0a7_233a_2a17;

    #[test]
    fn carrier_headers_of_other_versions_are_refused() {
        let profile = test_profile();
        let recovery_key = parse_key(KEY);
        let key = carrier_key(&recovery_key);
        for wrong_version in [1, 2, 3, 5] {
            let error = recover_payload(
                &png_under(&key.bytes, &profile, wrong_version),
                &recovery_key,
            )
            .unwrap_err();
            assert!(error
                .to_string()
                .contains("Unsupported Reddit carrier format"));
        }
    }

    #[test]
    fn recognized_carrier_corruption_is_reported() {
        let recovery_key = parse_key(KEY);
        let key = carrier_key(&recovery_key);
        let profile = test_profile();
        for corrupt_header in [true, false] {
            let mut carrier = test_carrier(64, 64);
            embed_reddit_png_payload(&mut carrier, &key, &profile).unwrap();
            let expected_error = if corrupt_header {
                let mut header = header_under(&carrier, &key.bytes);
                header[20] ^= 1;
                embed_under(&mut carrier, &key.bytes, &header, &[]);
                "Reddit carrier header is corrupt"
            } else {
                let permutation = KeyedPermutation::new(carrier.rgb.len(), &key.bytes).unwrap();
                carrier.rgb[permutation.map_one(HEADER_SLOTS).unwrap()] ^= 1;
                "Reddit embedded data is corrupt"
            };
            let encoded = encode_rgb_png(&carrier, worker_count()).unwrap();
            let error = recover_payload(&encoded, &recovery_key).unwrap_err();
            assert!(error.to_string().contains(expected_error));
        }
    }

    #[test]
    fn generic_carrier_is_not_exposed_as_a_pdvrdt_profile() {
        let recovery_key = parse_key(KEY);
        let key = carrier_key(&recovery_key);
        let mut carrier = test_carrier(64, 64);
        let encoded = embed_reddit_png_payload(&mut carrier, &key, b"generic carrier").unwrap();
        assert_eq!(
            try_extract_payload(&carrier, &key.bytes, worker_count()).unwrap(),
            Some(b"generic carrier".to_vec())
        );
        assert!(recover_payload(&encoded, &recovery_key).unwrap().is_none());
    }

    #[test]
    fn permutation_is_a_bijection_and_single_lookups_agree() {
        for size in [2usize, 3, 577, 4096, 4097, 12288, 1_000_003] {
            let mut key = [0u8; CARRIER_CHACHA_KEY_BYTES];
            key[0] = size as u8;
            key[1] = 7;
            let permutation = KeyedPermutation::new(size, &key).unwrap();
            let mut all = vec![0usize; size];
            permutation.map(0, &mut all).unwrap();
            let mut hit = vec![false; size];
            for (i, &sample) in all.iter().enumerate() {
                assert!(sample < size && !hit[sample]);
                hit[sample] = true;
                if i % 997 == 0 {
                    assert_eq!(permutation.map_one(i).unwrap(), sample);
                }
            }
        }
    }
}
