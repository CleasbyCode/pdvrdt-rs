//! sodiumoxide-shaped API implemented over `alkali`.
//!
//! The rest of the crate calls these names exactly as it called sodiumoxide's,
//! so migrating a file is just repointing its `use` path here. All primitives
//! bottom out in libsodium, so ciphertext is byte-identical to the C++ tool.

use alkali::hash::pbkdf::argon2id as ak_pbkdf;
use alkali::symmetric::cipher_stream::xchacha20poly1305 as ak_stream;
use alkali::symmetric::stream::chacha20_ietf as ak_chacha;
use core::fmt;
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;
use zeroize::{Zeroize, Zeroizing};

/// Opaque crypto failure (libsodium / alkali error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Error;

pub type Result<T> = core::result::Result<T, Error>;

/// Initialise libsodium via alkali (`sodium_init`). Safe to call multiple times.
pub fn init() -> Result<()> {
    alkali::require_init().map(|_| ()).map_err(|_| Error)
}

enum LockedStorage<const N: usize> {
    Guarded(NonNull<[u8; N]>),
    Fallback(Zeroizing<[u8; N]>),
}

/// Fixed-size secret byte array backed by `sodium_malloc` (mlocked,
/// `MADV_DONTDUMP`, surrounded by guard pages, wiped on `sodium_free`).
/// Falls back to a zeroized inline array if libsodium cannot lock a page
/// (e.g., strict `RLIMIT_MEMLOCK` or address-space exhaustion).
pub struct LockedArray<const N: usize> {
    storage: LockedStorage<N>,
}

// SAFETY: LockedArray uniquely owns its sodium_malloc allocation with no
// aliasing or interior mutability, matching Box<[u8; N]>.
unsafe impl<const N: usize> Send for LockedArray<N> {}
unsafe impl<const N: usize> Sync for LockedArray<N> {}

impl<const N: usize> LockedArray<N> {
    pub fn new() -> Self {
        if N > 0 && init().is_ok() {
            // SAFETY: `N > 0` and libsodium is initialized; `[u8; N]` has
            // alignment 1, so any non-null pointer from `sodium_malloc(N)` is
            // valid for `[u8; N]`. `sodium_malloc` fills with canary bytes, so
            // zero-initialize before exposing.
            let ptr = unsafe { alkali::libsodium_sys::sodium_malloc(N) }.cast::<[u8; N]>();
            if let Some(nn) = NonNull::new(ptr) {
                unsafe { alkali::libsodium_sys::sodium_memzero(nn.as_ptr().cast(), N) };
                return Self {
                    storage: LockedStorage::Guarded(nn),
                };
            }
        }
        Self {
            storage: LockedStorage::Fallback(Zeroizing::new([0u8; N])),
        }
    }

    pub fn from_array(mut bytes: [u8; N]) -> Self {
        let mut locked = Self::new();
        locked.copy_from_slice(&bytes);
        bytes.zeroize();
        locked
    }
}

impl<const N: usize> Default for LockedArray<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Deref for LockedArray<N> {
    type Target = [u8; N];

    fn deref(&self) -> &[u8; N] {
        match &self.storage {
            // SAFETY: `ptr` points to `N` initialized bytes owned by `self`.
            LockedStorage::Guarded(ptr) => unsafe { ptr.as_ref() },
            LockedStorage::Fallback(buf) => buf,
        }
    }
}

impl<const N: usize> DerefMut for LockedArray<N> {
    fn deref_mut(&mut self) -> &mut [u8; N] {
        match &mut self.storage {
            // SAFETY: `ptr` points to `N` uniquely owned writable bytes.
            LockedStorage::Guarded(ptr) => unsafe { ptr.as_mut() },
            LockedStorage::Fallback(buf) => buf,
        }
    }
}

impl<const N: usize> Zeroize for LockedArray<N> {
    fn zeroize(&mut self) {
        match &mut self.storage {
            LockedStorage::Guarded(ptr) => {
                // SAFETY: `ptr` is valid for `N` writable bytes owned by `self`.
                unsafe { alkali::libsodium_sys::sodium_memzero(ptr.as_ptr().cast(), N) };
            }
            LockedStorage::Fallback(buf) => buf.zeroize(),
        }
    }
}

impl<const N: usize> Drop for LockedArray<N> {
    fn drop(&mut self) {
        match &mut self.storage {
            LockedStorage::Guarded(ptr) => {
                // SAFETY: `ptr` was allocated by `sodium_malloc(N)` and is
                // released exactly once here.
                unsafe {
                    alkali::libsodium_sys::sodium_memzero(ptr.as_ptr().cast(), N);
                    alkali::libsodium_sys::sodium_free(ptr.as_ptr().cast());
                }
            }
            LockedStorage::Fallback(buf) => buf.zeroize(),
        }
    }
}

impl<const N: usize> PartialEq for LockedArray<N> {
    fn eq(&self, other: &Self) -> bool {
        self[..] == other[..]
    }
}

impl<const N: usize> PartialEq<[u8; N]> for LockedArray<N> {
    fn eq(&self, other: &[u8; N]) -> bool {
        self[..] == other[..]
    }
}

impl<const N: usize> Eq for LockedArray<N> {}

impl<const N: usize> fmt::Debug for LockedArray<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("LockedArray([REDACTED])")
    }
}

/// `randombytes_into` — fill `buf` with CSPRNG bytes from libsodium.
pub fn randombytes_into(buf: &mut [u8]) {
    alkali::random::fill_random(buf).expect("libsodium randombytes failed");
}

/// `randombytes_uniform(bound)` — unbiased uniform value in `[0, bound)`,
/// matching libsodium's rejection-sampling semantics. Used only for padding
/// bytes, whose exact values do not affect interop.
pub fn randombytes_uniform(bound: u32) -> u32 {
    if bound < 2 {
        return 0;
    }
    let reject = bound.wrapping_neg() % bound; // (2^32 - bound) % bound
    loop {
        let mut b = [0u8; 4];
        randombytes_into(&mut b);
        let r = u32::from_le_bytes(b);
        if r >= reject {
            return r % bound;
        }
    }
}

pub mod argon2id13 {
    use super::ak_pbkdf;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    pub const SALTBYTES: usize = ak_pbkdf::SALT_LENGTH;

    /// Mirror of `sodiumoxide`'s `argon2id13::Salt`.
    #[derive(Clone, Zeroize, ZeroizeOnDrop)]
    pub struct Salt(pub [u8; SALTBYTES]);

    impl Salt {
        pub fn from_slice(bytes: &[u8]) -> Option<Salt> {
            if bytes.len() != SALTBYTES {
                return None;
            }
            let mut s = [0u8; SALTBYTES];
            s.copy_from_slice(bytes);
            Some(Salt(s))
        }
    }

    /// Mirror of `sodiumoxide`'s argument order: `(key_out, password, salt, ops, mem)`.
    pub fn derive_key(
        key_out: &mut [u8],
        password: &[u8],
        salt: &Salt,
        ops: usize,
        mem: usize,
    ) -> super::Result<()> {
        ak_pbkdf::derive_key(password, &salt.0, ops, mem, key_out).map_err(|_| super::Error)?;
        Ok(())
    }
}

pub const CHACHA20_IETF_KEYBYTES: usize = ak_chacha::KEY_LENGTH;
pub const CHACHA20_IETF_NONCEBYTES: usize = ak_chacha::NONCE_LENGTH;

/// `crypto_stream_chacha20_ietf` — fill `out` with the RFC 8439 ChaCha20
/// keystream for `key` and `nonce`, starting at block 0. The key is copied into
/// alkali's hardened buffer, which is zeroed on drop.
pub fn chacha20_ietf_keystream(
    key: &[u8; CHACHA20_IETF_KEYBYTES],
    nonce: &[u8; CHACHA20_IETF_NONCEBYTES],
    out: &mut [u8],
) -> Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    let ak_key = ak_chacha::Key::try_from(&key[..]).map_err(|_| Error)?;
    ak_chacha::keystream(&ak_key, nonce, out).map_err(|_| Error)
}

pub mod secretstream {
    use super::ak_stream;
    use zeroize::{Zeroize, ZeroizeOnDrop};

    pub const KEYBYTES: usize = ak_stream::KEY_LENGTH;
    pub const HEADERBYTES: usize = ak_stream::HEADER_LENGTH;
    pub const ABYTES: usize = ak_stream::OVERHEAD_LENGTH;

    #[derive(Default)]
    pub struct Key(pub super::LockedArray<KEYBYTES>);

    impl Zeroize for Key {
        fn zeroize(&mut self) {
            self.0.zeroize();
        }
    }

    impl Key {
        pub fn from_slice(bytes: &[u8]) -> Option<Key> {
            if bytes.len() != KEYBYTES {
                return None;
            }
            let mut k = super::LockedArray::new();
            k.copy_from_slice(bytes);
            Some(Key(k))
        }
    }

    /// Tuple struct so existing call sites that read `header.0` keep working.
    /// Zeroized on drop so residual material does not linger in RAM.
    #[derive(Clone, Zeroize, ZeroizeOnDrop)]
    pub struct Header(pub [u8; HEADERBYTES]);

    impl Header {
        pub fn from_slice(bytes: &[u8]) -> Option<Header> {
            if bytes.len() != HEADERBYTES {
                return None;
            }
            let mut h = [0u8; HEADERBYTES];
            h.copy_from_slice(bytes);
            Some(Header(h))
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Tag {
        Message,
        Final,
    }

    pub enum Push {}
    pub enum Pull {}

    pub struct Stream<Dir> {
        inner: StreamInner,
        _dir: core::marker::PhantomData<Dir>,
    }

    enum StreamInner {
        Enc(ak_stream::EncryptionStream),
        Dec(ak_stream::DecryptionStream),
        /// Tombstone used only transiently when consuming EncryptionStream::finalise.
        Empty,
    }

    impl Stream<Push> {
        /// Returns `(stream, header)` like sodiumoxide's `init_push`.
        pub fn init_push(key: &Key) -> super::Result<(Stream<Push>, Header)> {
            let ak_key = ak_stream::Key::try_from(&key.0[..]).map_err(|_| super::Error)?;
            let enc = ak_stream::EncryptionStream::new(&ak_key).map_err(|_| super::Error)?;
            let hdr_bytes: [u8; HEADERBYTES] = enc.get_header();
            Ok((
                Stream {
                    inner: StreamInner::Enc(enc),
                    _dir: core::marker::PhantomData,
                },
                Header(hdr_bytes),
            ))
        }

        /// Encrypt one chunk, returning ciphertext (len = msg.len() + ABYTES).
        pub fn push(&mut self, msg: &[u8], aad: Option<&[u8]>, tag: Tag) -> super::Result<Vec<u8>> {
            let output_len = msg.len().checked_add(ABYTES).ok_or(super::Error)?;
            let mut ct = Vec::new();
            ct.try_reserve_exact(output_len).map_err(|_| super::Error)?;
            ct.resize(output_len, 0);
            match tag {
                Tag::Message => {
                    let StreamInner::Enc(enc) = &mut self.inner else {
                        return Err(super::Error);
                    };
                    let written = enc.encrypt(msg, aad, &mut ct).map_err(|_| super::Error)?;
                    ct.truncate(written);
                }
                Tag::Final => {
                    let inner = core::mem::replace(&mut self.inner, StreamInner::Empty);
                    let StreamInner::Enc(enc) = inner else {
                        return Err(super::Error);
                    };
                    let written = enc.finalise(msg, aad, &mut ct).map_err(|_| super::Error)?;
                    ct.truncate(written);
                }
            };
            Ok(ct)
        }

        /// Encrypt one chunk directly into `out[4..]`, writing its big-endian
        /// 4-byte length at `out[..4]` and returning total framed bytes. Avoids
        /// per-frame allocation and lets ChunkWriter stream frames zero-copy.
        pub fn push_framed_into(
            &mut self,
            msg: &[u8],
            aad: Option<&[u8]>,
            tag: Tag,
            out: &mut [u8],
        ) -> super::Result<usize> {
            let ct_len = msg.len().checked_add(ABYTES).ok_or(super::Error)?;
            let total = ct_len.checked_add(4).ok_or(super::Error)?;
            if out.len() < total {
                return Err(super::Error);
            }
            let written = match tag {
                Tag::Message => {
                    let StreamInner::Enc(enc) = &mut self.inner else {
                        return Err(super::Error);
                    };
                    enc.encrypt(msg, aad, &mut out[4..total])
                        .map_err(|_| super::Error)?
                }
                Tag::Final => {
                    let inner = core::mem::replace(&mut self.inner, StreamInner::Empty);
                    let StreamInner::Enc(enc) = inner else {
                        return Err(super::Error);
                    };
                    enc.finalise(msg, aad, &mut out[4..total])
                        .map_err(|_| super::Error)?
                }
            };
            let len_u32 = u32::try_from(written).map_err(|_| super::Error)?;
            out[..4].copy_from_slice(&len_u32.to_be_bytes());
            Ok(4 + written)
        }

        /// sodiumoxide-compatible: encrypt one chunk, replacing `out` with the frame.
        pub fn push_to_vec(
            &mut self,
            msg: &[u8],
            aad: Option<&[u8]>,
            tag: Tag,
            out: &mut Vec<u8>,
        ) -> super::Result<()> {
            let ct = self.push(msg, aad, tag)?;
            out.clear();
            out.extend_from_slice(&ct);
            Ok(())
        }
    }

    impl Stream<Pull> {
        pub fn init_pull(header: &Header, key: &Key) -> super::Result<Stream<Pull>> {
            let ak_key = ak_stream::Key::try_from(&key.0[..]).map_err(|_| super::Error)?;
            let dec =
                ak_stream::DecryptionStream::new(&ak_key, &header.0).map_err(|_| super::Error)?;
            Ok(Stream {
                inner: StreamInner::Dec(dec),
                _dir: core::marker::PhantomData,
            })
        }

        /// Decrypt one chunk directly into `out`, returning `(written, tag)`
        /// without allocating a new plaintext buffer per frame.
        pub fn pull_into(
            &mut self,
            ct: &[u8],
            aad: Option<&[u8]>,
            out: &mut [u8],
        ) -> super::Result<(usize, Tag)> {
            let StreamInner::Dec(dec) = &mut self.inner else {
                return Err(super::Error);
            };
            if ct.len() < ABYTES {
                return Err(super::Error);
            }
            let output_len = ct.len() - ABYTES;
            if out.len() < output_len {
                return Err(super::Error);
            }
            let (msg_type, written) = dec
                .decrypt(ct, aad, &mut out[..output_len])
                .map_err(|_| super::Error)?;
            let tag = match msg_type {
                ak_stream::MessageType::Final => Tag::Final,
                _ => Tag::Message,
            };
            Ok((written, tag))
        }

        /// Decrypt one chunk, returning `(plaintext, tag)`.
        pub fn pull(&mut self, ct: &[u8], aad: Option<&[u8]>) -> super::Result<(Vec<u8>, Tag)> {
            if ct.len() < ABYTES {
                return Err(super::Error);
            }
            let output_len = ct.len() - ABYTES;
            let mut plaintext = Vec::new();
            plaintext
                .try_reserve_exact(output_len)
                .map_err(|_| super::Error)?;
            plaintext.resize(output_len, 0);
            let mut pt = zeroize::Zeroizing::new(plaintext);
            let (written, tag) = self.pull_into(ct, aad, &mut pt)?;
            pt.truncate(written);
            Ok((core::mem::take(&mut *pt), tag))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_succeeds() {
        assert!(init().is_ok());
    }

    #[test]
    fn randombytes_uniform_in_range() {
        assert_eq!(randombytes_uniform(0), 0);
        assert_eq!(randombytes_uniform(1), 0);
        for _ in 0..64 {
            let r = randombytes_uniform(10);
            assert!(r < 10);
        }
    }

    #[test]
    fn secretstream_roundtrip() {
        init().unwrap();
        let key = secretstream::Key(LockedArray::from_array([7u8; secretstream::KEYBYTES]));
        let (mut push, header) = secretstream::Stream::init_push(&key).unwrap();
        let ct = push.push(b"hello", None, secretstream::Tag::Final).unwrap();
        let mut pull = secretstream::Stream::init_pull(&header, &key).unwrap();
        let (pt, tag) = pull.pull(&ct, None).unwrap();
        assert_eq!(pt, b"hello");
        assert_eq!(tag, secretstream::Tag::Final);
    }

    #[test]
    fn locked_array_roundtrip_and_zeroize() {
        init().unwrap();
        let mut arr = LockedArray::<16>::new();
        assert_eq!(*arr, [0u8; 16]);
        arr.copy_from_slice(&[0x5Au8; 16]);
        assert_eq!(*arr, [0x5Au8; 16]);
        arr.zeroize();
        assert_eq!(*arr, [0u8; 16]);
    }
}
