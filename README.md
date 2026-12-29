# pdvrdt-rs

pdvrdt-rs is a Linux command-line tool that embeds an encrypted file in a PNG image and recovers it with a **recovery KEY**. This experimental Rust port and the [C++ CLI](https://github.com/CleasbyCode/pdvrdt) can recover each other’s version 6.0 images.

**Save the KEY when concealment finishes.** The CLI prints it once to standard output and does not save a separate copy. You need both the image and the KEY to recover the file. Use a legacy release for images created with a numeric PIN before version 6.0.

[Download the demo PNG](https://raw.githubusercontent.com/CleasbyCode/pdvrdt-rs/main/demo_image/prdt_717994.png) and run `pdvrdt-rs recover prdt_717994.png`. At the prompt, enter `4KQr-Cusn-uM8d-8SjD-UJv6-565C`. This public KEY is for the demo only.

![Demo cover containing an embedded file](https://raw.githubusercontent.com/CleasbyCode/pdvrdt-rs/main/demo_image/prdt_717994.png)

You can also use the [web edition](https://cleasbycode.co.uk/pdvrdt/app/). Its upload limits may differ from the CLI limits below.

## How pdvrdt-rs conceals data

The CLI prepares the secret file as a zlib stream using flate2. It encrypts the filename and file contents with [libsodium secretstream](https://doc.libsodium.org/secret-key_cryptography/secretstream) (XChaCha20-Poly1305). Argon2id derives the 256-bit encryption key from a randomly generated 128-bit recovery KEY and a salt stored in the image.

| Mode | Where the encrypted data goes | When to use it |
| --- | --- | --- |
| Default | An extra IDAT chunk after the image’s compressed pixel data | Local storage or services that preserve the original PNG |
| `-m` | An iCCP colour profile | Mastodon, or X within the [compatibility thresholds](#compatible-platforms) |
| `-r` | RGB pixel samples | Reddit, or Mastodon within those thresholds |

[PNG defines IDAT as critical image data and iCCP as an ancillary colour profile](https://www.w3.org/TR/png-3/). Re-encoding can rebuild the IDAT stream and discard the extra bytes, even when the picture looks identical. Removing colour profiles can destroy an `-m` payload. The presence of a payload in either chunk can be detected, and its size gives information about the compressed file size.

### How the Reddit carrier works

The pixel carrier uses content-adaptive least significant bit (LSB) matching with [Hamming-code matrix embedding](https://www2.htw-dresden.de/~westfeld/publikationen/21370289.pdf). A 24-byte carrier header occupies the first 576 keyed RGB samples using 3× majority-voted repetition. After the header, each group of 15 RGB samples carries four payload bits: the encoder makes no change if the group already represents the target bits, and otherwise adjusts one sample by ±1, or two samples if their combined distortion cost is lower. Costs reflect local image activity, channel sensitivity and smoothness relative to the same channel of the eight surrounding pixels.

Argon2id and ChaCha20 derive the sample order, header/payload whitening keystreams and tie-break bits from the recovery KEY. The decoder rejects unsuitable images, such as those with transparent pixels or too few samples, before asking for a KEY. Once it checks a candidate carrier, an incorrect KEY and the absence of a matching carrier produce the same message.

Larger dimensions increase capacity. Image content affects PNG size and how visible the changes may be. Use [capsize](#checking-capacity-with-capsize) to measure the cover before embedding.

### Demonstrations

These recordings show earlier releases. Follow the [version 6.0 instructions](#usage) for the current KEY format. Videos showing a numeric PIN require a legacy release to reproduce.

- [Embed a text file with the legacy C++ CLI and share the PNG on X](https://github.com/user-attachments/assets/76732196-815b-45ac-b71d-6e1aca672e25)
- [Conceal and recover a text file in the web edition (v4.6)](https://github.com/user-attachments/assets/7b448218-fe6a-4c3a-8a02-c126dd4cd830)

## Requirements & Compilation (Linux)

Use Rust 1.88 or newer, Cargo, a C compiler and Make. The default locked build compiles and statically links libsodium through `libsodium-sys-stable`. The commands below install Rust with rustup.

```console
$ sudo apt update
$ sudo apt install build-essential curl git

$ curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
$ source "$HOME/.cargo/env"

$ git clone https://github.com/CleasbyCode/pdvrdt-rs.git
$ cd pdvrdt-rs

$ cargo build --release --locked

$ sudo install -m 0755 target/release/pdvrdt-rs /usr/local/bin/pdvrdt-rs
```

## Usage

```console
$ pdvrdt-rs

Usage: pdvrdt-rs conceal [-m|-r] <cover_image> <secret_file>
       pdvrdt-rs recover <cover_image>
       pdvrdt-rs capsize <cover_image>
       pdvrdt-rs --info
```

Run `pdvrdt-rs --info` for the built-in guide.

Use `conceal` to embed a file, `recover` to extract it and `capsize` to measure a Reddit cover without saving an image.

The CLI writes output in the current directory. Recovery uses the embedded filename if available and never overwrites an existing entry. If the name is taken, the CLI tries `_1`, `_2` and so on before the extension. In this example the original file is still present. Your output image name and KEY will differ.

```console
$ pdvrdt-rs conceal your_cover_image.png your_secret_file.doc

Cover image: your_cover_image.png (1.1MiB).
Data file:   your_secret_file.doc (18KiB).

Preparing cover image...
 ✓ 900x600, 8-bit RGB, color metadata kept, other metadata removed.
Compressing data file...
 ✓ 18KiB -> 2KiB (88% smaller).
Encrypting...
 ✓ XChaCha20-Poly1305, 256-bit key derived by Argon2id from the 128-bit recovery KEY.
Embedding...
 ✓ Final IDAT chunk (2KiB).
Writing output image...
 ✓ 1.1MiB.

Platform compatibility for output image:-

 ✓ Flickr
 ✓ ImgBB
 ✓ PostImage
 ✓ ImgPile
 ✓ X-Twitter

Saved "file-embedded" PNG image: prdt_151529.png (1183942 bytes).

Recovery KEY: [***Ad1u-LDhm-KKmU-opwq-FkZp-FCzc***]

Important: Keep your KEY safe, so that you can extract the hidden file.

Complete!

$ pdvrdt-rs recover prdt_151529.png

Image file: prdt_151529.png (1.1MiB).

Locating hidden data...
 ✓ Default mode, IDAT chunk (2KiB).

KEY: ****-****-****-****-****-****

Deriving key...
 ✓ Argon2id from the 128-bit recovery KEY.
Decrypting...
 ✓ XChaCha20-Poly1305, authenticated.
Decompressing...
 ✓ 2.2KiB -> 18.5KiB.
Writing output file...
 ✓ your_secret_file_1.doc (18.5KiB).

Complete! Please check your file.
```

## File requirements

Both inputs must be non-empty regular files. Image filenames must end in `.png` (case-insensitive), including during recovery. The general limit is **3 GiB per input file**. Concealment applies these additional limits.

| Mode | Maximum cover size | Maximum width and height | Maximum secret input | Maximum finished PNG |
| --- | ---: | ---: | ---: | ---: |
| Default | 4 MiB | 4096 × 4096 | 3 GiB | 2 GiB |
| Mastodon (`-m`) | 4 MiB | 4096 × 4096 | 3 GiB | 16 MiB |
| Reddit (`-r`) | 16 MiB | 8192 × 8192 | 20 MiB | 20 MiB |

A secret file can exceed the output limit if it compresses sufficiently and meets the input limit. Decoded/inflated cover scanlines are also capped at **272 MiB**, so `8192 × 8192` covers in Reddit mode are limited to 8-bit colour depths (16-bit truecolor covers require smaller dimensions). For the two chunk modes, the **finished PNG** includes the prepared cover, stored data, filename, encryption and authentication overhead, recovery metadata and PNG framing. In Reddit mode, the encrypted data must fit the [pixel carrier](#checking-capacity-with-capsize) and the re-encoded PNG must fit the output limit.

### Cover images

- Use a static PNG. The CLI rejects animated PNGs (APNG). Supported colour chunks must be unique and precede the palette and image data. A cover cannot declare both iCCP and sRGB.
- Default and Mastodon (`-m`) modes remove recognised stale payloads and may convert a suitable 8-bit RGB or RGBA cover (at most 256 colours) to indexed colour, favouring the smaller representation unless indexing makes the dimensions eligible for sharing on X.
- Default mode preserves supported colour metadata where compatible with the output encoding.
- Mastodon mode replaces iCCP or sRGB with an RGB profile containing the payload. It converts greyscale covers to RGB or RGBA (without palettizing them) and retains compatible colour metadata.
- Reddit mode requires fully opaque pixels. It writes a non-interlaced, metadata-free, 8-bit RGB PNG.

### Filenames and compression

- Input basenames must exclude ASCII control characters, DEL and the characters `/ \ : * ? " < > |` (`/` separates directory components).
- The embedded filename is the secret file’s basename. During `conceal`, it must be **at most 20 UTF-8 bytes**, including the extension (non-ASCII characters take 2–4 bytes each). It cannot be `.` or `..`, start with `.` or `-`, end with a space or `.`, or contain C1 controls, bidirectional formatting characters, zero-width/invisible spoofing characters, Unicode line/paragraph separators or Unicode Tag characters. During `recover`, names up to 255 bytes are accepted and unsafe Unicode code points are neutralized to `_` so older or foreign payloads remain recoverable.
- The CLI checks file headers for already-compressed formats such as ZIP, 7-Zip, RAR, gzip, MP4, MKV, MP3, JPEG and PNG. It wraps recognised formats in a level-0 zlib stream regardless of the extension. Precompressing a file lets you measure the archive size, but zlib framing and encryption still add bytes.

## Compatible Platforms

The report compares the finished PNG with the following **local thresholds**. The CLI uses binary units (1 MiB = 1,048,576 bytes). Services may publish different limits or change how they process uploads.

| Service | Mode | Maximum PNG size in the report | Additional checks |
| --- | --- | ---: | --- |
| [Flickr](https://www.flickrhelp.com/hc/en-us/articles/4404079649300-Flickr-upload-requirements) | Default | 200 MiB | None |
| [ImgBB](https://imgbb.com/) | Default | 32 MiB | None |
| [Postimages](https://postimages.org/faq) (`PostImage`) | Default | 32 MiB | None |
| ImgPile | Default | 8 MiB | None |
| X (Twitter) (`X-Twitter`) | Default or `-m` | 5 MiB | Each side must be 68–4096 pixels for indexed colour or 68–900 pixels for other encodings. In `-m`, iCCP data must fit in 10 KiB, excluding the 12-byte PNG chunk framing. |
| Mastodon | `-m` or `-r` | 16 MiB | Width × height ≤ 8,294,400 pixels |
| Reddit | `-r` | 20 MiB | Payload must fit the carrier |

The Mastodon check uses a total pixel count. Both 3840 × 2160 and 4000 × 2000 pass it. Larger images can still be created locally within the [file requirements](#file-requirements). Check the [instance’s media limits](https://docs.joinmastodon.org/entities/Instance/) before uploading.

**Verify a download before relying on a service.** Use the original PNG whenever possible. [Flickr may restrict access to originals](https://www.flickrhelp.com/hc/en-us/articles/4404079675156-Downloading-content-from-Flickr). Sign in before sharing on ImgPile. On Reddit or X, expand the image before saving and check that you received the full-resolution PNG. Resizing, lossy conversion or changes to RGB samples can break pixel recovery. Keep the original image and KEY separately.

## Checking capacity with capsize

Run `capsize` to validate the cover and measure its Reddit carrier capacity without saving an image. Example output is abbreviated.

```console
$ pdvrdt-rs capsize basic_img_large_dims.png

Cover image: basic_img_large_dims.png (5.3MiB).
Capacity check for conceal -r (Reddit) mode only.

Preparing cover image...
 ✓ 1600x1600, 8-bit RGB, metadata removed.
Measuring carrier capacity...
 ✓ 255980 bytes (250KiB), adaptive (1,15,4) matrix embedding.
Calculating payload limits...
 ✓ 255783 bytes (249.8KiB) conservative maximum, 254759 bytes (248.8KiB) recommended, for a 20-byte filename.
```

The first figure is the total encrypted capacity. For a single encryption frame, the filename and encryption and recovery metadata use 178–197 bytes. Larger payloads add framing overhead. The conservative maximum assumes a 20-byte filename and applies to the **prepared zlib stream** (deflated for compressible inputs, or level-0 stored for already-compressed inputs). Where possible, leave at least 1 KiB below that maximum. Only `conceal -r` checks both the actual payload fit and the final PNG size.

## Conceal mode platform options

Use `-m` for the dedicated Mastodon profile mode. Use `-r` for Reddit’s pixel carrier, which can also work on Mastodon within the [report thresholds](#compatible-platforms).

```console
$ pdvrdt-rs conceal -m my_image.png hidden.doc
$ pdvrdt-rs conceal -r my_image.png hidden.doc
```

## Recovery KEY format

Both implementations use the following version 6.0 format.

The recovery KEY consists of 16 cryptographically random bytes. The all-zero value is invalid.

1. **Body** — the 16 bytes read as one 128-bit big-endian integer, written in Base58 as exactly 22 digits, most significant first, padded on the left with `1` (*the zero digit*). The Bitcoin Base58 alphabet is `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`.
2. **Check** — append two characters using integer division and zero-based indexing.

   ```
   digest = BLAKE2b-256(ASCII("pdvrdt key check v1") || key_bytes)   (19-byte label, no NUL, unkeyed)
   value  = big_endian_u32(digest[0..4]) mod 3364
   check  = alphabet[value / 58] || alphabet[value mod 58]
   ```
3. **Display** — the 24 characters in six groups of four, joined with `-`.

When a KEY is entered, spaces, tabs and `-` are ignored and letters are case-sensitive. The checksum detects most typing mistakes. A valid checksum alone cannot confirm that the KEY belongs to an image. The numeric PINs of images made before 6.0 are not accepted.

| Key bytes (hex) | KEY |
| --- | --- |
| `00000000000000000000000000000001` | `1111-1111-1111-1111-1111-12BZ` |
| `000000000000000000000000000001bb` | `1111-1111-1111-1111-1111-8e11` (*check value 0*) |
| `00000000000000000000000000003b26` | `1111-1111-1111-1111-1115-W5zz` (*check value 3363*) |
| `000102030405060708090a0b0c0d0e0f` | `112d-rXXU-ifSr-RnXL-GbXg-8Eyf` |
| `80000000000000000000000000000000` | `GokL-Usho-3eiV-vNYN-d1wg-fywf` |
| `ffffffffffffffffffffffffffffffff` | `YcVf-xkQb-6JRz-qk5k-F2tN-Lvdj` |

**Encryption key.** Use libsodium `crypto_pwhash` with `ALG_ARGON2ID13`, opslimit 2, memlimit 64 MiB and a 32-byte output. The password is the 16 raw KEY bytes. The 16-byte random salt is stored in KDF3 metadata in the image. The CLI reports legacy KDF2 profiles as unsupported.

**Reddit carrier key** (`-r`, version 4). Derive `D` with the same Argon2id settings and raw KEY bytes, using the fixed ASCII salt `pdvrdtcarrier-v4`. Compute BLAKE2b-256 of ASCII `pdvrdt carrier v4` keyed with `D`. Neither string includes a terminating NUL.

For KEY bytes `000102030405060708090a0b0c0d0e0f`, the carrier key is `6eba642bddf8a83f77945ef0d588a818a6810090beb97729990957f6f97e91c8`. This key drives the ChaCha20 sample permutation and whitening in [`src/reddit_steg.rs`](src/reddit_steg.rs). The CLI cannot read PIN-based carrier versions 1–3.

## Security limitations

- **KEY handling.** Protect terminal scrollback, redirected output and automation logs. They can retain the KEY printed by `conceal`. Keep it separate from the image and use a private directory for recovery.
- **Detectability.** Encryption protects the payload contents. Observers may still detect embedded data, including changes to pixel statistics in Reddit mode.
- **Output storage.** The CLI finishes writing before publishing a filename. It prefers an unnamed temporary file. Deletion does not securely erase data, and open references can delay space reclamation. Consider encrypted storage, backups and snapshots when handling sensitive files.
- **Interrupted runs.** If `O_TMPFILE` or `/proc/self/fd` is unavailable, the CLI can stage output in an owner-only `.pdvrdt_tmp_NNNNNN` file in the current directory (requested mode `0600`). It publishes using a no-replace rename or hard link. If both fail, it creates no placeholder. The CLI attempts cleanup on errors, but interruptions or cleanup failures can leave a staging file containing recovered plaintext (during `recover`) or a partial/complete embedded PNG (during `conceal`). After the process exits, check for and remove any leftover staging file from that run.
- **Memory.** The CLI makes a best effort to clear sensitive buffers it owns. Copies may remain in memory. It requests `PR_SET_DUMPABLE 0` and a zero `RLIMIT_CORE` to restrict process inspection and core dumps, warning and continuing if either request fails. Privileged processes may still read memory. Fixed-size key material (the recovery KEY, derived keys and interactive KEY input) is placed in guard-paged, `mlock()`’d `sodium_malloc` memory when the system permits it, falling back to zeroized memory otherwise. Bulk plaintext, compression and KDF buffers are not locked, so consider encrypted swap or disabling swap.

## Release checks

Run these commands from the Rust repository root. The full suite needs Bash, Python 3.9 or newer, GNU binutils, `sha256sum`, `cmp`, `diff`, a built C++ CLI and its tests. The shared tests compile shims with a C compiler (`cc`) and a C++23 compiler (`g++` by default, configurable with `CXX`).

The defaults are `../src/pdvrdt` and `../src/tests`. For the GitHub repositories cloned side by side, build the C++ CLI first, then export both paths in the shell running the tests.

```bash
export PDVRDT_CPP_BIN="$(realpath ../pdvrdt/src/pdvrdt)"
export PDVRDT_CPP_TESTS="$(realpath ../pdvrdt/src/tests)"
bash src/tests/check_release.sh
```

The script builds the locked release, verifies ELF protections, runs native and shared tests, and checks cross-recovery and CLI parity. Save the log for the `Cargo.lock` hash, dependency versions, bundled libsodium version when available, executable hash and ELF shared-library names.

To check only PIE, GNU RELRO, immediate binding and the non-executable stack, run `bash src/tests/verify_release.sh target/release/pdvrdt-rs`.

## Tests

Run the native tests or a quick round trip independently of the C++ project.

```console
$ cargo test --release --locked
$ bash src/tests/run_smoke.sh
```

For individual cross-project checks, use the exported paths above. Set `PDVRDT_RS_BIN` to select an existing Rust executable, particularly if you use a custom Cargo target directory. The shared suite defaults to `target/release/pdvrdt-rs`.

| Command | Coverage |
| --- | --- |
| `bash src/tests/run_shared_regressions.sh` | Reuses C++ golden, round-trip, image, boundary, recovery-path, process-hardening, degraded-system and payload-privacy tests, then runs Rust terminal regressions with shared fixtures. |
| `bash src/scripts/interop_matrix.sh` | Generates its own fixtures and checks recovery in both directions plus capacity-report parity. |
| `bash src/scripts/parity_smoke.sh` | Compares shared `--info` content between the two CLIs. |

## Third-Party Software and Assets

This project uses or incorporates the following software and assets.

- [alkali](https://github.com/tom25519/alkali) — safe Rust bindings for libsodium.
  - License: MIT OR Apache-2.0

- [libsodium-sys-stable](https://github.com/jedisct1/libsodium-sys-stable) — libsodium FFI and build integration.
  - License: MIT OR Apache-2.0

- [libsodium](https://github.com/jedisct1/libsodium) — cryptographic random generation, Argon2id key derivation, BLAKE2b, ChaCha20 keystreams and XChaCha20-Poly1305 secret streams.
  - Bundled version: 1.0.22, compiled and statically linked by `libsodium-sys-stable`
  - License: [ISC License](https://github.com/jedisct1/libsodium/blob/master/LICENSE)
  - Copyright (c) 2013-2026 Frank Denis

- [png](https://github.com/image-rs/image-png) — PNG decoding and encoding.
  - License: MIT OR Apache-2.0

- [flate2](https://github.com/rust-lang/flate2-rs) — DEFLATE and zlib-format compression and decompression using its pure-Rust backend.
  - License: MIT OR Apache-2.0

- [crc32fast](https://github.com/srijs/rust-crc32fast) — CRC-32 calculation.
  - License: MIT OR Apache-2.0

- [zeroize](https://github.com/RustCrypto/utils/tree/master/zeroize) — secure clearing of sensitive values from memory.
  - License: MIT OR Apache-2.0

- [anyhow](https://github.com/dtolnay/anyhow) — application error handling.
  - License: MIT OR Apache-2.0

- [libc](https://github.com/rust-lang/libc) — Linux/POSIX system-call and terminal interfaces.
  - License: MIT OR Apache-2.0

- [Compact ICC Profiles](https://github.com/saucecontrol/Compact-ICC-Profiles) — the Mastodon ICC carrier template is derived from `sRGB-v2-nano.icc`.
  - License: [CC0 1.0 Universal](https://github.com/saucecontrol/Compact-ICC-Profiles/blob/master/license)
