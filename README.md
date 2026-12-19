# fl2png

**fl2png** is a modern C++20 command-line tool for embedding arbitrary files (HTML, TXT, PDF, ZIP, source code, binaries, etc.) inside PNG images while keeping every output image a 100% valid, viewable PNG.

Embedded files are stored in custom PNG ancillary chunks with SHA-256 integrity verification, optional zlib compression, and optional authenticated encryption (AES-256-GCM with PBKDF2-HMAC-SHA256).

---

## Features

- **Lossless PNG preservation**: Original image pixels and standard chunks are preserved verbatim without re-encoding.
- **Byte-for-byte integrity**: SHA-256 checksums verify extracted payloads in constant time.
- **Optional compression**: Compress payloads before embedding using `zlib` (`-c` / `--compress`).
- **Authenticated encryption**: Optional password protection using **AES-256-GCM** with **PBKDF2-HMAC-SHA256** (600,000 iterations) and authenticated header metadata (AAD).
- **Large file support**: Automatically splits large payloads across 1 MiB PNG chunks with progress reporting on interactive terminals.
- **Strict validation & safety**:
  - Full PNG chunk & CRC-32 validation plus `libpng` decode verification.
  - Safe atomic writes via temporary files (never silently corrupts the original PNG).
  - Path traversal prevention on embedded/extracted filenames.
  - Non-executable (`0644`) permissions on extracted files.
  - Overwrite protection unless `--force` is explicitly provided.

---

## Dependencies

- C++20 compiler (GCC 12+ or Clang 15+)
- CMake 3.20+
- `libpng`
- `zlib`
- `OpenSSL` (3.x / 4.x)
- `GoogleTest` (optional, for building and running tests)

### Arch Linux

```bash
sudo pacman -S base-devel cmake libpng zlib openssl gtest
```

### Debian / Ubuntu

```bash
sudo apt update
sudo apt install build-essential cmake libpng-dev zlib1g-dev libssl-dev libgtest-dev
```

### Fedora

```bash
sudo dnf install gcc-c++ cmake libpng-devel zlib-devel openssl-devel gtest-devel
```

---

## Building & Installing

### Using Make (recommended)

```bash
make
make test
sudo make install
```

Custom prefix or staged packaging (`DESTDIR`):

```bash
make PREFIX=/usr
sudo make install PREFIX=/usr
make install DESTDIR=/tmp/pkg PREFIX=/usr
sudo make uninstall
```

### Using CMake Directly

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure
sudo cmake --install build
```

To build without tests:

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release -DFL2PNG_BUILD_TESTS=OFF
cmake --build build -j$(nproc)
```

---

## CLI Usage

```text
fl2png hide <file> <image.png> [options]
fl2png extract <image.png> [options]
fl2png info <image.png>
fl2png verify <image.png> [--password <pass>]
```

### Options

| Option | Description |
|--------|-------------|
| `-o, --output <path>` | Output file path (or destination directory for `extract`) |
| `-f, --force` | Overwrite an existing output file or replace existing embedded data |
| `-c, --compress` | Compress embedded data with `zlib` |
| `--password <pass>` | Encrypt/decrypt embedded data using AES-256-GCM |
| `-v, --version` | Print application version |
| `-h, --help` | Print help message |

### Examples

#### Embed a file into a PNG

```bash
fl2png hide index.html photo.png
```

```text
fl2png v1.0.0

[OK] PNG loaded (1920x1080, RGB)
[OK] Integrity checksum generated (SHA-256: 5bbad275a0a1241e...)
[OK] File embedded (2 chunks)

Output:        photo.png
Filename:      index.html
Original size: 42 B
PNG size:      148.21 KiB (151767 B)
```

#### Embed with compression, encryption, and separate output file

```bash
fl2png hide secret.pdf cover.png -o carrier.png -c --password "my-strong-passphrase"
```

#### Inspect embedded metadata

```bash
fl2png info carrier.png
```

#### Verify PNG & payload integrity

```bash
fl2png verify carrier.png --password "my-strong-passphrase"
```

#### Extract the embedded file

```bash
# Extract using the original filename into the current directory
fl2png extract carrier.png --password "my-strong-passphrase"

# Extract to a specific directory or file path
fl2png extract carrier.png -o ./recovered/ --password "my-strong-passphrase"
```

### Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Success |
| `1` | General / I/O error |
| `2` | Invalid CLI arguments / usage error |
| `3` | Invalid or corrupted PNG |
| `4` | No embedded payload found |
| `5` | Integrity / checksum verification failed |
| `6` | Authentication / decryption failed (wrong password or tampered data) |
| `7` | Output file or embedded payload already exists (use `--force`) |
| `8` | Security violation (path traversal, size limit exceeded, decompression bomb) |

---

## Technical Format Specification

### PNG Chunk Type: `flTp`

Per the PNG specification (**ISO/IEC 15948, Section 5.3**), all four bytes of a PNG chunk type must be ASCII letters (`A-Z` or `a-z`)—digits such as `'2'` are rejected by `libpng` and standard PNG decoders. To guarantee 100% PNG validity across all viewers and browsers while preserving the `fl2p` identity, **fl2png** uses:

- **PNG chunk type**: `flTp`
  - `f` (lowercase): **ancillary** — decoders that do not recognize it safely ignore it.
  - `l` (lowercase): **private** — not part of the public PNG chunk registry.
  - `T` (uppercase): **reserved bit = 0** — required by PNG 1.2 / ISO/IEC 15948.
  - `p` (lowercase): **safe-to-copy** — independent of image pixel data.
- **Container magic signature**: `FL2P` (`0x46 0x4C 0x32 0x50`) at byte 0 of every `flTp` chunk.

All `flTp` chunks are placed immediately before `IEND` and protected by standard PNG CRC-32 checksums. Multi-byte integers are stored in **big-endian** (network byte order).

### Header Chunk (`chunk_index = 0`)

| Offset | Field | Size | Description |
|--------|-------|------|-------------|
| 0 | `magic` | 4 B | `"FL2P"` |
| 4 | `version` | 2 B | Format version (`1`) |
| 6 | `flags` | 2 B | Bit 0: `COMPRESSED` (`0x01`), Bit 1: `ENCRYPTED` (`0x02`) |
| 8 | `chunk_index` | 4 B | `0` |
| 12 | `total_chunks` | 4 B | Total `flTp` chunks (`>= 1`) |
| 16 | `original_size` | 8 B | Original uncompressed file size in bytes |
| 24 | `payload_size` | 8 B | Total stored payload bytes across data chunks `1..N-1` |
| 32 | `sha256` | 32 B | SHA-256 digest of the original unencrypted, uncompressed file |
| 64 | `filename_len` | 2 B | UTF-8 filename length (`1..255`) |
| 66 | `filename` | `filename_len` B | Sanitized basename (no path separators or control chars) |
| *opt* | `salt` | 16 B | Random PBKDF2 salt (present iff `ENCRYPTED` flag is set) |
| *opt* | `iv` | 12 B | Random AES-256-GCM nonce (present iff `ENCRYPTED` flag is set) |
| *opt* | `tag` | 16 B | AES-256-GCM authentication tag (present iff `ENCRYPTED` flag is set) |

### Data Chunks (`chunk_index = 1 .. total_chunks - 1`)

| Offset | Field | Size | Description |
|--------|-------|------|-------------|
| 0 | `magic` | 4 B | `"FL2P"` |
| 4 | `version` | 2 B | Must match header (`1`) |
| 6 | `flags` | 2 B | Must match header |
| 8 | `chunk_index` | 4 B | 1-based sequential index (`1 .. total_chunks - 1`) |
| 12 | `total_chunks` | 4 B | Must match header |
| 16 | `data` | up to 1 MiB | Slice of stored payload |

When encryption is enabled, the header fields (`magic`, `version`, `flags`, `original_size`, `payload_size`, `sha256`, `filename_len`, `filename`) are bound to the AES-256-GCM tag as Additional Authenticated Data (AAD), detecting any metadata tampering.

---

## Limitations & Security Notes

- **Re-encoding strips ancillary chunks**: Image hosting services, chat apps, or editors that re-encode or strip metadata from PNGs will remove `flTp` chunks. Transfer files as original documents/attachments when preserving embedded payloads.
- **Not covert against forensic inspection**: Ancillary chunks are visibly present in raw PNG chunk inspection tools (`pngcheck`, hex editors). Use `--password` when confidentiality is required.
- **CLI password visibility**: Passing `--password` on the command line may expose the password in shell history or process lists (`ps`). Avoid using sensitive passwords on shared multi-user systems.
- **Payload size limit**: For memory safety, `fl2png` enforces a 512 MiB maximum embedded payload size and bounds decompression output to the declared `original_size` to defend against decompression bombs.

---

## License

Licensed under the [MIT License](LICENSE).
