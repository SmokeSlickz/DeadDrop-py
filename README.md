```text
 ____                 _ ____                  
|  _ \  ___  __ _  __| |  _ \ _ __ ___  _ __  
| | | |/ _ \/ _` |/ _` | | | | '__/ _ \| '_ \ 
| |_| |  __/ (_| | (_| | |_| | | | (_) | |_) |
|____/ \___|\__,_|\__,_|____/|_|  \___/| .__/ 
                                       |_|    
```

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![CLI](https://img.shields.io/badge/CLI-Typer-009688?style=flat)](#cli-commands-and-flags)
[![Carriers](https://img.shields.io/badge/carriers-5-4457E8?style=flat)](#carrier-formats-and-trade-offs)
[![AEAD](https://img.shields.io/badge/AEAD-ChaCha20--Poly1305%20%7C%20AES--256--GCM-8B5CF6?style=flat)](#envelope-security-and-framing)
[![License: AGPLv3](https://img.shields.io/badge/License-AGPL_v3-purple.svg)](https://www.gnu.org/licenses/agpl-3.0)

> A Python CLI for multi-carrier steganography backed by an authenticated, optionally compressed and encrypted payload envelope. Embed a text message or binary file inside PNG images, 16-bit PCM WAV audio, UTF-8 text, PDF attachments, or QR codes, then extract it with `reveal`—with automatic carrier detection and JSON output support for scripting.

## Why steganography alongside encryption

Encryption protects confidentiality, while steganography focuses on concealment. Encrypted traffic or files can still stand out as high-entropy or structured blobs, whereas embedding an envelope inside an ordinary carrier lets the payload travel inside a familiar format such as a PNG image, WAV clip, text document, PDF, or QR code.

In practice, steganographic techniques have appeared both in red-team/adversarial research (such as pixel or alpha-channel embedding in image files and loader staging) and in defensive/forensic work where analysts inspect file structure, statistical LSB distributions, or hidden characters. **DeadDrop** pairs authenticated encryption with multi-carrier embedding so you can experiment with payload framing, capacity constraints, and format fragility firsthand.

## What DeadDrop includes

**Authenticated, optionally encrypted envelope (`deaddrop.payload`)**
- **Key derivation:** Argon2id via `argon2-cffi`, supporting both `KDF_DEFAULT` and a heavier `--high-strength` (`KDF_HIGH`) profile.
- **AEAD ciphers:** `ChaCha20-Poly1305` by default, or `AES-256-GCM` via `--cipher aes256gcm`, with header/metadata authentication and `cryptography` AEAD verification so corrupted or wrong-key payloads fail cleanly rather than returning silent garbage.
- **Compression & integrity:** Optional raw DEFLATE compression (`--compress`) prior to encryption/embedding, paired with integrity validation (`CRC32` / envelope checks).
- **Flexible passphrase input:** Supply passphrases via `-k` / `--passphrase`, the `DEADDROP_PASSPHRASE` environment variable, or an interactive prompt when `--encrypt` is used or when `reveal` encounters an encrypted payload.

**Five carrier formats (`deaddrop.engine`)**
- **`image`:** Embeds bits into the least significant bit (LSB) of RGB pixel channels while preserving alpha, writing lossless PNG output; rejects unsupported modes such as `"P"` and `"I"` and enforces capacity limits.
- **`audio`:** Embeds bits into the LSB of 16-bit PCM samples in WAV files (`soundfile` + `numpy`).
- **`text`:** Encodes payload bits using invisible Unicode zero-width characters (`U+200B` and `U+2060`) appended to UTF-8 text.
- **`pdf`:** Attaches `deaddrop.bin` inside a PDF document using `pypdf`.
- **`qr`:** Generates a high-error-correction (`H`) QR code PNG (`segno`) for compact payloads (up to 52 envelope bytes).

**Typer CLI (`deaddrop.cli`)**
- Commands for `hide`, `reveal` (with automatic carrier detection when `-f` is omitted and `-o` / `--output` file export), `capacity`, and `formats`.
- Machine-readable `--json` output on both `capacity` and `formats`.
- File-based secret input via `--secret-file` alongside inline text via `-m` / `--message`.

## Quick Start

Install in editable mode from the repository root:

```bash
pip install -e .
```

Install development and test dependencies (`pytest`):

```bash
pip install -e ".[dev]"
```

Basic workflow:

```bash
deaddrop formats --json
deaddrop capacity -i cover.png -f image --json
deaddrop hide -i cover.png -o secret.png -f image -m "meet at 06:00" --encrypt --compress --cipher aes256gcm -k "my-passphrase"
deaddrop reveal secret.png -k "my-passphrase"
```

## CLI Commands and Flags

### `deaddrop hide`
Embeds a string (`-m`) or file (`--secret-file`) into a cover carrier.

| Option | Description |
|---|---|
| `-i`, `--input` | Path to the cover file (required) |
| `-o`, `--output` | Path for the output stego file (required) |
| `-f`, `--format` | Target carrier: `image`, `audio`, `text`, `pdf`, or `qr` (required) |
| `-m`, `--message` | Plaintext secret string |
| `--secret-file` | Path to a file containing raw bytes or text to hide |
| `--encrypt` | Encrypt the envelope with a passphrase-derived key |
| `-k`, `--passphrase` | Passphrase (falls back to `DEADDROP_PASSPHRASE` or prompt) |
| `--compress` | Compress payload data before packaging/encryption |
| `--cipher` | AEAD cipher: `chacha20` (default) or `aes256gcm` |
| `--high-strength` | Use the high-memory `KDF_HIGH` Argon2id profile |

### `deaddrop reveal`
Extracts and decodes a hidden payload, auto-detecting the carrier format when `-f` is not provided.

```bash
deaddrop reveal secret.png -k "my-passphrase"
deaddrop reveal stego.png -k "file-passphrase" -o recovered.bin
```

### `deaddrop capacity`
Returns the maximum envelope byte capacity for a given cover file and format.

```bash
deaddrop capacity -i cover.png -f image
deaddrop capacity -i cover.png -f image --json
```

### `deaddrop formats`
Lists supported carrier formats.

```bash
deaddrop formats
deaddrop formats --json
```

## Carrier Formats and Trade-Offs

| Carrier | Embedding Method | Capacity Formula / Limit | Practical Trade-Offs |
|---|---|---|---|
| `image` | 1-bit LSB across RGB channels (PNG output) | `(width * height * 3) // 8 - 4` bytes | Lossless only; re-encoding as JPEG or resizing scrambles LSBs. Rejects modes like `P` and `I`. |
| `audio` | 1-bit LSB on 16-bit PCM WAV samples | `samples // 8 - 4` bytes | Lossless PCM WAV only; lossy audio compression or resampling destroys embedded bits. |
| `text` | Appends zero-width `U+200B` and `U+2060` characters to UTF-8 text | High bit capacity | Visually unchanged when rendered, but detectable by Unicode inspection and removable by text sanitizers. |
| `pdf` | Embeds `deaddrop.bin` attachment via `pypdf` | Large payload support | Preserves binary payloads cleanly, though PDF re-saving, linearization, or stripping tools may remove attachments. |
| `qr` | Encodes envelope into an error-corrected QR PNG (`segno`) | Compact (up to 52 envelope bytes) | Encrypted + compressed envelopes add framing/tag overhead that can exceed 52 bytes on short inputs; encode-focused carrier. |

## Envelope Security and Framing

Every payload passes through `deaddrop/payload.py` before reaching a carrier:

1. **Optional compression:** Raw bytes can be compressed with DEFLATE (`--compress`) to shrink text or repetitive binary payloads before encryption.
2. **Key derivation:** When `--encrypt` or a passphrase is supplied, Argon2id derives the symmetric key from the passphrase and per-envelope salt, using `KDF_DEFAULT` or `KDF_HIGH` (`--high-strength`).
3. **Authenticated encryption:** `ChaCha20-Poly1305` or `AES-256-GCM` encrypts the payload and authenticates associated header data with a unique nonce and authentication tag.
4. **Integrity check:** Envelope framing includes version/flag/cipher metadata and a CRC32 check so corrupted or truncated data is rejected cleanly.

## Honest Limitations

- **Lossy transformations break LSB carriers:** Converting a stego PNG to JPEG or re-encoding a stego WAV to MP3 alters sample/pixel values and strips LSB payloads.
- **QR size ceiling:** Because the `qr` carrier caps envelope size at 52 bytes, encrypted envelopes—which include salt, nonce, header, and AEAD tag overhead—only fit when the total envelope stays within that limit.
- **Zero-width characters are not stealth against inspection:** `U+200B` and `U+2060` are invisible to human readers, not to byte/code-point scanners or strict text filters.
- **Image mode support is explicit:** Unsupported PIL modes (`P`, `I`, etc.) are rejected cleanly rather than silently corrupted.

## Project Layout

```text
DeadDrop-py/
├── deaddrop/
│   ├── __init__.py
│   ├── cli.py          # Typer CLI commands and --json output
│   ├── config.py       # Formats, cipher IDs, and Argon2id KDF profiles
│   ├── engine.py       # Carrier capacity, hide, auto-detect, and reveal
│   └── payload.py      # Envelope packing, compression, Argon2id, and AEAD
├── tests/
│   └── test_deaddrop.py
├── .gitignore
├── pyproject.toml
└── README.md
```

## Running Tests

Run the test suite with `pytest`:

```bash
python -m pytest -v
```

Current tests cover both AEAD ciphers (`ChaCha20-Poly1305` and `AES-256-GCM`), compression, tampering and wrong/missing passphrases, `--high-strength` KDF header parameters, round-trips and auto-detection across carriers, capacity limits, PNG -> JPEG lossy stripping, unsupported `"P"`/`"I"` image modes, `--secret-file` and `reveal -o` file workflows, and `--json` CLI output.

## License

This project is licensed under [AGPL-3.0-or-later](LICENSE).
