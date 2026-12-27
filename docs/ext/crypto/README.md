# eu-crypto

Self-contained, thread-safe cryptography and hashing extension for **Threaded Euphoria**, powered by statically linked **[libsodium](https://libsodium.org) 1.0.23** (ISC License).

## Highlights

- **Single self-contained native library:** `lib/libeucrypto.so` (Linux) / `lib/eucrypto.dll` (Windows), exporting only `eucrypto_*` symbols (zero external runtime DLLs).
- **Thread-safe by construction:** race-free `sodium_init()` (`pthread_once` / `InitOnceExecuteOnce`) and thread-local `crypto_last_error()` (native Win32 TLS `TlsAlloc`/`DllMain` on Windows — zero `libwinpthread-1.dll`).
- **Zero raw pointers in the public API:** keys, salts, digests, ciphertexts, and signatures are plain Euphoria byte sequences (`0..255`).
- **UTF-8 safe everywhere:** file hashers use `_wfopen` on Windows, and Argon2id routines pass `(pw, pw_len)` explicitly to preserve embedded `\0` bytes.

## Quick Start

```euphoria
include ext/crypto/crypto.e

sequence key  = crypto_aead_keygen()
sequence blob = crypto_encrypt(key, "hello threaded euphoria", "header-v1")
object   pt   = crypto_decrypt(key, blob, "header-v1")

sequence digest = crypto_sha256_hex("hello")
sequence pw_h   = crypto_password_hash("correct horse battery staple")
integer  ok     = crypto_password_verify(pw_h, "correct horse battery staple")
```

## Primitives & Sizes

| Category | Algorithm | Key / Output Size | Functions |
| :--- | :--- | :--- | :--- |
| **CSPRNG** | `libsodium` OS CSPRNG | Variable / 16 B salt | `crypto_random_bytes`, `crypto_random_hex`, `crypto_random_base64url`, `crypto_salt` |
| **Password Hash** | Argon2id13 | Encoded ASCII (`<= 128 B`) | `crypto_password_hash`, `crypto_password_verify`, `crypto_password_needs_rehash` |
| **KDF** | Argon2id13 | 16 B salt, `>= 16 B` key | `crypto_derive_key` |
| **Hashing** | SHA-256 / SHA-512 | 32 B / 64 B | `crypto_sha256*`, `crypto_sha512*` (mem + 64 KB file stream) |
| **Hashing (fast/keyed)** | BLAKE2b | `16..64 B` (key `0..64 B`) | `crypto_blake2b*` (mem + 64 KB file stream) |
| **MAC** | HMAC-SHA256 / HMAC-SHA512 | Arbitrary key; 32 B / 64 B | `crypto_hmac_sha256*`, `crypto_hmac_sha512*` (multipart) |
| **Compare** | Constant-time (`sodium_memcmp`) | Equal-length inputs | `crypto_equals` |
| **AEAD** | XChaCha20-Poly1305 IETF | 32 B key, 24 B nonce, 16 B tag | `crypto_aead_keygen`, `crypto_encrypt`, `crypto_decrypt` |
| **Signatures** | Ed25519 (detached) | 32 B pk, 64 B sk, 64 B sig | `crypto_sign_keypair`, `crypto_sign`, `crypto_verify` |
| **Encodings** | Hex / Base64 / Base64URL | Standard / RFC 4648 §5 | `crypto_hex_*`, `crypto_base64_*`, `crypto_base64url_*` |

## Return Value & Error Conventions

| Return Type | Success | Failure / Mismatch |
| :--- | :--- | :--- |
| Byte sequence (`crypto_random_bytes`, `crypto_salt`, `crypto_derive_key`, `crypto_sha256`, `crypto_encrypt`, `crypto_decrypt`, `crypto_*_decode`, etc.) | `sequence` (may be `{}` for empty valid data) | `-1` (`atom`) — check `crypto_last_error()` |
| Hex / Base64 / Base64URL / Argon2id string (`crypto_*_hex`, `crypto_*_file`, `crypto_password_hash`, `crypto_*_encode`) | Non-empty `sequence` (`""` for empty input on encoders) | `""` — check `crypto_last_error()` |
| Verification / comparison (`crypto_password_verify`, `crypto_verify`, `crypto_equals`) | `1` (valid / equal) | `0` (mismatch / invalid signature) or `-1` (invalid args) |
| Rehash check (`crypto_password_needs_rehash`) | `0` (up to date) or `1` (upgrade recommended) | `-1` (malformed hash or invalid level) |

Always inspect `atom(res)` when distinguishing an error (`-1`) from a valid empty byte sequence (`{}`).

## API Layers

- **Public API (`include/ext/crypto/crypto.e`, `namespace crypto`):** clean high-level Euphoria functions using plain byte sequences — zero raw C structs or pointers.
- **Low-Level Loader (`include/ext/crypto/loader.e`, `namespace eucrypto_loader`):** zero-config native library loader (`<eu_root>/lib/`, `$EUDIR/lib/`, `./lib/`, OS fallback), `dlerror()` diagnostics, `c_sym()`, and raw `C_EUCRYPTO_*` bindings.

## Building from Source

```bash
cmake -S c_src -B build/linux-x64 -DCMAKE_BUILD_TYPE=Release
cmake --build build/linux-x64 -j2
ctest --test-dir build/linux-x64 --output-on-failure
```

Offline builds can reuse an unpacked/installed `libsodium` prefix via `-DEUCRYPTO_SODIUM_DIR=/path/to/prefix`. See [scripts/build_libsodium.sh](../../../scripts/build_libsodium.sh) for cross-compile targets.

## Documentation

- [API Reference](./API.md) — Generated from `--**` docstrings in `include/ext/crypto/*.e`
- [Security & Threading Guide](./THREADING.md) — Thread-safety contract, `std/thread.e` patterns, and memory hygiene notes
- [Progressive Demos](../../../demo/ext/crypto/README.md) — Runnable step-by-step examples
