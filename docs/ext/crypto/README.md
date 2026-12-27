# eu-crypto

Self-contained, thread-safe cryptography and hashing extension for **Threaded Euphoria**, powered by statically linked **[libsodium](https://libsodium.org)** (ISC License).

## Highlights

- **Single self-contained native library:** `lib/libeucrypto.so` (Linux) / `lib/eucrypto.dll` (Windows), exporting only `eucrypto_*` symbols (zero external runtime DLLs).
- **Thread-safe by construction:** race-free `sodium_init()` (`pthread_once` / `InitOnceExecuteOnce`) and thread-local `crypto_last_error()` (native Win32 TLS `TlsAlloc`/`DllMain` on Windows — zero `libwinpthread-1.dll`).
- **Modern primitives:**
  - **CSPRNG:** `crypto_random_bytes`, `crypto_random_hex`, `crypto_random_base64url`, `crypto_salt`
  - **Argon2id (passwords & KDF):** `crypto_password_hash`, `crypto_password_verify`, `crypto_password_needs_rehash`, `crypto_derive_key`
  - **Hashing & 64 KB file streaming:** SHA-256, SHA-512, BLAKE2b (optional key, `16..64` bytes), UTF-8 paths on Windows (`_wfopen`)
  - **MAC & constant-time compare:** multipart HMAC-SHA256 / HMAC-SHA512 (arbitrary key length), `crypto_equals`
  - **AEAD:** XChaCha20-Poly1305 (`crypto_aead_keygen`, `crypto_encrypt`, `crypto_decrypt` with random 24-byte nonces)
  - **Signatures:** Ed25519 detached (`crypto_sign_keypair`, `crypto_sign`, `crypto_verify`)
  - **Encodings:** Hex, Base64 (`ORIGINAL` with `=`), Base64URL (`URLSAFE_NO_PADDING`, RFC 4648 §5)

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

## API Layers

- **Public API (`include/ext/crypto/crypto.e`, `namespace crypto`):** clean high-level Euphoria functions using plain byte sequences — zero raw C structs or pointers.
- **Low-Level Loader (`include/ext/crypto/loader.e`, `namespace eucrypto_loader`):** zero-config native library loader (`<eu_root>/lib/`, `$EUDIR/lib/`, `./lib/`, OS fallback) and raw `C_EUCRYPTO_*` bindings.

## Documentation

- [API Reference](./API.md) — Generated from `--**` docstrings in `include/ext/crypto/*.e`
- [Security & Threading Guide](./THREADING.md) — Thread-safety contract, `std/thread.e` patterns, and memory hygiene notes
- [Demos](../../../demo/ext/crypto/README.md) — Progressive runnable examples
