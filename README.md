# eu-crypto

Self-contained, thread-safe cryptography and hashing extension for **Threaded Euphoria** (statically linked **`libsodium`**, ISC license).

> **Status:** Workspace initialized — ready for Phase 1 implementation (`~/eu-ecosystem/prompts/09_eu_crypto.md`).

## Highlights (Planned v1)

- Single self-contained native library (`lib/libeucrypto.so` / `lib/eucrypto.dll`) exporting only `eucrypto_*` symbols
- Race-free `sodium_init()` (`pthread_once` / `InitOnceExecuteOnce`) and thread-local `eucrypto_last_error()` (Win32 `TlsAlloc`/`DllMain` on Windows)
- **CSPRNG:** `crypto_random_bytes`, `crypto_random_hex`, `crypto_random_base64url`, `crypto_salt` (16 bytes)
- **Password Hashing & KDF:** Argon2id (`CRYPTO_PW_INTERACTIVE`, `CRYPTO_PW_MODERATE`, `CRYPTO_PW_SENSITIVE`) with verify, `needs_rehash`, and `crypto_derive_key`
- **Hashing & Streaming:** SHA-256, SHA-512, BLAKE2b (in-memory & 64 KB C streaming file hash returning hex, optional BLAKE2b key)
- **MAC & Constant-Time Compare:** HMAC-SHA256, HMAC-SHA512 (arbitrary-length keys via multipart API), `crypto_equals`
- **AEAD:** XChaCha20-Poly1305 (`crypto_aead_keygen`, `crypto_encrypt`, `crypto_decrypt` with automatic 24-byte nonce)
- **Digital Signatures:** Ed25519 detached signatures (`crypto_sign_keypair`, `crypto_sign`, `crypto_verify`)
- **Encodings:** Hex, Base64 (`ORIGINAL`), Base64URL (`URLSAFE_NO_PADDING`)

## Quick Start

```euphoria
include ext/crypto/crypto.e

sequence key  = crypto_aead_keygen()
sequence blob = crypto_encrypt(key, "hello threaded euphoria")
object   pt   = crypto_decrypt(key, blob)
```

## Documentation

- [Overview & API Layers](docs/ext/crypto/README.md)
- [API Reference](docs/ext/crypto/API.md)
- [Security & Threading Guide](docs/ext/crypto/THREADING.md)
- [Demos](demo/ext/crypto/README.md)

## License

MIT — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
