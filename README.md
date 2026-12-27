# eu-crypto

Self-contained, thread-safe cryptography and hashing extension for **Threaded Euphoria**, built on statically linked **[libsodium](https://libsodium.org) 1.0.23** (ISC License).

## Highlights

- **Single self-contained native library:** `lib/libeucrypto.so` (Linux, `GLIBC <= 2.36`) / `lib/eucrypto.dll` (Windows, zero `libgcc`/`libwinpthread`/`libssp` dependencies), exporting **only `eucrypto_*`** symbols.
- **Thread-safe by construction:** race-free `sodium_init()` (`pthread_once` / `InitOnceExecuteOnce`) and isolated thread-local errors (`_Thread_local` on POSIX, native Win32 `TlsAlloc`/`DllMain` on Windows).
- **CSPRNG & Salts:** `crypto_random_bytes`, `crypto_random_hex`, `crypto_random_base64url`, `crypto_salt`
- **Argon2id (Passwords & KDF):** `crypto_password_hash`, `crypto_password_verify`, `crypto_password_needs_rehash`, `crypto_derive_key` (embedded `\0` byte safe)
- **Hashing & 64 KB Streaming:** SHA-256, SHA-512, BLAKE2b (`16..64` bytes, optional key) in memory and via streaming file hashers (UTF-8 paths via `_wfopen` on Windows)
- **MAC & Constant-Time Compare:** multipart HMAC-SHA256 / HMAC-SHA512 (arbitrary key lengths), `crypto_equals`
- **AEAD:** XChaCha20-Poly1305 IETF (`crypto_aead_keygen`, `crypto_encrypt`, `crypto_decrypt` with automatic 24-byte random nonces)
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

## Running Demos & Tests

From the repository root (with `lib/libeucrypto.so` or `lib/eucrypto.dll` present; `eu.cfg` adds `-i include`):

```bash
eui demo/ext/crypto/01_hashing_and_files.ex
eui demo/ext/crypto/02_passwords_and_tokens.ex
eui demo/ext/crypto/03_aead_and_signing.ex
eui demo/ext/crypto/04_threaded_stress.ex

eutest tests/t_crypto_core.e tests/t_crypto_aead_sign.e tests/t_crypto_threaded.e
```

## Building from Source

```bash
cmake -S c_src -B c_src/build-linux-x64 -DCMAKE_BUILD_TYPE=Release
cmake --build c_src/build-linux-x64 -j2
ctest --test-dir c_src/build-linux-x64 --output-on-failure
cp -L c_src/build-linux-x64/libeucrypto.so lib/libeucrypto.so
```

For offline builds, pass `-DEUCRYPTO_SODIUM_DIR=/path/to/libsodium-prefix`. Optional sanitizers: `-DEUCRYPTO_ENABLE_ASAN=ON` or `-DEUCRYPTO_ENABLE_TSAN=ON`.

## Supported Targets

`linux-x64`, `linux-x86`, `linux-arm64`, `linux-arm`, `windows-x64`, `windows-x86`.

## Documentation

- [Overview & Primitive Guide](docs/ext/crypto/README.md)
- [API Reference](docs/ext/crypto/API.md)
- [Security & Threading Guide](docs/ext/crypto/THREADING.md)
- [Progressive Demos](demo/ext/crypto/README.md)

## License

MIT — see [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
