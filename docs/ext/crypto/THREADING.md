# eu-crypto — Security & Threading Guide

## Thread-Safety Contract

All public functions in `include/ext/crypto/crypto.e` (`namespace crypto`) are **stateless and safe to call concurrently** from any number of OS threads created via `std/thread.e`:

- **Initialization:** `libsodium` is initialized lazily exactly once via `pthread_once` (POSIX) or `InitOnceExecuteOnce` (Windows). Concurrent first calls from multiple worker threads are race-free.
- **Error reporting:** `crypto_last_error()` reads a thread-local buffer (`_Thread_local` on POSIX; native Win32 `TlsAlloc`/`TlsGetValue`/`TlsSetValue` with cleanup in `DllMain(DLL_THREAD_DETACH)` on Windows). Each call clears the calling thread's previous error before executing.
- **No mutable global library state:** `eu-crypto` never calls `SetDllDirectoryW` and exposes no mutable C handles or context objects across threads.
- **Values are plain Euphoria sequences:** keys, salts, digests, ciphertexts, and signatures are ordinary byte sequences (`0..255`), so they can be freely passed through `chan_send()`, `thread_create()`, `pool_map()`, and `shared_freeze()`.

## Recommended Patterns with `std/thread.e`

```euphoria
include std/thread.e
include ext/crypto/crypto.e

function hash_worker(object item)
    return {item, crypto_sha256_hex(item)}
end function

sequence pool = pool_create(4)
sequence items = {"alpha", "beta", "gamma", "delta"}
sequence results = pool_map(pool, routine_id("hash_worker"), items)
pool_shutdown(pool)
```

For password hashing (`crypto_password_hash` / `crypto_password_verify`), offload work to a bounded `pool_create()` so Argon2id memory usage stays predictable (especially at `CRYPTO_PW_MODERATE` = 256 MiB or `CRYPTO_PW_SENSITIVE` = 1 GiB per concurrent call).

## Security & Memory Notes

1. **Zeroing C buffers vs Euphoria sequences:**
   - Inside `libeucrypto.so` / `eucrypto.dll`, temporary scratch buffers for password hashes, HMAC/BLAKE2b states, nonces, and failed AEAD outputs are wiped with `sodium_memzero()` before returning.
   - The Euphoria FFI wrapper in `crypto.e` also zeroes temporary C heap allocations holding keys, passwords, and salts before calling `free()`.
   - **Important limitation:** Euphoria `sequence` values live on the VM heap as immutable, reference-counted objects. Neither `eu-crypto` nor the VM can guarantee physical erasure of old sequence copies in RAM once they have been constructed in Euphoria code.
2. **Embedded NUL bytes in passwords:**
   - Always handled safely: `crypto_password_hash()`, `crypto_password_verify()`, and `crypto_derive_key()` pass `(pw, pw_len)` explicitly to `libsodium`.
3. **Argon2id memory limits:**
   - `CRYPTO_PW_INTERACTIVE` (~64 MiB), `CRYPTO_PW_MODERATE` (~256 MiB), and `CRYPTO_PW_SENSITIVE` (~1 GiB). Avoid running `CRYPTO_PW_SENSITIVE` on constrained devices, CI runners, or many workers simultaneously.
4. **AEAD nonce discipline:**
   - `crypto_encrypt()` automatically generates a fresh 24-byte random XChaCha20 nonce per call and prepends it to the output (`nonce (24B) || ciphertext || tag (16B)`). Never reuse or strip the nonce.
5. **Base64 vs Base64URL:**
   - `crypto_base64_encode/decode` strictly use standard `ORIGINAL` Base64 (with `=` padding).
   - `crypto_base64url_encode/decode` strictly use `URLSAFE_NO_PADDING` (RFC 4648 §5, suitable for tokens/JWTs) and reject `=` padding.
6. **Constant-time equality:**
   - `crypto_equals(a, b)` compares contents using `sodium_memcmp()` when lengths match. On length mismatch it returns `0` immediately (so compare fixed-length digests/MACs when hiding length matters).
7. **Always check authentication results:**
   - When calling `crypto_decrypt()`, verify `not atom(result)` before treating the return value as plaintext. On tampered ciphertext, wrong key, wrong nonce, or wrong AAD, `crypto_decrypt()` zeroes its internal output buffer and returns `-1`.

## Security Checklist

- Use `crypto_aead_keygen()` (or `crypto_derive_key()` with a fresh `crypto_salt()`) to create encryption keys.
- Pass context metadata (user ID, record ID, version) as `aad` in `crypto_encrypt()` / `crypto_decrypt()`.
- Store password hashes returned by `crypto_password_hash()`, and upgrade transparently on login when `crypto_password_needs_rehash()` returns `1`.
- Use `crypto_equals()` instead of `equal()` when comparing MACs, tokens, or signatures.
- Prefer `crypto_random_base64url()` or `crypto_random_hex()` for session tokens and reset links — never `rand()`.

## Platform Compatibility Matrix

| Platform | Binary | Runtime Deps | File Paths | TLS Error Storage |
| :--- | :--- | :--- | :--- | :--- |
| `linux-x64`, `linux-x86`, `linux-arm64`, `linux-arm` | `lib/libeucrypto.so` | `libc.so.6` (`GLIBC <= 2.36`) | UTF-8 (`fopen`) | `_Thread_local` |
| `windows-x64`, `windows-x86` | `lib/eucrypto.dll` | `ADVAPI32`, `KERNEL32`, `msvcrt` | UTF-8 → UTF-16 (`_wfopen`) | Win32 `TlsAlloc` / `DllMain` |
