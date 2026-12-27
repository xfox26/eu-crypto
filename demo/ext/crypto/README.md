# eu-crypto Demos

Progressive runnable examples demonstrating `ext/crypto/crypto.e` (`namespace crypto`).

Run any demo from the repository root (which provides `eu.cfg`):

```bash
eui demo/ext/crypto/01_hashing_and_files.ex
eui demo/ext/crypto/02_passwords_and_tokens.ex
eui demo/ext/crypto/03_aead_and_signing.ex
eui demo/ext/crypto/04_threaded_stress.ex
```

| Demo | Topics Covered |
| :--- | :--- |
| `01_hashing_and_files.ex` | SHA-256, SHA-512, BLAKE2b (unkeyed & keyed), 64 KB streaming file hashes, multipart HMAC, `crypto_equals` |
| `02_passwords_and_tokens.ex` | CSPRNG tokens (`crypto_random_hex`, `crypto_random_base64url`), Argon2id hashing/verify/needs_rehash, `crypto_salt` + `crypto_derive_key` |
| `03_aead_and_signing.ex` | XChaCha20-Poly1305 authenticated encryption with AAD + tamper rejection, Ed25519 detached signatures |
| `04_threaded_stress.ex` | Concurrent hashing, AEAD, Ed25519, and Argon2id across `std/thread.e` workers (`pool_map` & `thread_create`) |
