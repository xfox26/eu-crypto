# eu-crypto Demos

Progressive, runnable examples demonstrating every major primitive in `ext/crypto/crypto.e` (`namespace crypto`).

## Running the Demos

Run any demo from the repository root (which provides `eu.cfg` with `-i include`) or from a **Threaded Euphoria Bundle** installation (zero-config):

```bash
eui demo/ext/crypto/01_hashing_and_files.ex
eui demo/ext/crypto/02_passwords_and_tokens.ex
eui demo/ext/crypto/03_aead_and_signing.ex
eui demo/ext/crypto/04_threaded_stress.ex
```

On Windows without a Bundle `eu.cfg`, pass `-i include` (and `-batch </dev/null` in non-interactive shells).

## Learning Path

| Step | File | Concepts Taught | Why It Matters |
| :---: | :--- | :--- | :--- |
| **1** | [`01_hashing_and_files.ex`](./01_hashing_and_files.ex) | SHA-256, SHA-512, BLAKE2b (unkeyed & keyed), 64 KB streaming file hashing, multipart HMAC (short & 131B keys), `crypto_equals` | Verify file integrity without loading huge files into RAM; authenticate messages with arbitrary-length keys; avoid timing side channels. |
| **2** | [`02_passwords_and_tokens.ex`](./02_passwords_and_tokens.ex) | CSPRNG (`crypto_random_hex`, `crypto_random_base64url`), Argon2id hash/verify/rehash, embedded `\0` password safety, `crypto_salt` + `crypto_derive_key`, Base64 vs Base64URL | Never store plaintext or fast-hashed passwords; generate unguessable URL-safe tokens; derive encryption keys from user passphrases deterministically. |
| **3** | [`03_aead_and_signing.ex`](./03_aead_and_signing.ex) | XChaCha20-Poly1305 AEAD (`nonce \|\| ct \|\| tag`) with AAD & tamper rejection, Ed25519 detached signatures & verification | Protect confidentiality **and** integrity in one step (no manual nonce management); prove authenticity with public-key signatures. |
| **4** | [`04_threaded_stress.ex`](./04_threaded_stress.ex) | Concurrent hashing, AEAD, Ed25519, and per-thread error isolation using `std/thread.e` (`pool_create`, `pool_map`, `pool_shutdown`) | Scale CPU-bound crypto cleanly across OS threads with zero shared mutable state and zero global locks. |
