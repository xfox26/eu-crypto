# eu-crypto — API Reference

> Auto-generated from `--**` docstrings in `include/ext/crypto/` by `gen_ext_docs.py`.

## Modules

| Module | Summary | Exports |
| :--- | :--- | :--- |
| [`crypto.e`](#cryptoe) | **Public High-Level Cryptography API** (`namespace crypto`). | 36 routines, 17 constants |
| [`loader.e`](#loadere) | **Low-Level FFI Loader & Bindings** (`namespace eucrypto_loader`). | 5 routines, 33 constants, 1 variable |

## `crypto.e`

**Public High-Level Cryptography API** (`namespace crypto`).

Self-contained, thread-safe cryptography and hashing backed by statically
linked **libsodium** (ISC license). Exposes zero raw C structs or pointers:
all binary values, digests, keys, ciphertexts, and signatures are plain
Euphoria byte sequences (`0..255`), and diagnostic messages are stored in
thread-local storage (`crypto_last_error()`).

Features:
- CSPRNG (`crypto_random_bytes`, `crypto_random_hex`, `crypto_random_base64url`, `crypto_salt`)
- Argon2id password hashing & KDF (`crypto_password_*`, `crypto_derive_key`)
- Hashing & 64 KB streaming file hashes (`crypto_sha256*`, `crypto_sha512*`, `crypto_blake2b*`)
- Multipart HMAC-SHA256/512 & constant-time comparison (`crypto_equals`)
- XChaCha20-Poly1305 AEAD (`crypto_aead_keygen`, `crypto_encrypt`, `crypto_decrypt`)
- Ed25519 detached signatures (`crypto_sign_keypair`, `crypto_sign`, `crypto_verify`)
- Hex, Base64 (`ORIGINAL`), and Base64URL (`URLSAFE_NO_PADDING`) encodings

### Constants

| Name | Value | Description |
| :--- | :--- | :--- |
| `CRYPTO_PW_INTERACTIVE` | `1` | Argon2id interactive work level (suitable for online logins and tests). |
| `CRYPTO_PW_MODERATE` | `2` | Argon2id moderate work level (balanced server-side password hashing). |
| `CRYPTO_PW_SENSITIVE` | `3` | Argon2id sensitive work level (high-security / offline; uses ~1 GiB RAM). |
| `CRYPTO_SALT_BYTES` | `16` | Required salt length for `crypto_derive_key()` (16 bytes). |
| `CRYPTO_PW_STR_BYTES` | `128` | Encoded Argon2id string buffer capacity (128 bytes). |
| `CRYPTO_SHA256_BYTES` | `32` | SHA-256 digest length (32 bytes). |
| `CRYPTO_SHA512_BYTES` | `64` | SHA-512 digest length (64 bytes). |
| `CRYPTO_BLAKE2B_MIN` | `16` | Minimum BLAKE2b digest length (16 bytes). |
| `CRYPTO_BLAKE2B_MAX` | `64` | Maximum BLAKE2b digest length (64 bytes). |
| `CRYPTO_BLAKE2B_KEY_MAX` | `64` | Maximum BLAKE2b key length (64 bytes). |
| `CRYPTO_AEAD_KEY_BYTES` | `32` | XChaCha20-Poly1305 secret key length (32 bytes). |
| `CRYPTO_AEAD_NONCE_BYTES` | `24` | XChaCha20-Poly1305 random nonce length (24 bytes). |
| `CRYPTO_AEAD_TAG_BYTES` | `16` | XChaCha20-Poly1305 authentication tag length (16 bytes). |
| `CRYPTO_AEAD_OVERHEAD` | `40` | Total AEAD overhead (`nonce + tag = 40` bytes). |
| `CRYPTO_SIGN_PK_BYTES` | `32` | Ed25519 public key length (32 bytes). |
| `CRYPTO_SIGN_SK_BYTES` | `64` | Ed25519 secret key length (64 bytes). |
| `CRYPTO_SIGN_BYTES` | `64` | Ed25519 detached signature length (64 bytes). |

### Routines

#### `crypto_version`

```euphoria
public function crypto_version()
```

Return the `eu-crypto` library version string.

Returns:
Version string (e.g. `"0.1.0"`).

#### `crypto_last_error`

```euphoria
public function crypto_last_error()
```

Return the last error message recorded on the calling thread.
Cleared automatically at the start of the next `crypto_*` call.

Returns:
Diagnostic string, or `""` if no error occurred on this thread.

#### `crypto_random_bytes`

```euphoria
public function crypto_random_bytes(integer n)
```

Generate `n` cryptographically secure random bytes using `libsodium`'s CSPRNG.

Parameters:
- `n`: number of random bytes to generate (`>= 0`).

Returns:
Byte sequence of length `n`, or `-1` on error.

#### `crypto_random_hex`

```euphoria
public function crypto_random_hex(integer n)
```

Generate `n` random bytes encoded as a lowercase hexadecimal string (`2 * n` chars).

Parameters:
- `n`: number of random bytes (`>= 0`).

Returns:
Lowercase hex string, or `""` on error (when `n < 0`).

#### `crypto_random_base64url`

```euphoria
public function crypto_random_base64url(integer n)
```

Generate `n` random bytes encoded as an unpadded URL-safe Base64URL token (RFC 4648 §5).

Parameters:
- `n`: number of random bytes (`>= 0`).

Returns:
Base64URL string without `=` padding, or `""` on error.

#### `crypto_salt`

```euphoria
public function crypto_salt()
```

Generate a 16-byte random salt suitable for `crypto_derive_key()`.

Returns:
16-byte sequence, or `-1` on error.

#### `crypto_password_hash`

```euphoria
public function crypto_password_hash(sequence password, integer level = CRYPTO_PW_INTERACTIVE)
```

Hash a password using Argon2id13 (`crypto_pwhash_str_alg`).
Safely supports UTF-8 passwords and embedded NUL (`0`) bytes.

Parameters:
- `password`: password byte/string sequence.
- `level`: work level (`CRYPTO_PW_INTERACTIVE`, `CRYPTO_PW_MODERATE`, or `CRYPTO_PW_SENSITIVE`).

Returns:
Encoded Argon2id ASCII string (suitable for database storage), or `""` on error.

#### `crypto_password_verify`

```euphoria
public function crypto_password_verify(sequence hash_str, sequence password)
```

Verify a password against an encoded Argon2id hash string.
Safely supports embedded NUL (`0`) bytes in `password`.

Parameters:
- `hash_str`: Argon2id string produced by `crypto_password_hash()`.
- `password`: candidate password sequence.

Returns:
`1` if the password matches, `0` if it does not match, or `-1` on invalid arguments.

#### `crypto_password_needs_rehash`

```euphoria
public function crypto_password_needs_rehash(sequence hash_str, integer level = CRYPTO_PW_INTERACTIVE)
```

Check whether an existing Argon2id password hash should be upgraded to `level`.

Parameters:
- `hash_str`: encoded Argon2id hash string.
- `level`: target work level (`CRYPTO_PW_INTERACTIVE`, `CRYPTO_PW_MODERATE`, or `CRYPTO_PW_SENSITIVE`).

Returns:
`1` if rehashing is recommended, `0` if up to date, or `-1` on malformed hash / invalid level.

#### `crypto_derive_key`

```euphoria
public function crypto_derive_key(sequence password, sequence salt, integer out_len = 32, integer level = CRYPTO_PW_INTERACTIVE)
```

Derive a cryptographic key from a password and 16-byte salt using Argon2id13.

Parameters:
- `password`: input password sequence (may contain embedded NUL bytes).
- `salt`: exactly 16 bytes (e.g. from `crypto_salt()`).
- `out_len`: desired output key length in bytes (`>= 16`, default `32`).
- `level`: Argon2id work level (default `CRYPTO_PW_INTERACTIVE`).

Returns:
Derived key byte sequence of length `out_len`, or `-1` on error.

#### `crypto_sha256`

```euphoria
public function crypto_sha256(sequence data)
```

Compute the SHA-256 digest of `data` in memory.

Parameters:
- `data`: input byte/string sequence.

Returns:
32-byte digest sequence, or `-1` on error.

#### `crypto_sha256_hex`

```euphoria
public function crypto_sha256_hex(sequence data)
```

Compute the SHA-256 digest of `data` as a 64-character lowercase hex string.

Parameters:
- `data`: input byte/string sequence.

Returns:
Lowercase hex string, or `""` on error.

#### `crypto_sha256_file`

```euphoria
public function crypto_sha256_file(sequence path)
```

Stream-hash a file with SHA-256 using a fixed 64 KB C buffer.
Uses `_wfopen` on Windows to support UTF-8 file paths.

Parameters:
- `path`: file path (UTF-8).

Returns:
64-character lowercase hex string, or `""` on error (check `crypto_last_error()`).

#### `crypto_sha512`

```euphoria
public function crypto_sha512(sequence data)
```

Compute the SHA-512 digest of `data` in memory.

Parameters:
- `data`: input byte/string sequence.

Returns:
64-byte digest sequence, or `-1` on error.

#### `crypto_sha512_hex`

```euphoria
public function crypto_sha512_hex(sequence data)
```

Compute the SHA-512 digest of `data` as a 128-character lowercase hex string.

Parameters:
- `data`: input byte/string sequence.

Returns:
Lowercase hex string, or `""` on error.

#### `crypto_sha512_file`

```euphoria
public function crypto_sha512_file(sequence path)
```

Stream-hash a file with SHA-512 using a fixed 64 KB C buffer.
Uses `_wfopen` on Windows to support UTF-8 file paths.

Parameters:
- `path`: file path (UTF-8).

Returns:
128-character lowercase hex string, or `""` on error (check `crypto_last_error()`).

#### `crypto_blake2b`

```euphoria
public function crypto_blake2b(sequence data, integer out_len = 32, sequence key = "")
```

Compute a BLAKE2b digest in memory (unkeyed or keyed).

Parameters:
- `data`: input byte/string sequence.
- `out_len`: digest length in bytes (`16..64`, default `32`).
- `key`: optional key (up to 64 bytes; `""` for unkeyed hashing).

Returns:
Byte sequence of length `out_len`, or `-1` on error.

#### `crypto_blake2b_hex`

```euphoria
public function crypto_blake2b_hex(sequence data, integer out_len = 32, sequence key = "")
```

Compute a BLAKE2b digest as a lowercase hex string.

Parameters:
- `data`: input byte/string sequence.
- `out_len`: digest length in bytes (`16..64`, default `32`).
- `key`: optional key (up to 64 bytes; `""` for unkeyed).

Returns:
Lowercase hex string, or `""` on error.

#### `crypto_blake2b_file`

```euphoria
public function crypto_blake2b_file(sequence path, integer out_len = 32, sequence key = "")
```

Stream-hash a file with BLAKE2b using a fixed 64 KB C buffer.
Uses `_wfopen` on Windows to support UTF-8 file paths.

Parameters:
- `path`: file path (UTF-8).
- `out_len`: digest length in bytes (`16..64`, default `32`).
- `key`: optional key (up to 64 bytes; `""` for unkeyed).

Returns:
Lowercase hex string, or `""` on error (check `crypto_last_error()`).

#### `crypto_hmac_sha256`

```euphoria
public function crypto_hmac_sha256(sequence key, sequence data)
```

Compute HMAC-SHA256 using `libsodium`'s multipart API (supports arbitrary-length keys).

Parameters:
- `key`: secret key of any length.
- `data`: message byte/string sequence.

Returns:
32-byte MAC sequence, or `-1` on error.

#### `crypto_hmac_sha256_hex`

```euphoria
public function crypto_hmac_sha256_hex(sequence key, sequence data)
```

Compute HMAC-SHA256 as a 64-character lowercase hex string.

Parameters:
- `key`: secret key of any length.
- `data`: message byte/string sequence.

Returns:
Lowercase hex string, or `""` on error.

#### `crypto_hmac_sha512`

```euphoria
public function crypto_hmac_sha512(sequence key, sequence data)
```

Compute HMAC-SHA512 using `libsodium`'s multipart API (supports arbitrary-length keys).

Parameters:
- `key`: secret key of any length.
- `data`: message byte/string sequence.

Returns:
64-byte MAC sequence, or `-1` on error.

#### `crypto_hmac_sha512_hex`

```euphoria
public function crypto_hmac_sha512_hex(sequence key, sequence data)
```

Compute HMAC-SHA512 as a 128-character lowercase hex string.

Parameters:
- `key`: secret key of any length.
- `data`: message byte/string sequence.

Returns:
Lowercase hex string, or `""` on error.

#### `crypto_equals`

```euphoria
public function crypto_equals(sequence a, sequence b)
```

Compare two byte sequences in constant time (`sodium_memcmp`).
Returns `0` immediately when `length(a) != length(b)`.

Parameters:
- `a`: first byte/string sequence.
- `b`: second byte/string sequence.

Returns:
`1` if both sequences have the same length and contents, `0` otherwise.

#### `crypto_aead_keygen`

```euphoria
public function crypto_aead_keygen()
```

Generate a random 32-byte key for `crypto_encrypt()` / `crypto_decrypt()`.

Returns:
32-byte key sequence, or `-1` on error.

#### `crypto_encrypt`

```euphoria
public function crypto_encrypt(sequence key, sequence plaintext, sequence aad = "")
```

Encrypt `plaintext` with XChaCha20-Poly1305 IETF using a fresh random 24-byte nonce.

Output wire format: `nonce (24B) || ciphertext || tag (16B)`.

Parameters:
- `key`: 32-byte secret key (e.g. from `crypto_aead_keygen()` or `crypto_derive_key()`).
- `plaintext`: bytes/string to encrypt.
- `aad`: optional associated authenticated data (authenticated but not encrypted).

Returns:
Encrypted blob sequence of length `length(plaintext) + 40`, or `-1` on error.

#### `crypto_decrypt`

```euphoria
public function crypto_decrypt(sequence key, sequence blob, sequence aad = "")
```

Decrypt and authenticate a blob produced by `crypto_encrypt()`.
Rejects blobs shorter than 40 bytes, tampered nonces/ciphertext/tags, or wrong AAD.

Parameters:
- `key`: 32-byte secret key.
- `blob`: `nonce (24B) || ciphertext || tag (16B)`.
- `aad`: optional associated data matching the value passed to `crypto_encrypt()`.

Returns:
Decrypted plaintext byte sequence (may be `{}` for empty plaintext), or `-1` on error.

#### `crypto_sign_keypair`

```euphoria
public function crypto_sign_keypair()
```

Generate a new Ed25519 signing keypair.

Returns:
`{public_key, secret_key}` where `public_key` is 32 bytes and `secret_key` is 64 bytes,
or `-1` on error.

#### `crypto_sign`

```euphoria
public function crypto_sign(sequence secret_key, sequence msg)
```

Sign `msg` with an Ed25519 64-byte secret key (detached signature).

Parameters:
- `secret_key`: 64-byte Ed25519 secret key.
- `msg`: message bytes/string to sign.

Returns:
64-byte detached signature sequence, or `-1` on error.

#### `crypto_verify`

```euphoria
public function crypto_verify(sequence public_key, sequence msg, sequence signature)
```

Verify an Ed25519 detached signature.

Parameters:
- `public_key`: 32-byte Ed25519 public key.
- `msg`: signed message bytes/string.
- `signature`: 64-byte detached signature.

Returns:
`1` if valid, `0` if invalid signature, or `-1` if key/signature length is invalid.

#### `crypto_hex_encode`

```euphoria
public function crypto_hex_encode(sequence data)
```

Encode raw bytes as a lowercase hexadecimal string.

Parameters:
- `data`: input byte sequence.

Returns:
Lowercase hex string (empty string for empty input).

#### `crypto_hex_decode`

```euphoria
public function crypto_hex_decode(sequence hex_str)
```

Decode a strict hexadecimal string (even length, no extra characters) into raw bytes.

Parameters:
- `hex_str`: hex string to decode.

Returns:
Decoded byte sequence, or `-1` on invalid input.

#### `crypto_base64_encode`

```euphoria
public function crypto_base64_encode(sequence data)
```

Encode raw bytes as standard Base64 (`ORIGINAL` variant, with `=` padding).

Parameters:
- `data`: input byte sequence.

Returns:
Standard Base64 string, or `""` on error / empty input.

#### `crypto_base64_decode`

```euphoria
public function crypto_base64_decode(sequence b64_str)
```

Decode a standard Base64 string (`ORIGINAL` variant, with `=` padding).
Rejects URL-safe alphabet characters or trailing garbage.

Parameters:
- `b64_str`: Base64 string to decode.

Returns:
Decoded byte sequence, or `-1` on invalid input.

#### `crypto_base64url_encode`

```euphoria
public function crypto_base64url_encode(sequence data)
```

Encode raw bytes as URL-safe Base64URL without padding (`URLSAFE_NO_PADDING`, RFC 4648 §5).

Parameters:
- `data`: input byte sequence.

Returns:
Unpadded Base64URL string, or `""` on error / empty input.

#### `crypto_base64url_decode`

```euphoria
public function crypto_base64url_decode(sequence b64url_str)
```

Decode an unpadded URL-safe Base64URL string (`URLSAFE_NO_PADDING`, RFC 4648 §5).
Rejects `=` padding or trailing garbage.

Parameters:
- `b64url_str`: Base64URL string to decode.

Returns:
Decoded byte sequence, or `-1` on invalid input.

## `loader.e`

**Low-Level FFI Loader & Bindings** (`namespace eucrypto_loader`).

Handles zero-config native library discovery (`<eu_root>/lib/`, `$EUDIR/lib/`,
`./lib/`, then OS loader fallback — never calls `SetDllDirectoryW`), provides
`dlerror()` diagnostics on POSIX, defines portable cross-architecture C types
(`EU_C_PTR`, `EU_C_SIZE_T`), and binds all 30 flat C shim functions exported by
`libeucrypto.so` / `eucrypto.dll`.

Most applications should `include ext/crypto/crypto.e` instead of importing
this module directly.

### Variables

| Name | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `eucrypto_dll` | `atom` | `0` | Cached native shared-library handle (`libeucrypto.so` / `eucrypto.dll`). Populated lazily by `get_eucrypto_dll()`. |

### Constants

| Name | Value | Description |
| :--- | :--- | :--- |
| `EU_C_PTR` | `C_POINTER` | Pointer-width unsigned integer FFI type (`C_POINTER`). |
| `EU_C_SIZE_T` | `C_POINTER / C_UINT` | Portable `size_t` FFI type (`C_POINTER` on 64-bit, `C_UINT` on 32-bit). |
| `EU_SIZE_T_BYTES` | `8 / 4` | Byte width of C `size_t` (`8` on 64-bit, `4` on 32-bit). |
| `C_EUCRYPTO_VERSION` | — | C binding: `const char *eucrypto_version(void)`. |
| `C_EUCRYPTO_LAST_ERROR` | — | C binding: `const char *eucrypto_last_error(void)`. |
| `C_EUCRYPTO_INIT` | — | C binding: `int eucrypto_init(void)`. |
| `C_EUCRYPTO_RANDOM_BYTES` | — | C binding: `int eucrypto_random_bytes(uint8_t *out, size_t len)`. |
| `C_EUCRYPTO_SALT` | — | C binding: `int eucrypto_salt(uint8_t *out, size_t out_len)`. |
| `C_EUCRYPTO_PW_HASH` | — | C binding: `int eucrypto_pw_hash(const char *pw, size_t pw_len, int level, char *out_str, size_t out_cap)`. |
| `C_EUCRYPTO_PW_VERIFY` | — | C binding: `int eucrypto_pw_verify(const char *hash_str, const char *pw, size_t pw_len)`. |
| `C_EUCRYPTO_PW_NEEDS_REHASH` | — | C binding: `int eucrypto_pw_needs_rehash(const char *hash_str, int level)`. |
| `C_EUCRYPTO_DERIVE_KEY` | — | C binding: `int eucrypto_derive_key(const char *pw, size_t pw_len, const uint8_t *salt, size_t salt_len, int level, uint8_t *out_key, size_t out_len)`. |
| `C_EUCRYPTO_SHA256` | — | C binding: `int eucrypto_sha256(const uint8_t *data, size_t len, uint8_t *out32)`. |
| `C_EUCRYPTO_SHA256_FILE` | — | C binding: `int eucrypto_sha256_file(const char *path, char *out_hex, size_t out_cap)`. |
| `C_EUCRYPTO_SHA512` | — | C binding: `int eucrypto_sha512(const uint8_t *data, size_t len, uint8_t *out64)`. |
| `C_EUCRYPTO_SHA512_FILE` | — | C binding: `int eucrypto_sha512_file(const char *path, char *out_hex, size_t out_cap)`. |
| `C_EUCRYPTO_BLAKE2B` | — | C binding: `int eucrypto_blake2b(const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, uint8_t *out, size_t out_len)`. |
| `C_EUCRYPTO_BLAKE2B_FILE` | — | C binding: `int eucrypto_blake2b_file(const char *path, const uint8_t *key, size_t key_len, size_t out_len, char *out_hex, size_t out_cap)`. |
| `C_EUCRYPTO_HMAC_SHA256` | — | C binding: `int eucrypto_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t *out32)`. |
| `C_EUCRYPTO_HMAC_SHA512` | — | C binding: `int eucrypto_hmac_sha512(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t *out64)`. |
| `C_EUCRYPTO_MEMCMP` | — | C binding: `int eucrypto_memcmp(const uint8_t *a, size_t len_a, const uint8_t *b, size_t len_b)`. |
| `C_EUCRYPTO_AEAD_ENCRYPT` | — | C binding: `int eucrypto_aead_encrypt(...)`. |
| `C_EUCRYPTO_AEAD_DECRYPT` | — | C binding: `int eucrypto_aead_decrypt(...)`. |
| `C_EUCRYPTO_SIGN_KEYPAIR` | — | C binding: `int eucrypto_sign_keypair(uint8_t *pk32, size_t pk_len, uint8_t *sk64, size_t sk_len)`. |
| `C_EUCRYPTO_SIGN` | — | C binding: `int eucrypto_sign(const uint8_t *sk64, size_t sk_len, const uint8_t *msg, size_t msg_len, uint8_t *sig64, size_t sig_len)`. |
| `C_EUCRYPTO_VERIFY` | — | C binding: `int eucrypto_verify(const uint8_t *pk32, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig64, size_t sig_len)`. |
| `C_EUCRYPTO_HEX_ENCODE` | — | C binding: `int eucrypto_hex_encode(const uint8_t *bin, size_t bin_len, char *out_hex, size_t out_cap)`. |
| `C_EUCRYPTO_HEX_DECODE` | — | C binding: `int eucrypto_hex_decode(const char *hex, size_t hex_len, uint8_t *out_bin, size_t out_cap, size_t *out_len)`. |
| `C_EUCRYPTO_BASE64_ENCODED_LEN` | — | C binding: `size_t eucrypto_base64_encoded_len(size_t bin_len, int urlsafe_nopad)`. |
| `C_EUCRYPTO_BASE64_ENCODE` | — | C binding: `int eucrypto_base64_encode(const uint8_t *bin, size_t bin_len, char *out, size_t out_cap)`. |
| `C_EUCRYPTO_BASE64_DECODE` | — | C binding: `int eucrypto_base64_decode(const char *b64, size_t b64_len, uint8_t *out_bin, size_t out_cap, size_t *out_len)`. |
| `C_EUCRYPTO_BASE64URL_ENCODE` | — | C binding: `int eucrypto_base64url_encode(const uint8_t *bin, size_t bin_len, char *out, size_t out_cap)`. |
| `C_EUCRYPTO_BASE64URL_DECODE` | — | C binding: `int eucrypto_base64url_decode(const char *b64, size_t b64_len, uint8_t *out_bin, size_t out_cap, size_t *out_len)`. |

### Routines

#### `load_ext_library`

```euphoria
public function load_ext_library(sequence candidates, sequence display_name)
```

Locate and open a shared library using the canonical zero-config Bundle search
order (`<eu_root>/lib/`, `$EUDIR/lib/`, `./lib/`, then OS loader fallback).
Thread-safety note: never calls `SetDllDirectoryW`.

Parameters:
- `candidates`: sequence of library filenames to try.
- `display_name`: human-readable package label for diagnostics.

Returns:
Non-zero `open_dll()` handle on success, or `0` if none could be loaded.

#### `c_sym`

```euphoria
public function c_sym(sequence name)
```

Apply the `'+'` `cdecl` symbol prefix automatically on Windows 32-bit builds (`[EINS-002]`).

Parameters:
- `name`: bare exported C symbol name (without `'+'`).

Returns:
`"+" & name` on Windows 32-bit, or `name` unchanged on all other targets.

#### `get_eucrypto_dll`

```euphoria
public function get_eucrypto_dll()
```

Lazily load and return the native `eu-crypto` shared library handle.
Aborts with a diagnostic message on `stderr` if the library cannot be found.

Returns:
Non-zero shared library handle (`libeucrypto.so` on Linux, `eucrypto.dll` on Windows).

#### `eucrypto_bind_func`

```euphoria
public function eucrypto_bind_func(sequence name, sequence args, atom ret)
```

Bind a C function exported by `eucrypto` using portable `cdecl` naming (`c_sym()`).
Aborts with a diagnostic message if the symbol is missing.

Parameters:
- `name`: exported C function symbol name.
- `args`: sequence of `std/dll.e` parameter type constants.
- `ret`: `std/dll.e` return type constant.

Returns:
Integer C routine ID suitable for `c_func()`.

#### `eucrypto_bind_proc`

```euphoria
public function eucrypto_bind_proc(sequence name, sequence args)
```

Bind a C procedure (void return) exported by `eucrypto` using portable `cdecl` naming.
Aborts with a diagnostic message if the symbol is missing.

Parameters:
- `name`: exported C procedure symbol name.
- `args`: sequence of `std/dll.e` parameter type constants.

Returns:
Integer C routine ID suitable for `c_proc()`.
