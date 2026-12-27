#ifndef EUCRYPTO_H
#define EUCRYPTO_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
  #if defined(EUCRYPTO_STATIC)
    #define EUCRYPTO_API
  #elif defined(EUCRYPTO_EXPORTS)
    #define EUCRYPTO_API __declspec(dllexport)
  #else
    #define EUCRYPTO_API __declspec(dllimport)
  #endif
#elif defined(__GNUC__) && __GNUC__ >= 4
  #define EUCRYPTO_API __attribute__((visibility("default")))
#else
  #define EUCRYPTO_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Constants
 * ============================================================================ */

/* Argon2id work levels */
#define EUCRYPTO_PW_INTERACTIVE 1
#define EUCRYPTO_PW_MODERATE    2
#define EUCRYPTO_PW_SENSITIVE   3

/* Canonical buffer sizes (matching libsodium) */
#define EUCRYPTO_PW_STRBYTES         128u
#define EUCRYPTO_SALTBYTES           16u
#define EUCRYPTO_SHA256_BYTES        32u
#define EUCRYPTO_SHA512_BYTES        64u
#define EUCRYPTO_BLAKE2B_BYTES_MIN   16u
#define EUCRYPTO_BLAKE2B_BYTES_MAX   64u
#define EUCRYPTO_BLAKE2B_KEYBYTES_MAX 64u
#define EUCRYPTO_HMAC_SHA256_BYTES   32u
#define EUCRYPTO_HMAC_SHA512_BYTES   64u
#define EUCRYPTO_AEAD_KEYBYTES       32u
#define EUCRYPTO_AEAD_NONCEBYTES     24u
#define EUCRYPTO_AEAD_ABYTES         16u
#define EUCRYPTO_AEAD_OVERHEAD       (EUCRYPTO_AEAD_NONCEBYTES + EUCRYPTO_AEAD_ABYTES)
#define EUCRYPTO_SIGN_PKBYTES        32u
#define EUCRYPTO_SIGN_SKBYTES        64u
#define EUCRYPTO_SIGN_BYTES          64u

/* ============================================================================
 * Diagnostics & Lifecycle
 * ============================================================================ */

/** Returns the eu-crypto library version string (static, never NULL). */
EUCRYPTO_API const char *eucrypto_version(void);

/**
 * Returns the last error message recorded on the calling thread (never NULL).
 * Returns "" if no error has occurred on this thread.
 */
EUCRYPTO_API const char *eucrypto_last_error(void);

/**
 * Explicitly initializes libsodium in a thread-safe manner.
 * Optional: all eucrypto_* functions call this automatically.
 * Returns 0 on success, -1 on failure.
 */
EUCRYPTO_API int eucrypto_init(void);

/* ============================================================================
 * CSPRNG
 * ============================================================================ */

/**
 * Fills `out[0..len-1]` with cryptographically secure random bytes.
 * Returns 0 on success, -1 on failure.
 */
EUCRYPTO_API int eucrypto_random_bytes(uint8_t *out, size_t len);

/**
 * Generates a 16-byte random salt suitable for eucrypto_derive_key().
 * `out_len` must be >= EUCRYPTO_SALTBYTES (16).
 * Returns 0 on success, -1 on failure.
 */
EUCRYPTO_API int eucrypto_salt(uint8_t *out, size_t out_len);

/* ============================================================================
 * Argon2id (Password Hashing & Key Derivation)
 * ============================================================================ */

/**
 * Hashes `pw[0..pw_len-1]` (UTF-8, may contain embedded NUL bytes) with
 * Argon2id13 into `out_str` (NUL-terminated ASCII).
 * `out_cap` must be >= EUCRYPTO_PW_STRBYTES (128).
 * Returns 0 on success, -1 on failure.
 */
EUCRYPTO_API int eucrypto_pw_hash(
    const char *pw,
    size_t pw_len,
    int level,
    char *out_str,
    size_t out_cap
);

/**
 * Verifies `pw[0..pw_len-1]` against an Argon2id encoded `hash_str`.
 * Returns 1 on match, 0 on mismatch, -1 on invalid arguments / init failure.
 */
EUCRYPTO_API int eucrypto_pw_verify(
    const char *hash_str,
    const char *pw,
    size_t pw_len
);

/**
 * Checks whether `hash_str` needs rehashing for the given `level`.
 * Returns 1 if rehash recommended, 0 if current, -1 on invalid hash / level.
 */
EUCRYPTO_API int eucrypto_pw_needs_rehash(const char *hash_str, int level);

/**
 * Derives a key of `out_len` bytes (>= 16) from `pw[0..pw_len-1]` and
 * `salt[0..salt_len-1]` (exactly EUCRYPTO_SALTBYTES = 16 bytes) using Argon2id13.
 * Returns 0 on success, -1 on failure.
 */
EUCRYPTO_API int eucrypto_derive_key(
    const char *pw,
    size_t pw_len,
    const uint8_t *salt,
    size_t salt_len,
    int level,
    uint8_t *out_key,
    size_t out_len
);

/* ============================================================================
 * Hashing & Streaming (64 KB buffer; *_file outputs lowercase hex or "")
 * ============================================================================ */

EUCRYPTO_API int eucrypto_sha256(
    const uint8_t *data,
    size_t len,
    uint8_t *out32
);

EUCRYPTO_API int eucrypto_sha256_file(
    const char *path,
    char *out_hex,
    size_t out_cap
);

EUCRYPTO_API int eucrypto_sha512(
    const uint8_t *data,
    size_t len,
    uint8_t *out64
);

EUCRYPTO_API int eucrypto_sha512_file(
    const char *path,
    char *out_hex,
    size_t out_cap
);

/**
 * BLAKE2b digest in memory.
 * `out_len` must be in [16, 64]. `key` is optional (`key_len == 0` for unkeyed;
 * otherwise `key_len <= 64`).
 */
EUCRYPTO_API int eucrypto_blake2b(
    const uint8_t *data,
    size_t len,
    const uint8_t *key,
    size_t key_len,
    uint8_t *out,
    size_t out_len
);

/**
 * Streaming BLAKE2b file hash returning lowercase hex in `out_hex`.
 * `out_len` must be in [16, 64], `out_cap >= out_len * 2 + 1`.
 * On error, sets `out_hex[0] = '\0'` (when `out_hex != NULL && out_cap > 0`).
 */
EUCRYPTO_API int eucrypto_blake2b_file(
    const char *path,
    const uint8_t *key,
    size_t key_len,
    size_t out_len,
    char *out_hex,
    size_t out_cap
);

/* ============================================================================
 * HMAC (multipart for arbitrary key lengths) & Constant-Time Compare
 * ============================================================================ */

EUCRYPTO_API int eucrypto_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t *out32
);

EUCRYPTO_API int eucrypto_hmac_sha512(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t *out64
);

/**
 * Constant-time equality comparison for equal-length buffers.
 * Immediately returns 0 if `len_a != len_b`.
 * Returns 1 if equal, 0 otherwise.
 */
EUCRYPTO_API int eucrypto_memcmp(
    const uint8_t *a,
    size_t len_a,
    const uint8_t *b,
    size_t len_b
);

/* ============================================================================
 * AEAD (XChaCha20-Poly1305 IETF)
 * Output format: nonce (24B) || ciphertext (pt_len) || tag (16B)
 * ============================================================================ */

EUCRYPTO_API int eucrypto_aead_encrypt(
    const uint8_t *key32,
    size_t key_len,
    const uint8_t *plaintext,
    size_t pt_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
);

EUCRYPTO_API int eucrypto_aead_decrypt(
    const uint8_t *key32,
    size_t key_len,
    const uint8_t *blob,
    size_t blob_len,
    const uint8_t *aad,
    size_t aad_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
);

/* ============================================================================
 * Ed25519 Detached Signatures
 * ============================================================================ */

EUCRYPTO_API int eucrypto_sign_keypair(
    uint8_t *pk32,
    size_t pk_len,
    uint8_t *sk64,
    size_t sk_len
);

EUCRYPTO_API int eucrypto_sign(
    const uint8_t *sk64,
    size_t sk_len,
    const uint8_t *msg,
    size_t msg_len,
    uint8_t *sig64,
    size_t sig_len
);

/**
 * Verifies an Ed25519 detached signature.
 * Returns 1 if valid, 0 if invalid signature, -1 on invalid arguments / init failure.
 */
EUCRYPTO_API int eucrypto_verify(
    const uint8_t *pk32,
    size_t pk_len,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *sig64,
    size_t sig_len
);

/* ============================================================================
 * Encodings
 * - Base64 uses ORIGINAL variant (standard alphabet, '=' padding).
 * - Base64URL uses URLSAFE_NO_PADDING variant (RFC 4648 §5, no '=' padding).
 * ============================================================================ */

EUCRYPTO_API int eucrypto_hex_encode(
    const uint8_t *bin,
    size_t bin_len,
    char *out_hex,
    size_t out_cap
);

EUCRYPTO_API int eucrypto_hex_decode(
    const char *hex,
    size_t hex_len,
    uint8_t *out_bin,
    size_t out_cap,
    size_t *out_len
);

/** Returns required NUL-terminated buffer size for Base64/Base64URL encoding. */
EUCRYPTO_API size_t eucrypto_base64_encoded_len(size_t bin_len, int urlsafe_nopad);

EUCRYPTO_API int eucrypto_base64_encode(
    const uint8_t *bin,
    size_t bin_len,
    char *out,
    size_t out_cap
);

EUCRYPTO_API int eucrypto_base64_decode(
    const char *b64,
    size_t b64_len,
    uint8_t *out_bin,
    size_t out_cap,
    size_t *out_len
);

EUCRYPTO_API int eucrypto_base64url_encode(
    const uint8_t *bin,
    size_t bin_len,
    char *out,
    size_t out_cap
);

EUCRYPTO_API int eucrypto_base64url_decode(
    const char *b64,
    size_t b64_len,
    uint8_t *out_bin,
    size_t out_cap,
    size_t *out_len
);

#ifdef __cplusplus
}
#endif

#endif /* EUCRYPTO_H */
