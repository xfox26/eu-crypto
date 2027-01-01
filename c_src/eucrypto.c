#include "eucrypto.h"

#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef EUCRYPTO_VERSION_STR
#define EUCRYPTO_VERSION_STR "0.1.1-dev"
#endif

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
  #define EUCRYPTO_HIDDEN
#elif defined(__GNUC__) && __GNUC__ >= 4
  #include <pthread.h>
  #define EUCRYPTO_HIDDEN __attribute__((visibility("hidden")))
#else
  #include <pthread.h>
  #define EUCRYPTO_HIDDEN
#endif

#define EUCRYPTO_ERRMSG_CAP    512
#define EUCRYPTO_FILE_BUF_SIZE 65536u

typedef struct {
    char errmsg[EUCRYPTO_ERRMSG_CAP];
} eucrypto_tls_t;

/* Non-NULL placeholder for zero-length inputs (avoids UBSan nonnull warnings). */
static const uint8_t k_empty_bytes[1] = { 0 };

/* ============================================================================
 * Thread-local error storage
 *
 * On Windows, use native Win32 TLS (TlsAlloc/TlsGetValue/TlsSetValue) with
 * cleanup in DllMain(DLL_THREAD_DETACH) instead of _Thread_local so MinGW
 * 'posix' toolchains (e.g. GitHub windows-latest) never pull in
 * libwinpthread-1.dll via emutls ([EINS-013] / [RISK-080]).
 * ============================================================================ */
#if defined(_WIN32)
static DWORD          g_tls_index = TLS_OUT_OF_INDEXES;
static eucrypto_tls_t g_tls_fallback;

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    (void)hinst;
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        g_tls_index = TlsAlloc();
    } else if (reason == DLL_THREAD_DETACH) {
        if (g_tls_index != TLS_OUT_OF_INDEXES) {
            eucrypto_tls_t *p = (eucrypto_tls_t *)TlsGetValue(g_tls_index);
            if (p != NULL) {
                HeapFree(GetProcessHeap(), 0, p);
                TlsSetValue(g_tls_index, NULL);
            }
        }
    } else if (reason == DLL_PROCESS_DETACH) {
        if (g_tls_index != TLS_OUT_OF_INDEXES) {
            eucrypto_tls_t *p = (eucrypto_tls_t *)TlsGetValue(g_tls_index);
            if (p != NULL) {
                HeapFree(GetProcessHeap(), 0, p);
            }
            TlsFree(g_tls_index);
            g_tls_index = TLS_OUT_OF_INDEXES;
        }
    }
    return TRUE;
}

static eucrypto_tls_t *eucrypto_tls(void) {
    if (g_tls_index == TLS_OUT_OF_INDEXES) {
        return &g_tls_fallback;
    }
    eucrypto_tls_t *p = (eucrypto_tls_t *)TlsGetValue(g_tls_index);
    if (p == NULL) {
        p = (eucrypto_tls_t *)HeapAlloc(
            GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(eucrypto_tls_t));
        if (p == NULL) {
            return &g_tls_fallback;
        }
        TlsSetValue(g_tls_index, p);
    }
    return p;
}
#else
static _Thread_local eucrypto_tls_t g_tls_state;

static eucrypto_tls_t *eucrypto_tls(void) {
    return &g_tls_state;
}
#endif

static void eucrypto_set_error(const char *msg) {
    eucrypto_tls_t *tls = eucrypto_tls();
    if (msg != NULL && msg[0] != '\0') {
        size_t len = strlen(msg);
        if (len >= EUCRYPTO_ERRMSG_CAP) {
            len = EUCRYPTO_ERRMSG_CAP - 1;
        }
        memcpy(tls->errmsg, msg, len);
        tls->errmsg[len] = '\0';
    } else {
        tls->errmsg[0] = '\0';
    }
}

static void eucrypto_clear_error(void) {
    eucrypto_tls()->errmsg[0] = '\0';
}

/* ============================================================================
 * Race-free libsodium initialization ([RISK-083])
 * ============================================================================ */
static int g_sodium_init_result = -1;

#if defined(_WIN32)
static INIT_ONCE g_init_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK eucrypto_init_once_cb(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once;
    (void)param;
    (void)ctx;
    g_sodium_init_result = sodium_init();
    return TRUE;
}

static int eucrypto_ensure_init(void) {
    if (!InitOnceExecuteOnce(&g_init_once, eucrypto_init_once_cb, NULL, NULL)) {
        eucrypto_set_error("InitOnceExecuteOnce failed while initializing libsodium");
        return -1;
    }
    if (g_sodium_init_result < 0) {
        eucrypto_set_error("sodium_init() failed");
        return -1;
    }
    return 0;
}
#else
static pthread_once_t g_init_once = PTHREAD_ONCE_INIT;

static void eucrypto_init_once_cb(void) {
    g_sodium_init_result = sodium_init();
}

static int eucrypto_ensure_init(void) {
    if (pthread_once(&g_init_once, eucrypto_init_once_cb) != 0) {
        eucrypto_set_error("pthread_once failed while initializing libsodium");
        return -1;
    }
    if (g_sodium_init_result < 0) {
        eucrypto_set_error("sodium_init() failed");
        return -1;
    }
    return 0;
}
#endif

/* ============================================================================
 * Internal helpers
 * ============================================================================ */
static const uint8_t *safe_ptr(const uint8_t *p, size_t len) {
    (void)len;
    return p != NULL ? p : k_empty_bytes;
}

static int eucrypto_pw_params(
    int level,
    unsigned long long *opslimit,
    size_t *memlimit
) {
    switch (level) {
        case EUCRYPTO_PW_INTERACTIVE:
            *opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
            *memlimit = crypto_pwhash_MEMLIMIT_INTERACTIVE;
            return 0;
        case EUCRYPTO_PW_MODERATE:
            *opslimit = crypto_pwhash_OPSLIMIT_MODERATE;
            *memlimit = crypto_pwhash_MEMLIMIT_MODERATE;
            return 0;
        case EUCRYPTO_PW_SENSITIVE:
            *opslimit = crypto_pwhash_OPSLIMIT_SENSITIVE;
            *memlimit = crypto_pwhash_MEMLIMIT_SENSITIVE;
            return 0;
        default:
            eucrypto_set_error("invalid Argon2id level (expected 1, 2, or 3)");
            return -1;
    }
}

/* UTF-8 -> UTF-16 file opener on Windows; standard fopen on POSIX ([RISK-084]). */
EUCRYPTO_HIDDEN FILE *eucrypto_fopen_utf8(const char *path, const char *mode);

EUCRYPTO_HIDDEN FILE *eucrypto_fopen_utf8(const char *path, const char *mode) {
    if (path == NULL || path[0] == '\0' || mode == NULL || mode[0] == '\0') {
        return NULL;
    }
#if defined(_WIN32)
    int wpath_len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    int wmode_len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mode, -1, NULL, 0);
    if (wpath_len <= 0 || wmode_len <= 0) {
        return NULL;
    }
    wchar_t *wpath = (wchar_t *)malloc((size_t)wpath_len * sizeof(wchar_t));
    wchar_t *wmode = (wchar_t *)malloc((size_t)wmode_len * sizeof(wchar_t));
    if (wpath == NULL || wmode == NULL) {
        free(wpath);
        free(wmode);
        return NULL;
    }
    FILE *fp = NULL;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wpath, wpath_len) > 0 &&
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, mode, -1, wmode, wmode_len) > 0) {
        fp = _wfopen(wpath, wmode);
    }
    free(wpath);
    free(wmode);
    return fp;
#else
    return fopen(path, mode);
#endif
}

/* ============================================================================
 * Diagnostics & Lifecycle
 * ============================================================================ */
EUCRYPTO_API const char *eucrypto_version(void) {
    return EUCRYPTO_VERSION_STR;
}

EUCRYPTO_API const char *eucrypto_last_error(void) {
    return eucrypto_tls()->errmsg;
}

EUCRYPTO_API int eucrypto_init(void) {
    eucrypto_clear_error();
    return eucrypto_ensure_init();
}

/* ============================================================================
 * CSPRNG
 * ============================================================================ */
EUCRYPTO_API int eucrypto_random_bytes(uint8_t *out, size_t len) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (len == 0) {
        return 0;
    }
    if (out == NULL) {
        eucrypto_set_error("eucrypto_random_bytes: out buffer is NULL");
        return -1;
    }
    randombytes_buf(out, len);
    return 0;
}

EUCRYPTO_API int eucrypto_salt(uint8_t *out, size_t out_len) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out == NULL || out_len < crypto_pwhash_SALTBYTES) {
        eucrypto_set_error("eucrypto_salt: out buffer must hold at least 16 bytes");
        return -1;
    }
    randombytes_buf(out, crypto_pwhash_SALTBYTES);
    return 0;
}

/* ============================================================================
 * Argon2id (Password Hashing & Key Derivation)
 * ============================================================================ */
EUCRYPTO_API int eucrypto_pw_hash(
    const char *pw,
    size_t pw_len,
    int level,
    char *out_str,
    size_t out_cap
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out_str == NULL || out_cap < crypto_pwhash_STRBYTES) {
        eucrypto_set_error("eucrypto_pw_hash: out_cap must be >= 128 bytes");
        return -1;
    }
    out_str[0] = '\0';
    if (pw == NULL && pw_len > 0) {
        eucrypto_set_error("eucrypto_pw_hash: password pointer is NULL with non-zero length");
        return -1;
    }
    unsigned long long opslimit = 0;
    size_t memlimit = 0;
    if (eucrypto_pw_params(level, &opslimit, &memlimit) != 0) {
        return -1;
    }
    char hash_buf[crypto_pwhash_STRBYTES];
    const char *pw_ptr = pw != NULL ? pw : (const char *)k_empty_bytes;
    int rc = crypto_pwhash_str_alg(
        hash_buf,
        pw_ptr,
        (unsigned long long)pw_len,
        opslimit,
        memlimit,
        crypto_pwhash_ALG_ARGON2ID13
    );
    if (rc != 0) {
        sodium_memzero(hash_buf, sizeof(hash_buf));
        eucrypto_set_error("eucrypto_pw_hash: Argon2id hashing failed (out of memory?)");
        return -1;
    }
    size_t hlen = strlen(hash_buf);
    if (hlen + 1 > out_cap) {
        sodium_memzero(hash_buf, sizeof(hash_buf));
        eucrypto_set_error("eucrypto_pw_hash: output buffer too small");
        return -1;
    }
    memcpy(out_str, hash_buf, hlen + 1);
    sodium_memzero(hash_buf, sizeof(hash_buf));
    return 0;
}

EUCRYPTO_API int eucrypto_pw_verify(
    const char *hash_str,
    const char *pw,
    size_t pw_len
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (hash_str == NULL || hash_str[0] == '\0') {
        eucrypto_set_error("eucrypto_pw_verify: hash_str is NULL or empty");
        return -1;
    }
    if (pw == NULL && pw_len > 0) {
        eucrypto_set_error("eucrypto_pw_verify: password pointer is NULL with non-zero length");
        return -1;
    }
    char hash_buf[crypto_pwhash_STRBYTES];
    size_t hlen = strnlen(hash_str, crypto_pwhash_STRBYTES);
    if (hlen >= crypto_pwhash_STRBYTES) {
        eucrypto_set_error("eucrypto_pw_verify: hash_str exceeds maximum length");
        return 0;
    }
    memset(hash_buf, 0, sizeof(hash_buf));
    memcpy(hash_buf, hash_str, hlen);
    const char *pw_ptr = pw != NULL ? pw : (const char *)k_empty_bytes;
    int rc = crypto_pwhash_str_verify(hash_buf, pw_ptr, (unsigned long long)pw_len);
    sodium_memzero(hash_buf, sizeof(hash_buf));
    return rc == 0 ? 1 : 0;
}

EUCRYPTO_API int eucrypto_pw_needs_rehash(const char *hash_str, int level) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (hash_str == NULL || hash_str[0] == '\0') {
        eucrypto_set_error("eucrypto_pw_needs_rehash: hash_str is NULL or empty");
        return -1;
    }
    unsigned long long opslimit = 0;
    size_t memlimit = 0;
    if (eucrypto_pw_params(level, &opslimit, &memlimit) != 0) {
        return -1;
    }
    char hash_buf[crypto_pwhash_STRBYTES];
    size_t hlen = strnlen(hash_str, crypto_pwhash_STRBYTES);
    if (hlen >= crypto_pwhash_STRBYTES) {
        eucrypto_set_error("eucrypto_pw_needs_rehash: hash_str exceeds maximum length");
        return -1;
    }
    memset(hash_buf, 0, sizeof(hash_buf));
    memcpy(hash_buf, hash_str, hlen);
    int rc = crypto_pwhash_str_needs_rehash(hash_buf, opslimit, memlimit);
    sodium_memzero(hash_buf, sizeof(hash_buf));
    if (rc < 0) {
        eucrypto_set_error("eucrypto_pw_needs_rehash: malformed password hash");
        return -1;
    }
    return rc > 0 ? 1 : 0;
}

EUCRYPTO_API int eucrypto_derive_key(
    const char *pw,
    size_t pw_len,
    const uint8_t *salt,
    size_t salt_len,
    int level,
    uint8_t *out_key,
    size_t out_len
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (pw == NULL && pw_len > 0) {
        eucrypto_set_error("eucrypto_derive_key: password pointer is NULL with non-zero length");
        return -1;
    }
    if (salt == NULL || salt_len != crypto_pwhash_SALTBYTES) {
        eucrypto_set_error("eucrypto_derive_key: salt must be exactly 16 bytes");
        return -1;
    }
    if (out_key == NULL || out_len < crypto_pwhash_BYTES_MIN ||
        (unsigned long long)out_len > crypto_pwhash_BYTES_MAX) {
        eucrypto_set_error("eucrypto_derive_key: out_len must be >= 16 bytes");
        return -1;
    }
    unsigned long long opslimit = 0;
    size_t memlimit = 0;
    if (eucrypto_pw_params(level, &opslimit, &memlimit) != 0) {
        return -1;
    }
    const char *pw_ptr = pw != NULL ? pw : (const char *)k_empty_bytes;
    int rc = crypto_pwhash(
        out_key,
        (unsigned long long)out_len,
        pw_ptr,
        (unsigned long long)pw_len,
        salt,
        opslimit,
        memlimit,
        crypto_pwhash_ALG_ARGON2ID13
    );
    if (rc != 0) {
        sodium_memzero(out_key, out_len);
        eucrypto_set_error("eucrypto_derive_key: Argon2id KDF failed (out of memory?)");
        return -1;
    }
    return 0;
}

/* ============================================================================
 * Hashing & Streaming (64 KB buffer; *_file outputs lowercase hex or "")
 * ============================================================================ */
EUCRYPTO_API int eucrypto_sha256(
    const uint8_t *data,
    size_t len,
    uint8_t *out32
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out32 == NULL) {
        eucrypto_set_error("eucrypto_sha256: out32 is NULL");
        return -1;
    }
    if (data == NULL && len > 0) {
        eucrypto_set_error("eucrypto_sha256: data is NULL with non-zero length");
        return -1;
    }
    crypto_hash_sha256(out32, safe_ptr(data, len), (unsigned long long)len);
    return 0;
}

EUCRYPTO_API int eucrypto_sha256_file(
    const char *path,
    char *out_hex,
    size_t out_cap
) {
    eucrypto_clear_error();
    if (out_hex != NULL && out_cap > 0) {
        out_hex[0] = '\0';
    }
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out_hex == NULL || out_cap < crypto_hash_sha256_BYTES * 2u + 1u) {
        eucrypto_set_error("eucrypto_sha256_file: out_cap must be >= 65 bytes");
        return -1;
    }
    if (path == NULL || path[0] == '\0') {
        eucrypto_set_error("eucrypto_sha256_file: path is NULL or empty");
        return -1;
    }
    FILE *fp = eucrypto_fopen_utf8(path, "rb");
    if (fp == NULL) {
        eucrypto_set_error("eucrypto_sha256_file: failed to open file");
        return -1;
    }
    uint8_t *buf = (uint8_t *)malloc(EUCRYPTO_FILE_BUF_SIZE);
    if (buf == NULL) {
        fclose(fp);
        eucrypto_set_error("eucrypto_sha256_file: failed to allocate stream buffer");
        return -1;
    }
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    size_t nread = 0;
    while ((nread = fread(buf, 1, EUCRYPTO_FILE_BUF_SIZE, fp)) > 0) {
        crypto_hash_sha256_update(&st, buf, (unsigned long long)nread);
    }
    int io_err = ferror(fp);
    int close_err = fclose(fp);
    free(buf);
    if (io_err != 0 || close_err != 0) {
        sodium_memzero(&st, sizeof(st));
        eucrypto_set_error("eucrypto_sha256_file: I/O error reading file");
        return -1;
    }
    uint8_t digest[crypto_hash_sha256_BYTES];
    crypto_hash_sha256_final(&st, digest);
    sodium_bin2hex(out_hex, out_cap, digest, sizeof(digest));
    sodium_memzero(&st, sizeof(st));
    sodium_memzero(digest, sizeof(digest));
    return 0;
}

EUCRYPTO_API int eucrypto_sha512(
    const uint8_t *data,
    size_t len,
    uint8_t *out64
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out64 == NULL) {
        eucrypto_set_error("eucrypto_sha512: out64 is NULL");
        return -1;
    }
    if (data == NULL && len > 0) {
        eucrypto_set_error("eucrypto_sha512: data is NULL with non-zero length");
        return -1;
    }
    crypto_hash_sha512(out64, safe_ptr(data, len), (unsigned long long)len);
    return 0;
}

EUCRYPTO_API int eucrypto_sha512_file(
    const char *path,
    char *out_hex,
    size_t out_cap
) {
    eucrypto_clear_error();
    if (out_hex != NULL && out_cap > 0) {
        out_hex[0] = '\0';
    }
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out_hex == NULL || out_cap < crypto_hash_sha512_BYTES * 2u + 1u) {
        eucrypto_set_error("eucrypto_sha512_file: out_cap must be >= 129 bytes");
        return -1;
    }
    if (path == NULL || path[0] == '\0') {
        eucrypto_set_error("eucrypto_sha512_file: path is NULL or empty");
        return -1;
    }
    FILE *fp = eucrypto_fopen_utf8(path, "rb");
    if (fp == NULL) {
        eucrypto_set_error("eucrypto_sha512_file: failed to open file");
        return -1;
    }
    uint8_t *buf = (uint8_t *)malloc(EUCRYPTO_FILE_BUF_SIZE);
    if (buf == NULL) {
        fclose(fp);
        eucrypto_set_error("eucrypto_sha512_file: failed to allocate stream buffer");
        return -1;
    }
    crypto_hash_sha512_state st;
    crypto_hash_sha512_init(&st);
    size_t nread = 0;
    while ((nread = fread(buf, 1, EUCRYPTO_FILE_BUF_SIZE, fp)) > 0) {
        crypto_hash_sha512_update(&st, buf, (unsigned long long)nread);
    }
    int io_err = ferror(fp);
    int close_err = fclose(fp);
    free(buf);
    if (io_err != 0 || close_err != 0) {
        sodium_memzero(&st, sizeof(st));
        eucrypto_set_error("eucrypto_sha512_file: I/O error reading file");
        return -1;
    }
    uint8_t digest[crypto_hash_sha512_BYTES];
    crypto_hash_sha512_final(&st, digest);
    sodium_bin2hex(out_hex, out_cap, digest, sizeof(digest));
    sodium_memzero(&st, sizeof(st));
    sodium_memzero(digest, sizeof(digest));
    return 0;
}

EUCRYPTO_API int eucrypto_blake2b(
    const uint8_t *data,
    size_t len,
    const uint8_t *key,
    size_t key_len,
    uint8_t *out,
    size_t out_len
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out == NULL ||
        out_len < crypto_generichash_blake2b_BYTES_MIN ||
        out_len > crypto_generichash_blake2b_BYTES_MAX) {
        eucrypto_set_error("eucrypto_blake2b: out_len must be in 16..64");
        return -1;
    }
    if (data == NULL && len > 0) {
        eucrypto_set_error("eucrypto_blake2b: data is NULL with non-zero length");
        return -1;
    }
    if (key_len > crypto_generichash_blake2b_KEYBYTES_MAX) {
        eucrypto_set_error("eucrypto_blake2b: key_len must be <= 64");
        return -1;
    }
    if (key == NULL && key_len > 0) {
        eucrypto_set_error("eucrypto_blake2b: key is NULL with non-zero length");
        return -1;
    }
    const uint8_t *kptr = key_len > 0 ? key : NULL;
    int rc = crypto_generichash_blake2b(
        out,
        out_len,
        safe_ptr(data, len),
        (unsigned long long)len,
        kptr,
        key_len
    );
    if (rc != 0) {
        eucrypto_set_error("eucrypto_blake2b: hash failed");
        return -1;
    }
    return 0;
}

EUCRYPTO_API int eucrypto_blake2b_file(
    const char *path,
    const uint8_t *key,
    size_t key_len,
    size_t out_len,
    char *out_hex,
    size_t out_cap
) {
    eucrypto_clear_error();
    if (out_hex != NULL && out_cap > 0) {
        out_hex[0] = '\0';
    }
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out_len < crypto_generichash_blake2b_BYTES_MIN ||
        out_len > crypto_generichash_blake2b_BYTES_MAX) {
        eucrypto_set_error("eucrypto_blake2b_file: out_len must be in 16..64");
        return -1;
    }
    if (out_hex == NULL || out_cap < out_len * 2u + 1u) {
        eucrypto_set_error("eucrypto_blake2b_file: out_cap too small for hex output");
        return -1;
    }
    if (key_len > crypto_generichash_blake2b_KEYBYTES_MAX) {
        eucrypto_set_error("eucrypto_blake2b_file: key_len must be <= 64");
        return -1;
    }
    if (key == NULL && key_len > 0) {
        eucrypto_set_error("eucrypto_blake2b_file: key is NULL with non-zero length");
        return -1;
    }
    if (path == NULL || path[0] == '\0') {
        eucrypto_set_error("eucrypto_blake2b_file: path is NULL or empty");
        return -1;
    }
    FILE *fp = eucrypto_fopen_utf8(path, "rb");
    if (fp == NULL) {
        eucrypto_set_error("eucrypto_blake2b_file: failed to open file");
        return -1;
    }
    uint8_t *buf = (uint8_t *)malloc(EUCRYPTO_FILE_BUF_SIZE);
    if (buf == NULL) {
        fclose(fp);
        eucrypto_set_error("eucrypto_blake2b_file: failed to allocate stream buffer");
        return -1;
    }
    crypto_generichash_blake2b_state st;
    const uint8_t *kptr = key_len > 0 ? key : NULL;
    if (crypto_generichash_blake2b_init(&st, kptr, key_len, out_len) != 0) {
        free(buf);
        fclose(fp);
        eucrypto_set_error("eucrypto_blake2b_file: init failed");
        return -1;
    }
    size_t nread = 0;
    while ((nread = fread(buf, 1, EUCRYPTO_FILE_BUF_SIZE, fp)) > 0) {
        crypto_generichash_blake2b_update(&st, buf, (unsigned long long)nread);
    }
    int io_err = ferror(fp);
    int close_err = fclose(fp);
    free(buf);
    if (io_err != 0 || close_err != 0) {
        sodium_memzero(&st, sizeof(st));
        eucrypto_set_error("eucrypto_blake2b_file: I/O error reading file");
        return -1;
    }
    uint8_t digest[crypto_generichash_blake2b_BYTES_MAX];
    crypto_generichash_blake2b_final(&st, digest, out_len);
    sodium_bin2hex(out_hex, out_cap, digest, out_len);
    sodium_memzero(&st, sizeof(st));
    sodium_memzero(digest, sizeof(digest));
    return 0;
}

/* ============================================================================
 * HMAC (multipart for arbitrary key lengths) & Constant-Time Compare
 * ============================================================================ */
EUCRYPTO_API int eucrypto_hmac_sha256(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t *out32
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out32 == NULL) {
        eucrypto_set_error("eucrypto_hmac_sha256: out32 is NULL");
        return -1;
    }
    if ((key == NULL && key_len > 0) || (data == NULL && data_len > 0)) {
        eucrypto_set_error("eucrypto_hmac_sha256: NULL input with non-zero length");
        return -1;
    }
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, safe_ptr(key, key_len), key_len);
    if (data_len > 0) {
        crypto_auth_hmacsha256_update(&st, data, (unsigned long long)data_len);
    }
    crypto_auth_hmacsha256_final(&st, out32);
    sodium_memzero(&st, sizeof(st));
    return 0;
}

EUCRYPTO_API int eucrypto_hmac_sha512(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *data,
    size_t data_len,
    uint8_t *out64
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (out64 == NULL) {
        eucrypto_set_error("eucrypto_hmac_sha512: out64 is NULL");
        return -1;
    }
    if ((key == NULL && key_len > 0) || (data == NULL && data_len > 0)) {
        eucrypto_set_error("eucrypto_hmac_sha512: NULL input with non-zero length");
        return -1;
    }
    crypto_auth_hmacsha512_state st;
    crypto_auth_hmacsha512_init(&st, safe_ptr(key, key_len), key_len);
    if (data_len > 0) {
        crypto_auth_hmacsha512_update(&st, data, (unsigned long long)data_len);
    }
    crypto_auth_hmacsha512_final(&st, out64);
    sodium_memzero(&st, sizeof(st));
    return 0;
}

EUCRYPTO_API int eucrypto_memcmp(
    const uint8_t *a,
    size_t len_a,
    const uint8_t *b,
    size_t len_b
) {
    eucrypto_clear_error();
    if (len_a != len_b) {
        return 0;
    }
    if (len_a == 0) {
        return 1;
    }
    if (a == NULL || b == NULL) {
        return 0;
    }
    return sodium_memcmp(a, b, len_a) == 0 ? 1 : 0;
}

/* ============================================================================
 * AEAD (XChaCha20-Poly1305 IETF)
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
) {
    eucrypto_clear_error();
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (key32 == NULL || key_len != crypto_aead_xchacha20poly1305_ietf_KEYBYTES) {
        eucrypto_set_error("eucrypto_aead_encrypt: key must be exactly 32 bytes");
        return -1;
    }
    if ((plaintext == NULL && pt_len > 0) || (aad == NULL && aad_len > 0)) {
        eucrypto_set_error("eucrypto_aead_encrypt: NULL input with non-zero length");
        return -1;
    }
    if (pt_len > SIZE_MAX - EUCRYPTO_AEAD_OVERHEAD) {
        eucrypto_set_error("eucrypto_aead_encrypt: plaintext length overflow");
        return -1;
    }
    size_t needed = pt_len + EUCRYPTO_AEAD_OVERHEAD;
    if (out == NULL || out_cap < needed) {
        eucrypto_set_error("eucrypto_aead_encrypt: output buffer too small");
        return -1;
    }

    uint8_t nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    randombytes_buf(nonce, sizeof(nonce));
    memcpy(out, nonce, sizeof(nonce));

    unsigned long long ct_len = 0;
    int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        out + sizeof(nonce),
        &ct_len,
        safe_ptr(plaintext, pt_len),
        (unsigned long long)pt_len,
        aad_len > 0 ? aad : NULL,
        (unsigned long long)aad_len,
        NULL,
        nonce,
        key32
    );
    sodium_memzero(nonce, sizeof(nonce));
    if (rc != 0) {
        sodium_memzero(out, needed);
        eucrypto_set_error("eucrypto_aead_encrypt: encryption failed");
        return -1;
    }
    if (out_len != NULL) {
        *out_len = (size_t)ct_len + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    }
    return 0;
}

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
) {
    eucrypto_clear_error();
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (key32 == NULL || key_len != crypto_aead_xchacha20poly1305_ietf_KEYBYTES) {
        eucrypto_set_error("eucrypto_aead_decrypt: key must be exactly 32 bytes");
        return -1;
    }
    if (blob == NULL || blob_len < EUCRYPTO_AEAD_OVERHEAD) {
        eucrypto_set_error("eucrypto_aead_decrypt: ciphertext must be at least 40 bytes");
        return -1;
    }
    if (aad == NULL && aad_len > 0) {
        eucrypto_set_error("eucrypto_aead_decrypt: aad is NULL with non-zero length");
        return -1;
    }
    size_t pt_expected = blob_len - EUCRYPTO_AEAD_OVERHEAD;
    if (out_cap < pt_expected || (out == NULL && pt_expected > 0)) {
        eucrypto_set_error("eucrypto_aead_decrypt: output buffer too small");
        return -1;
    }

    uint8_t scratch = 0;
    uint8_t *dst = out != NULL ? out : &scratch;
    unsigned long long pt_len = 0;
    int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        dst,
        &pt_len,
        NULL,
        blob + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
        (unsigned long long)(blob_len - crypto_aead_xchacha20poly1305_ietf_NPUBBYTES),
        aad_len > 0 ? aad : NULL,
        (unsigned long long)aad_len,
        blob,
        key32
    );
    if (rc != 0) {
        if (out != NULL && pt_expected > 0) {
            sodium_memzero(out, pt_expected);
        }
        eucrypto_set_error("eucrypto_aead_decrypt: authentication failed");
        return -1;
    }
    if (out_len != NULL) {
        *out_len = (size_t)pt_len;
    }
    return 0;
}

/* ============================================================================
 * Ed25519 Detached Signatures
 * ============================================================================ */
EUCRYPTO_API int eucrypto_sign_keypair(
    uint8_t *pk32,
    size_t pk_len,
    uint8_t *sk64,
    size_t sk_len
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (pk32 == NULL || pk_len != crypto_sign_PUBLICKEYBYTES ||
        sk64 == NULL || sk_len != crypto_sign_SECRETKEYBYTES) {
        eucrypto_set_error("eucrypto_sign_keypair: pk must be 32 bytes and sk must be 64 bytes");
        return -1;
    }
    if (crypto_sign_keypair(pk32, sk64) != 0) {
        sodium_memzero(sk64, sk_len);
        eucrypto_set_error("eucrypto_sign_keypair: key generation failed");
        return -1;
    }
    return 0;
}

EUCRYPTO_API int eucrypto_sign(
    const uint8_t *sk64,
    size_t sk_len,
    const uint8_t *msg,
    size_t msg_len,
    uint8_t *sig64,
    size_t sig_len
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (sk64 == NULL || sk_len != crypto_sign_SECRETKEYBYTES) {
        eucrypto_set_error("eucrypto_sign: secret key must be 64 bytes");
        return -1;
    }
    if (sig64 == NULL || sig_len != crypto_sign_BYTES) {
        eucrypto_set_error("eucrypto_sign: signature buffer must be 64 bytes");
        return -1;
    }
    if (msg == NULL && msg_len > 0) {
        eucrypto_set_error("eucrypto_sign: msg is NULL with non-zero length");
        return -1;
    }
    if (crypto_sign_detached(sig64, NULL, safe_ptr(msg, msg_len),
                             (unsigned long long)msg_len, sk64) != 0) {
        eucrypto_set_error("eucrypto_sign: signing failed");
        return -1;
    }
    return 0;
}

EUCRYPTO_API int eucrypto_verify(
    const uint8_t *pk32,
    size_t pk_len,
    const uint8_t *msg,
    size_t msg_len,
    const uint8_t *sig64,
    size_t sig_len
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (pk32 == NULL || pk_len != crypto_sign_PUBLICKEYBYTES) {
        eucrypto_set_error("eucrypto_verify: public key must be 32 bytes");
        return -1;
    }
    if (sig64 == NULL || sig_len != crypto_sign_BYTES) {
        eucrypto_set_error("eucrypto_verify: signature must be 64 bytes");
        return -1;
    }
    if (msg == NULL && msg_len > 0) {
        eucrypto_set_error("eucrypto_verify: msg is NULL with non-zero length");
        return -1;
    }
    return crypto_sign_verify_detached(sig64, safe_ptr(msg, msg_len),
                                       (unsigned long long)msg_len, pk32) == 0 ? 1 : 0;
}

/* ============================================================================
 * Encodings
 * ============================================================================ */
EUCRYPTO_API int eucrypto_hex_encode(
    const uint8_t *bin,
    size_t bin_len,
    char *out_hex,
    size_t out_cap
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (bin == NULL && bin_len > 0) {
        eucrypto_set_error("eucrypto_hex_encode: bin is NULL with non-zero length");
        return -1;
    }
    if (bin_len > (SIZE_MAX - 1u) / 2u) {
        eucrypto_set_error("eucrypto_hex_encode: length overflow");
        return -1;
    }
    size_t needed = bin_len * 2u + 1u;
    if (out_hex == NULL || out_cap < needed) {
        eucrypto_set_error("eucrypto_hex_encode: output buffer too small");
        return -1;
    }
    sodium_bin2hex(out_hex, out_cap, safe_ptr(bin, bin_len), bin_len);
    return 0;
}

EUCRYPTO_API int eucrypto_hex_decode(
    const char *hex,
    size_t hex_len,
    uint8_t *out_bin,
    size_t out_cap,
    size_t *out_len
) {
    eucrypto_clear_error();
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (hex == NULL && hex_len > 0) {
        eucrypto_set_error("eucrypto_hex_decode: hex is NULL with non-zero length");
        return -1;
    }
    if (hex_len == 0) {
        return 0;
    }
    if ((hex_len & 1u) != 0) {
        eucrypto_set_error("eucrypto_hex_decode: hex string must have even length");
        return -1;
    }
    size_t needed = hex_len / 2u;
    if (out_bin == NULL || out_cap < needed) {
        eucrypto_set_error("eucrypto_hex_decode: output buffer too small");
        return -1;
    }
    size_t actual_len = 0;
    const char *hex_end = NULL;
    if (sodium_hex2bin(out_bin, out_cap, hex, hex_len, NULL, &actual_len, &hex_end) != 0 ||
        hex_end != hex + hex_len) {
        sodium_memzero(out_bin, needed);
        eucrypto_set_error("eucrypto_hex_decode: invalid hex character");
        return -1;
    }
    if (out_len != NULL) {
        *out_len = actual_len;
    }
    return 0;
}

EUCRYPTO_API size_t eucrypto_base64_encoded_len(size_t bin_len, int urlsafe_nopad) {
    int variant = urlsafe_nopad
        ? sodium_base64_VARIANT_URLSAFE_NO_PADDING
        : sodium_base64_VARIANT_ORIGINAL;
    return sodium_base64_encoded_len(bin_len, variant);
}

static int eucrypto_b64_encode_impl(
    const uint8_t *bin,
    size_t bin_len,
    char *out,
    size_t out_cap,
    int variant,
    const char *fn_name
) {
    eucrypto_clear_error();
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (bin == NULL && bin_len > 0) {
        eucrypto_set_error(fn_name);
        return -1;
    }
    size_t needed = sodium_base64_encoded_len(bin_len, variant);
    if (out == NULL || out_cap < needed) {
        eucrypto_set_error(fn_name);
        return -1;
    }
    sodium_bin2base64(out, out_cap, safe_ptr(bin, bin_len), bin_len, variant);
    return 0;
}

static int eucrypto_b64_decode_impl(
    const char *b64,
    size_t b64_len,
    uint8_t *out_bin,
    size_t out_cap,
    size_t *out_len,
    int variant,
    const char *err_msg
) {
    eucrypto_clear_error();
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (eucrypto_ensure_init() != 0) {
        return -1;
    }
    if (b64 == NULL && b64_len > 0) {
        eucrypto_set_error(err_msg);
        return -1;
    }
    if (b64_len == 0) {
        return 0;
    }
    uint8_t scratch = 0;
    uint8_t *dst = out_bin != NULL ? out_bin : &scratch;
    size_t actual_len = 0;
    const char *b64_end = NULL;
    if (sodium_base642bin(dst, out_cap, b64, b64_len, NULL,
                          &actual_len, &b64_end, variant) != 0 ||
        b64_end != b64 + b64_len) {
        if (out_bin != NULL && out_cap > 0) {
            sodium_memzero(out_bin, out_cap);
        }
        eucrypto_set_error(err_msg);
        return -1;
    }
    if (out_len != NULL) {
        *out_len = actual_len;
    }
    return 0;
}

EUCRYPTO_API int eucrypto_base64_encode(
    const uint8_t *bin,
    size_t bin_len,
    char *out,
    size_t out_cap
) {
    return eucrypto_b64_encode_impl(
        bin, bin_len, out, out_cap,
        sodium_base64_VARIANT_ORIGINAL,
        "eucrypto_base64_encode: invalid arguments or output buffer too small"
    );
}

EUCRYPTO_API int eucrypto_base64_decode(
    const char *b64,
    size_t b64_len,
    uint8_t *out_bin,
    size_t out_cap,
    size_t *out_len
) {
    return eucrypto_b64_decode_impl(
        b64, b64_len, out_bin, out_cap, out_len,
        sodium_base64_VARIANT_ORIGINAL,
        "eucrypto_base64_decode: invalid base64 input or output buffer too small"
    );
}

EUCRYPTO_API int eucrypto_base64url_encode(
    const uint8_t *bin,
    size_t bin_len,
    char *out,
    size_t out_cap
) {
    return eucrypto_b64_encode_impl(
        bin, bin_len, out, out_cap,
        sodium_base64_VARIANT_URLSAFE_NO_PADDING,
        "eucrypto_base64url_encode: invalid arguments or output buffer too small"
    );
}

EUCRYPTO_API int eucrypto_base64url_decode(
    const char *b64,
    size_t b64_len,
    uint8_t *out_bin,
    size_t out_cap,
    size_t *out_len
) {
    return eucrypto_b64_decode_impl(
        b64, b64_len, out_bin, out_cap, out_len,
        sodium_base64_VARIANT_URLSAFE_NO_PADDING,
        "eucrypto_base64url_decode: invalid base64url input or output buffer too small"
    );
}
