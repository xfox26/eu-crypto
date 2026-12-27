#include "eucrypto.h"

#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef EUCRYPTO_VERSION_STR
#define EUCRYPTO_VERSION_STR "0.1.0-dev"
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

#define EUCRYPTO_ERRMSG_CAP 512

typedef struct {
    char errmsg[EUCRYPTO_ERRMSG_CAP];
} eucrypto_tls_t;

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
 * UTF-8 file opener helper (used by *_file hash routines in Phase 2, [RISK-084])
 * ============================================================================ */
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
 * Public Phase 1 API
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
