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
 * Diagnostics & Lifecycle
 * ============================================================================ */

/**
 * Returns the eu-crypto library version string (static, never NULL).
 */
EUCRYPTO_API const char *eucrypto_version(void);

/**
 * Returns the last error message recorded on the calling thread (never NULL).
 * Returns "" if no error has occurred on this thread.
 */
EUCRYPTO_API const char *eucrypto_last_error(void);

/**
 * Explicitly initializes the underlying libsodium runtime in a thread-safe
 * manner (pthread_once on POSIX, InitOnceExecuteOnce on Windows).
 *
 * All other eucrypto_* functions call this automatically, so calling it
 * explicitly is optional.
 *
 * Returns 0 on success, -1 on failure (check eucrypto_last_error()).
 */
EUCRYPTO_API int eucrypto_init(void);

#ifdef __cplusplus
}
#endif

#endif /* EUCRYPTO_H */
