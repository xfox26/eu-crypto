#include "eucrypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <pthread.h>
#endif

#define NUM_THREADS 8

static int g_failures = 0;

static void check_true(int cond, const char *msg) {
    if (!cond) {
        fprintf(stderr, "FAIL: %s\n", msg);
        g_failures++;
    }
}

#if defined(_WIN32)
static DWORD WINAPI init_worker(LPVOID arg) {
    int *status = (int *)arg;
    if (eucrypto_init() != 0) {
        *status = -1;
        return 1;
    }
    if (eucrypto_last_error()[0] != '\0') {
        *status = -2;
        return 1;
    }
    *status = 0;
    return 0;
}
#else
static void *init_worker(void *arg) {
    int *status = (int *)arg;
    if (eucrypto_init() != 0) {
        *status = -1;
        return NULL;
    }
    if (eucrypto_last_error()[0] != '\0') {
        *status = -2;
        return NULL;
    }
    *status = 0;
    return NULL;
}
#endif

int main(void) {
    const char *ver = eucrypto_version();
    check_true(ver != NULL && ver[0] != '\0', "eucrypto_version() non-empty");
    printf("eu-crypto version: %s\n", ver ? ver : "(null)");

    const char *err0 = eucrypto_last_error();
    check_true(err0 != NULL && err0[0] == '\0', "initial last_error empty");

    /* Launch concurrent threads calling eucrypto_init() simultaneously */
    int results[NUM_THREADS];
    memset(results, 0xFF, sizeof(results));

#if defined(_WIN32)
    HANDLE threads[NUM_THREADS];
    for (int i = 0; i < NUM_THREADS; i++) {
        threads[i] = CreateThread(NULL, 0, init_worker, &results[i], 0, NULL);
        check_true(threads[i] != NULL, "CreateThread succeeded");
    }
    for (int i = 0; i < NUM_THREADS; i++) {
        if (threads[i] != NULL) {
            WaitForSingleObject(threads[i], INFINITE);
            CloseHandle(threads[i]);
        }
        check_true(results[i] == 0, "worker eucrypto_init() succeeded");
    }
#else
    pthread_t threads[NUM_THREADS];
    for (int i = 0; i < NUM_THREADS; i++) {
        check_true(pthread_create(&threads[i], NULL, init_worker, &results[i]) == 0,
                   "pthread_create succeeded");
    }
    for (int i = 0; i < NUM_THREADS; i++) {
        pthread_join(threads[i], NULL);
        check_true(results[i] == 0, "worker eucrypto_init() succeeded");
    }
#endif

    /* Idempotent subsequent init calls */
    check_true(eucrypto_init() == 0, "repeat eucrypto_init() #1");
    check_true(eucrypto_init() == 0, "repeat eucrypto_init() #2");
    check_true(eucrypto_last_error()[0] == '\0', "last_error still empty");

    if (g_failures == 0) {
        printf("PASS: test_eucrypto (Phase 1 smoke)\n");
        return 0;
    }
    fprintf(stderr, "FAIL: %d check(s) failed\n", g_failures);
    return 1;
}
