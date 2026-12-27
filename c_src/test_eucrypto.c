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
        fprintf(stderr, "FAIL: %s (last_error='%s')\n", msg, eucrypto_last_error());
        g_failures++;
    }
}

static void check_streq(const char *actual, const char *expected, const char *msg) {
    if (actual == NULL || strcmp(actual, expected) != 0) {
        fprintf(stderr, "FAIL: %s\n  expected: %s\n  actual:   %s\n",
                msg, expected, actual ? actual : "(null)");
        g_failures++;
    }
}

/* ============================================================================
 * Multi-threaded worker (init race + parallel crypto + isolated TLS errors)
 * ============================================================================ */
static int run_worker_ops(int id) {
    if (eucrypto_init() != 0) {
        return -1;
    }

    uint8_t msg[32];
    uint8_t key[EUCRYPTO_AEAD_KEYBYTES];
    uint8_t hash[EUCRYPTO_SHA256_BYTES];
    uint8_t blob[32 + EUCRYPTO_AEAD_OVERHEAD];
    uint8_t pt[32];
    uint8_t pk[EUCRYPTO_SIGN_PKBYTES];
    uint8_t sk[EUCRYPTO_SIGN_SKBYTES];
    uint8_t sig[EUCRYPTO_SIGN_BYTES];
    size_t blob_len = 0, pt_len = 0;

    if (eucrypto_random_bytes(msg, sizeof(msg)) != 0) return -2;
    if (eucrypto_random_bytes(key, sizeof(key)) != 0) return -3;
    if (eucrypto_sha256(msg, sizeof(msg), hash) != 0) return -4;

    if (eucrypto_aead_encrypt(key, sizeof(key), msg, sizeof(msg),
                              (const uint8_t *)"aad", 3,
                              blob, sizeof(blob), &blob_len) != 0) return -5;
    if (blob_len != sizeof(blob)) return -6;
    if (eucrypto_aead_decrypt(key, sizeof(key), blob, blob_len,
                              (const uint8_t *)"aad", 3,
                              pt, sizeof(pt), &pt_len) != 0) return -7;
    if (eucrypto_memcmp(msg, sizeof(msg), pt, pt_len) != 1) return -8;

    if (eucrypto_sign_keypair(pk, sizeof(pk), sk, sizeof(sk)) != 0) return -9;
    if (eucrypto_sign(sk, sizeof(sk), msg, sizeof(msg), sig, sizeof(sig)) != 0) return -10;
    if (eucrypto_verify(pk, sizeof(pk), msg, sizeof(msg), sig, sizeof(sig)) != 1) return -11;

    /* Trigger a per-thread error on odd threads and confirm it stays isolated */
    if ((id & 1) != 0) {
        if (eucrypto_blake2b(msg, sizeof(msg), NULL, 0, hash, 8) != -1) return -12;
        if (eucrypto_last_error()[0] == '\0') return -13;
        /* Next valid call clears this thread's error */
        if (eucrypto_sha256(msg, sizeof(msg), hash) != 0) return -14;
        if (eucrypto_last_error()[0] != '\0') return -15;
    } else {
        if (eucrypto_last_error()[0] != '\0') return -16;
    }
    return 0;
}

#if defined(_WIN32)
static DWORD WINAPI worker_entry(LPVOID arg) {
    int *slot = (int *)arg;
    *slot = run_worker_ops(*slot);
    return 0;
}
#else
static void *worker_entry(void *arg) {
    int *slot = (int *)arg;
    *slot = run_worker_ops(*slot);
    return NULL;
}
#endif

static void test_threaded_ops(void) {
    int slots[NUM_THREADS];
    for (int i = 0; i < NUM_THREADS; i++) {
        slots[i] = i;
    }
#if defined(_WIN32)
    HANDLE threads[NUM_THREADS];
    for (int i = 0; i < NUM_THREADS; i++) {
        threads[i] = CreateThread(NULL, 0, worker_entry, &slots[i], 0, NULL);
        check_true(threads[i] != NULL, "CreateThread");
    }
    for (int i = 0; i < NUM_THREADS; i++) {
        if (threads[i] != NULL) {
            WaitForSingleObject(threads[i], INFINITE);
            CloseHandle(threads[i]);
        }
        check_true(slots[i] == 0, "worker thread ops");
    }
#else
    pthread_t threads[NUM_THREADS];
    for (int i = 0; i < NUM_THREADS; i++) {
        check_true(pthread_create(&threads[i], NULL, worker_entry, &slots[i]) == 0,
                   "pthread_create");
    }
    for (int i = 0; i < NUM_THREADS; i++) {
        pthread_join(threads[i], NULL);
        check_true(slots[i] == 0, "worker thread ops");
    }
#endif
}

static void test_hashes_and_vectors(void) {
    const uint8_t *abc = (const uint8_t *)"abc";
    uint8_t d32[32], d64[64];
    char hex[129];

    /* SHA-256("abc") — NIST FIPS 180-4 */
    check_true(eucrypto_sha256(abc, 3, d32) == 0, "sha256('abc')");
    check_true(eucrypto_hex_encode(d32, 32, hex, sizeof(hex)) == 0, "hex_encode sha256");
    check_streq(hex,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "SHA-256('abc') vector");

    /* SHA-256("") */
    check_true(eucrypto_sha256(NULL, 0, d32) == 0, "sha256('')");
    check_true(eucrypto_hex_encode(d32, 32, hex, sizeof(hex)) == 0, "hex_encode sha256 empty");
    check_streq(hex,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "SHA-256('') vector");

    /* SHA-512("abc") — NIST FIPS 180-4 */
    check_true(eucrypto_sha512(abc, 3, d64) == 0, "sha512('abc')");
    check_true(eucrypto_hex_encode(d64, 64, hex, sizeof(hex)) == 0, "hex_encode sha512");
    check_streq(hex,
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                "SHA-512('abc') vector");

    /* BLAKE2b-512("abc") — RFC 7693 Appendix A */
    check_true(eucrypto_blake2b(abc, 3, NULL, 0, d64, 64) == 0, "blake2b-512('abc')");
    check_true(eucrypto_hex_encode(d64, 64, hex, sizeof(hex)) == 0, "hex_encode blake2b");
    check_streq(hex,
                "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
                "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
                "BLAKE2b-512('abc') vector");

    /* BLAKE2b keyed & invalid out_len bounds */
    uint8_t bkey[16];
    memset(bkey, 0x42, sizeof(bkey));
    check_true(eucrypto_blake2b(abc, 3, bkey, sizeof(bkey), d32, 32) == 0, "blake2b keyed");
    check_true(eucrypto_blake2b(abc, 3, NULL, 0, d32, 15) == -1, "blake2b out_len=15 rejected");
    check_true(eucrypto_blake2b(abc, 3, NULL, 0, d64, 65) == -1, "blake2b out_len=65 rejected");
    check_true(eucrypto_blake2b(abc, 3, (const uint8_t *)"k", 65, d32, 32) == -1,
               "blake2b key_len=65 rejected");
}

static void test_file_hashing(void) {
    /* Create a >64KB temp file to exercise multi-chunk streaming */
    const char *path = "eucrypto_test_stream.bin";
    FILE *fp = fopen(path, "wb");
    check_true(fp != NULL, "fopen temp file");
    if (fp == NULL) return;

    const size_t total = 150000;
    uint8_t *data = (uint8_t *)malloc(total);
    check_true(data != NULL, "malloc stream payload");
    if (data == NULL) {
        fclose(fp);
        remove(path);
        return;
    }
    for (size_t i = 0; i < total; i++) {
        data[i] = (uint8_t)((i * 31u + 7u) & 0xFFu);
    }
    fwrite(data, 1, total, fp);
    fclose(fp);

    uint8_t s256[32], s512[64], b32[32];
    char hex_mem[129], hex_file[129];

    check_true(eucrypto_sha256(data, total, s256) == 0, "sha256 mem");
    check_true(eucrypto_hex_encode(s256, 32, hex_mem, sizeof(hex_mem)) == 0, "hex s256");
    check_true(eucrypto_sha256_file(path, hex_file, sizeof(hex_file)) == 0, "sha256_file");
    check_streq(hex_file, hex_mem, "sha256_file matches mem");

    check_true(eucrypto_sha512(data, total, s512) == 0, "sha512 mem");
    check_true(eucrypto_hex_encode(s512, 64, hex_mem, sizeof(hex_mem)) == 0, "hex s512");
    check_true(eucrypto_sha512_file(path, hex_file, sizeof(hex_file)) == 0, "sha512_file");
    check_streq(hex_file, hex_mem, "sha512_file matches mem");

    const uint8_t *bkey = (const uint8_t *)"stream-key-123";
    check_true(eucrypto_blake2b(data, total, bkey, strlen((const char *)bkey), b32, 32) == 0,
               "blake2b keyed mem");
    check_true(eucrypto_hex_encode(b32, 32, hex_mem, sizeof(hex_mem)) == 0, "hex blake2b");
    check_true(eucrypto_blake2b_file(path, bkey, strlen((const char *)bkey),
                                     32, hex_file, sizeof(hex_file)) == 0,
               "blake2b_file keyed");
    check_streq(hex_file, hex_mem, "blake2b_file keyed matches mem");

    /* Missing file produces "" and returns -1 */
    strcpy(hex_file, "dirty");
    check_true(eucrypto_sha256_file("nonexistent_eucrypto_file.xyz",
                                    hex_file, sizeof(hex_file)) == -1,
               "sha256_file missing returns -1");
    check_streq(hex_file, "", "sha256_file missing clears out_hex");

    free(data);
    remove(path);
}

static void test_hmac_and_memcmp(void) {
    /* RFC 4231 Test Case 2 (short key "Jefe") */
    const uint8_t *key2 = (const uint8_t *)"Jefe";
    const uint8_t *data2 = (const uint8_t *)"what do ya want for nothing?";
    uint8_t mac32[32], mac64[64];
    char hex[129];

    check_true(eucrypto_hmac_sha256(key2, 4, data2, 28, mac32) == 0, "hmac_sha256 TC2");
    check_true(eucrypto_hex_encode(mac32, 32, hex, sizeof(hex)) == 0, "hex hmac256 TC2");
    check_streq(hex,
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                "RFC 4231 HMAC-SHA256 TC2");

    check_true(eucrypto_hmac_sha512(key2, 4, data2, 28, mac64) == 0, "hmac_sha512 TC2");
    check_true(eucrypto_hex_encode(mac64, 64, hex, sizeof(hex)) == 0, "hex hmac512 TC2");
    check_streq(hex,
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554"
                "9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
                "RFC 4231 HMAC-SHA512 TC2");

    /* RFC 4231 Test Case 6 (long key: 131 bytes of 0xaa -> verifies multipart HMAC) */
    uint8_t long_key[131];
    memset(long_key, 0xAA, sizeof(long_key));
    const uint8_t *data6 = (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First";

    check_true(eucrypto_hmac_sha256(long_key, sizeof(long_key), data6, 54, mac32) == 0,
               "hmac_sha256 TC6 long key");
    check_true(eucrypto_hex_encode(mac32, 32, hex, sizeof(hex)) == 0, "hex hmac256 TC6");
    check_streq(hex,
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "RFC 4231 HMAC-SHA256 TC6 (131B key)");

    check_true(eucrypto_hmac_sha512(long_key, sizeof(long_key), data6, 54, mac64) == 0,
               "hmac_sha512 TC6 long key");
    check_true(eucrypto_hex_encode(mac64, 64, hex, sizeof(hex)) == 0, "hex hmac512 TC6");
    check_streq(hex,
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352"
                "6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
                "RFC 4231 HMAC-SHA512 TC6 (131B key)");

    /* Constant-time compare */
    const uint8_t *a = (const uint8_t *)"hello";
    const uint8_t *b = (const uint8_t *)"hello";
    const uint8_t *c = (const uint8_t *)"hell!";
    check_true(eucrypto_memcmp(a, 5, b, 5) == 1, "memcmp equal");
    check_true(eucrypto_memcmp(a, 5, c, 5) == 0, "memcmp diff");
    check_true(eucrypto_memcmp(a, 5, b, 4) == 0, "memcmp length mismatch");
    check_true(eucrypto_memcmp(NULL, 0, NULL, 0) == 1, "memcmp empty");
}

static void test_argon2id(void) {
    /* Password with embedded NUL byte! */
    const char pw1[] = "s3cr3t\0after_nul_A";
    const char pw2[] = "s3cr3t\0after_nul_B";
    const size_t pw_len = sizeof(pw1) - 1;
    char hash[EUCRYPTO_PW_STRBYTES];

    check_true(eucrypto_pw_hash(pw1, pw_len, EUCRYPTO_PW_INTERACTIVE, hash, sizeof(hash)) == 0,
               "pw_hash INTERACTIVE with NUL");
    check_true(eucrypto_pw_verify(hash, pw1, pw_len) == 1, "pw_verify matching NUL pw");
    check_true(eucrypto_pw_verify(hash, pw2, pw_len) == 0, "pw_verify rejects diff after NUL");
    check_true(eucrypto_pw_verify(hash, pw1, 6) == 0, "pw_verify rejects truncated pw");
    check_true(eucrypto_pw_needs_rehash(hash, EUCRYPTO_PW_INTERACTIVE) == 0,
               "needs_rehash INTERACTIVE == 0");
    check_true(eucrypto_pw_needs_rehash(hash, EUCRYPTO_PW_MODERATE) == 1,
               "needs_rehash MODERATE == 1");
    /* Verify constant mapping for SENSITIVE without allocating 1 GiB RAM ([RISK-085]) */
    check_true(eucrypto_pw_needs_rehash(hash, EUCRYPTO_PW_SENSITIVE) == 1,
               "needs_rehash SENSITIVE == 1");
    check_true(eucrypto_pw_hash(pw1, pw_len, 99, hash, sizeof(hash)) == -1,
               "pw_hash invalid level rejected");

    /* KDF (derive_key) determinism with salt */
    uint8_t salt[EUCRYPTO_SALTBYTES];
    uint8_t k1[32], k2[32];
    check_true(eucrypto_salt(salt, sizeof(salt)) == 0, "eucrypto_salt");
    check_true(eucrypto_derive_key(pw1, pw_len, salt, sizeof(salt),
                                   EUCRYPTO_PW_INTERACTIVE, k1, sizeof(k1)) == 0,
               "derive_key #1");
    check_true(eucrypto_derive_key(pw1, pw_len, salt, sizeof(salt),
                                   EUCRYPTO_PW_INTERACTIVE, k2, sizeof(k2)) == 0,
               "derive_key #2");
    check_true(eucrypto_memcmp(k1, sizeof(k1), k2, sizeof(k2)) == 1, "derive_key deterministic");
    check_true(eucrypto_derive_key(pw2, pw_len, salt, sizeof(salt),
                                   EUCRYPTO_PW_INTERACTIVE, k2, sizeof(k2)) == 0,
               "derive_key diff pw");
    check_true(eucrypto_memcmp(k1, sizeof(k1), k2, sizeof(k2)) == 0,
               "derive_key distinguishes embedded NUL");
    check_true(eucrypto_derive_key(pw1, pw_len, salt, 15,
                                   EUCRYPTO_PW_INTERACTIVE, k2, sizeof(k2)) == -1,
               "derive_key rejects bad salt_len");
    check_true(eucrypto_derive_key(pw1, pw_len, salt, sizeof(salt),
                                   EUCRYPTO_PW_INTERACTIVE, k2, 15) == -1,
               "derive_key rejects out_len < 16");
}

static void test_aead_and_ed25519(void) {
    uint8_t key[EUCRYPTO_AEAD_KEYBYTES];
    check_true(eucrypto_random_bytes(key, sizeof(key)) == 0, "aead keygen");

    const uint8_t *pt = (const uint8_t *)"Hello Threaded Euphoria AEAD!";
    size_t pt_in_len = strlen((const char *)pt);
    const uint8_t *aad = (const uint8_t *)"hdr-v1";
    uint8_t blob[128], out[128];
    size_t blob_len = 0, out_len = 0;

    check_true(eucrypto_aead_encrypt(key, sizeof(key), pt, pt_in_len,
                                     aad, 6, blob, sizeof(blob), &blob_len) == 0,
               "aead encrypt");
    check_true(blob_len == pt_in_len + EUCRYPTO_AEAD_OVERHEAD, "aead blob len");
    check_true(eucrypto_aead_decrypt(key, sizeof(key), blob, blob_len,
                                     aad, 6, out, sizeof(out), &out_len) == 0,
               "aead decrypt");
    check_true(eucrypto_memcmp(pt, pt_in_len, out, out_len) == 1, "aead roundtrip");

    /* Tamper AAD, nonce, ciphertext/tag */
    check_true(eucrypto_aead_decrypt(key, sizeof(key), blob, blob_len,
                                     (const uint8_t *)"hdr-v2", 6,
                                     out, sizeof(out), &out_len) == -1,
               "aead rejects bad AAD");
    blob[0] ^= 0x01;
    check_true(eucrypto_aead_decrypt(key, sizeof(key), blob, blob_len,
                                     aad, 6, out, sizeof(out), &out_len) == -1,
               "aead rejects tampered nonce");
    blob[0] ^= 0x01;
    blob[blob_len - 1] ^= 0x80;
    check_true(eucrypto_aead_decrypt(key, sizeof(key), blob, blob_len,
                                     aad, 6, out, sizeof(out), &out_len) == -1,
               "aead rejects tampered tag");
    check_true(eucrypto_aead_decrypt(key, sizeof(key), blob, 39,
                                     aad, 6, out, sizeof(out), &out_len) == -1,
               "aead rejects len < 40");

    /* Empty plaintext round-trip */
    check_true(eucrypto_aead_encrypt(key, sizeof(key), NULL, 0, NULL, 0,
                                     blob, sizeof(blob), &blob_len) == 0,
               "aead encrypt empty");
    check_true(blob_len == EUCRYPTO_AEAD_OVERHEAD, "aead empty blob len == 40");
    check_true(eucrypto_aead_decrypt(key, sizeof(key), blob, blob_len, NULL, 0,
                                     out, sizeof(out), &out_len) == 0,
               "aead decrypt empty");
    check_true(out_len == 0, "aead empty pt_len == 0");

    /* Ed25519 */
    uint8_t pk[EUCRYPTO_SIGN_PKBYTES], sk[EUCRYPTO_SIGN_SKBYTES], sig[EUCRYPTO_SIGN_BYTES];
    check_true(eucrypto_sign_keypair(pk, sizeof(pk), sk, sizeof(sk)) == 0, "sign_keypair");
    check_true(eucrypto_sign(sk, sizeof(sk), pt, pt_in_len, sig, sizeof(sig)) == 0, "sign");
    check_true(eucrypto_verify(pk, sizeof(pk), pt, pt_in_len, sig, sizeof(sig)) == 1, "verify ok");
    sig[10] ^= 0x01;
    check_true(eucrypto_verify(pk, sizeof(pk), pt, pt_in_len, sig, sizeof(sig)) == 0,
               "verify tampered sig");
    sig[10] ^= 0x01;
    check_true(eucrypto_verify(pk, 31, pt, pt_in_len, sig, sizeof(sig)) == -1,
               "verify truncated pk");
}

static void test_encodings(void) {
    /* RFC 4648 test vector: "foobar" -> "Zm9vYmFy", "f" -> "Zg==" */
    char out[64];
    uint8_t bin[64];
    size_t bin_len = 0;

    check_true(eucrypto_base64_encode((const uint8_t *)"f", 1, out, sizeof(out)) == 0, "b64 'f'");
    check_streq(out, "Zg==", "Base64 ORIGINAL padding");
    check_true(eucrypto_base64_decode(out, strlen(out), bin, sizeof(bin), &bin_len) == 0,
               "b64 decode 'Zg=='");
    check_true(bin_len == 1 && bin[0] == 'f', "b64 decode value");

    const uint8_t url_sample[3] = { 0xFB, 0xFF, 0xFE };
    check_true(eucrypto_base64url_encode(url_sample, 3, out, sizeof(out)) == 0, "b64url encode");
    check_streq(out, "-__-", "Base64URL uses - and _");
    check_true(eucrypto_base64url_encode((const uint8_t *)"f", 1, out, sizeof(out)) == 0,
               "b64url 'f'");
    check_streq(out, "Zg", "Base64URL NO_PADDING");
    check_true(eucrypto_base64url_decode("Zg", 2, bin, sizeof(bin), &bin_len) == 0,
               "b64url decode 'Zg'");
    check_true(bin_len == 1 && bin[0] == 'f', "b64url decode value");
    check_true(eucrypto_base64url_decode("Zg==", 4, bin, sizeof(bin), &bin_len) == -1,
               "b64url rejects padding");
    check_true(eucrypto_hex_decode("0a1bzz", 6, bin, sizeof(bin), &bin_len) == -1,
               "hex_decode rejects bad chars");
    check_true(eucrypto_hex_decode("abc", 3, bin, sizeof(bin), &bin_len) == -1,
               "hex_decode rejects odd length");
}

int main(void) {
    printf("eu-crypto version: %s\n", eucrypto_version());
    check_true(eucrypto_last_error()[0] == '\0', "initial last_error empty");

    /* Run threaded stress BEFORE explicit main-thread init to exercise race */
    test_threaded_ops();
    test_hashes_and_vectors();
    test_file_hashing();
    test_hmac_and_memcmp();
    test_argon2id();
    test_aead_and_ed25519();
    test_encodings();

    if (g_failures == 0) {
        printf("PASS: test_eucrypto (Phase 2 full C ABI)\n");
        return 0;
    }
    fprintf(stderr, "FAIL: %d check(s) failed\n", g_failures);
    return 1;
}
