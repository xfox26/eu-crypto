include std/unittest.e
include ext/crypto/crypto.e

-- XChaCha20-Poly1305 AEAD
sequence key = crypto_aead_keygen()
test_equal("aead key length 32", 32, length(key))

sequence pt = "Secret message with binary " & {0, 1, 2, 255}
sequence aad = "metadata-v1"
sequence blob1 = crypto_encrypt(key, pt, aad)
sequence blob2 = crypto_encrypt(key, pt, aad)
test_equal("aead blob overhead 40", length(pt) + CRYPTO_AEAD_OVERHEAD, length(blob1))
test_equal("aead fresh nonce each call", 0, equal(blob1, blob2))
test_equal("aead decrypt with AAD", pt, crypto_decrypt(key, blob1, aad))

-- Without AAD
sequence blob_no_aad = crypto_encrypt(key, pt)
test_equal("aead decrypt without AAD", pt, crypto_decrypt(key, blob_no_aad))

-- Empty plaintext
sequence blob_empty = crypto_encrypt(key, "", "empty")
test_equal("aead empty blob length == 40", 40, length(blob_empty))
test_equal("aead decrypt empty plaintext", {}, crypto_decrypt(key, blob_empty, "empty"))

-- Tamper rejection: nonce, ciphertext, tag, AAD, wrong key, truncated blob
test_equal("aead rejects wrong AAD", -1, crypto_decrypt(key, blob1, "metadata-v2"))
test_true("aead sets last_error on failure", length(crypto_last_error()) > 0)

sequence bad_nonce = blob1
bad_nonce[1] = xor_bits(bad_nonce[1], 1)
test_equal("aead rejects tampered nonce", -1, crypto_decrypt(key, bad_nonce, aad))

sequence bad_ct = blob1
bad_ct[CRYPTO_AEAD_NONCE_BYTES + 1] = xor_bits(bad_ct[CRYPTO_AEAD_NONCE_BYTES + 1], #40)
test_equal("aead rejects tampered ciphertext", -1, crypto_decrypt(key, bad_ct, aad))

sequence bad_tag = blob1
bad_tag[$] = xor_bits(bad_tag[$], #80)
test_equal("aead rejects tampered tag", -1, crypto_decrypt(key, bad_tag, aad))

sequence wrong_key = crypto_aead_keygen()
test_equal("aead rejects wrong key", -1, crypto_decrypt(wrong_key, blob1, aad))
test_equal("aead rejects truncated blob (<40B)", -1, crypto_decrypt(key, blob1[1..39], aad))
test_equal("aead encrypt rejects bad key length", -1, crypto_encrypt("short", pt))
test_equal("aead decrypt rejects bad key length", -1, crypto_decrypt("short", blob1, aad))

-- Ed25519 detached signatures
sequence kp = crypto_sign_keypair()
sequence pk = kp[1]
sequence sk = kp[2]
test_equal("ed25519 pk len 32", 32, length(pk))
test_equal("ed25519 sk len 64", 64, length(sk))

sequence msg = "Sign this binary payload: " & {0, 13, 10, 255}
sequence sig = crypto_sign(sk, msg)
test_equal("ed25519 sig len 64", 64, length(sig))
test_equal("ed25519 verify valid", 1, crypto_verify(pk, msg, sig))
test_equal("ed25519 verify empty msg", 1, crypto_verify(pk, "", crypto_sign(sk, "")))

sequence bad_sig = sig
bad_sig[12] = xor_bits(bad_sig[12], 1)
test_equal("ed25519 rejects tampered sig", 0, crypto_verify(pk, msg, bad_sig))
test_equal("ed25519 rejects tampered msg", 0, crypto_verify(pk, msg & "x", sig))

sequence kp2 = crypto_sign_keypair()
test_equal("ed25519 rejects wrong pk", 0, crypto_verify(kp2[1], msg, sig))
test_equal("ed25519 sign rejects truncated sk", -1, crypto_sign(sk[1..63], msg))
test_equal("ed25519 verify rejects truncated pk", -1, crypto_verify(pk[1..31], msg, sig))
test_equal("ed25519 verify rejects truncated sig", -1, crypto_verify(pk, msg, sig[1..63]))

test_report()
