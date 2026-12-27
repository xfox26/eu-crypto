-- ============================================================================
-- Demo 03: XChaCha20-Poly1305 AEAD & Ed25519 Detached Signatures
-- ============================================================================
-- Run: eui demo/ext/crypto/03_aead_and_signing.ex
--
-- What you will learn:
--   1. Encrypting data with XChaCha20-Poly1305 IETF (nonce || ct || tag).
--      A fresh 24-byte random nonce is generated automatically on every call.
--   2. Binding metadata via AAD (authenticated, not encrypted) and rejecting
--      tampered blobs or mismatched AAD safely.
--   3. Signing and verifying messages with Ed25519 detached signatures.

include ext/crypto/crypto.e

puts(1, "=== eu-crypto Demo 03: AEAD & Ed25519 ===\n\n")

-- 1) Authenticated encryption (XChaCha20-Poly1305 IETF)
puts(1, "[1] XChaCha20-Poly1305 AEAD\n")
sequence key = crypto_aead_keygen()
sequence msg = "Confidential payload for Threaded Euphoria"
sequence aad = "header:v1"

sequence blob = crypto_encrypt(key, msg, aad)
printf(1, "  Plaintext len: %d B | Wire blob len: %d B (+40 B = 24B nonce + 16B tag)\n",
	{length(msg), length(blob)})
puts(1, "  Ciphertext (Base64URL): " & crypto_base64url_encode(blob) & "\n")

-- Always check atom(pt): crypto_decrypt() returns -1 on any auth failure
object pt = crypto_decrypt(key, blob, aad)
if atom(pt) then
	puts(2, "ERROR: decrypt failed: " & crypto_last_error() & "\n")
	abort(1)
end if
puts(1, "  Decrypted OK:           " & pt & "\n")

-- Changing AAD (or any byte of nonce/ciphertext/tag) causes rejection
object bad_aad = crypto_decrypt(key, blob, "header:v2")
printf(1, "  Tampered AAD rejected:  %d (%s)\n\n", {atom(bad_aad), crypto_last_error()})

-- 2) Ed25519 detached signatures (32B public key, 64B secret key, 64B signature)
puts(1, "[2] Ed25519 detached signatures\n")
sequence kp      = crypto_sign_keypair()
sequence pk      = kp[1]
sequence sk      = kp[2]
sequence sig     = crypto_sign(sk, msg)
sequence sig_hex = crypto_hex_encode(sig)

puts(1, "  Public key (hex):       " & crypto_hex_encode(pk) & "\n")
puts(1, "  Signature (hex):        " & sig_hex[1..48] & "...\n")
printf(1, "  Verify valid message:   %d\n", {crypto_verify(pk, msg, sig)})
printf(1, "  Verify altered message: %d\n", {crypto_verify(pk, msg & "!", sig)})
