-- Demo 03: XChaCha20-Poly1305 AEAD and Ed25519 Detached Signatures

include ext/crypto/crypto.e

puts(1, "=== eu-crypto Demo 03: AEAD & Ed25519 ===\n\n")

-- AEAD: XChaCha20-Poly1305 IETF (nonce || ciphertext || tag)
sequence key = crypto_aead_keygen()
sequence msg = "Confidential payload for Threaded Euphoria"
sequence aad = "header:v1"

sequence blob = crypto_encrypt(key, msg, aad)
puts(1, "Encrypted (Base64URL):  " & crypto_base64url_encode(blob) & "\n")

object pt = crypto_decrypt(key, blob, aad)
if atom(pt) then
	puts(2, "ERROR: decrypt failed: " & crypto_last_error() & "\n")
	abort(1)
end if
puts(1, "Decrypted:              " & pt & "\n")

object bad_aad = crypto_decrypt(key, blob, "header:v2")
printf(1, "Tampered AAD rejected:  %d (%s)\n\n", {atom(bad_aad), crypto_last_error()})

-- Ed25519 detached signatures
sequence kp  = crypto_sign_keypair()
sequence pk  = kp[1]
sequence sk  = kp[2]
sequence sig = crypto_sign(sk, msg)

sequence sig_hex = crypto_hex_encode(sig)
puts(1, "Public key (hex):       " & crypto_hex_encode(pk) & "\n")
puts(1, "Signature (hex):        " & sig_hex[1..48] & "...\n")
printf(1, "Verify valid:           %d\n", {crypto_verify(pk, msg, sig)})
printf(1, "Verify modified msg:    %d\n", {crypto_verify(pk, msg & "!", sig)})
