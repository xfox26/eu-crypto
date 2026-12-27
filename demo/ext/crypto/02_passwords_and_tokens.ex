-- Demo 02: CSPRNG Tokens, Argon2id Password Hashing, and Key Derivation

include ext/crypto/crypto.e

puts(1, "=== eu-crypto Demo 02: Passwords & Tokens ===\n\n")

-- Random tokens
puts(1, "Random hex (16B):       " & crypto_random_hex(16) & "\n")
puts(1, "Random Base64URL (24B): " & crypto_random_base64url(24) & "\n\n")

-- Password hashing with embedded NUL byte support
sequence password = "correct horse battery staple"
sequence pw_hash  = crypto_password_hash(password, CRYPTO_PW_INTERACTIVE)
puts(1, "Argon2id hash:          " & pw_hash & "\n")
printf(1, "Verify correct:         %d\n", {crypto_password_verify(pw_hash, password)})
printf(1, "Verify wrong:           %d\n", {crypto_password_verify(pw_hash, "wrong password")})
printf(1, "Needs rehash (INTER):   %d\n", {crypto_password_needs_rehash(pw_hash, CRYPTO_PW_INTERACTIVE)})
printf(1, "Needs rehash (MOD):     %d\n", {crypto_password_needs_rehash(pw_hash, CRYPTO_PW_MODERATE)})
puts(1, "\n")

-- Key derivation (Argon2id KDF)
sequence salt = crypto_salt()
sequence key  = crypto_derive_key(password, salt, 32, CRYPTO_PW_INTERACTIVE)
puts(1, "Salt (16B hex):         " & crypto_hex_encode(salt) & "\n")
puts(1, "Derived key (32B hex):  " & crypto_hex_encode(key) & "\n")

-- Standard Base64 vs unpadded Base64URL
sequence sample = "f"
puts(1, "\nBase64('f'):            " & crypto_base64_encode(sample) & "\n")
puts(1, "Base64URL('f'):         " & crypto_base64url_encode(sample) & "\n")
