-- ============================================================================
-- Demo 02: CSPRNG Tokens, Argon2id Password Hashing & Key Derivation (KDF)
-- ============================================================================
-- Run: eui demo/ext/crypto/02_passwords_and_tokens.ex
--
-- What you will learn:
--   1. Generating unguessable random tokens (hex & unpadded Base64URL).
--   2. Hashing passwords with Argon2id13, verifying (incl. embedded NUL bytes),
--      and detecting when stored hashes should be upgraded to a higher level.
--   3. Deriving a 32-byte encryption key from a password + 16-byte salt.
--   4. Understanding Base64 (ORIGINAL with '=') vs Base64URL (NO_PADDING).

include ext/crypto/crypto.e

puts(1, "=== eu-crypto Demo 02: Passwords & Tokens ===\n\n")

-- 1) Cryptographically secure random tokens (use these instead of rand()!)
puts(1, "[1] CSPRNG random tokens\n")
puts(1, "  Hex (16B -> 32 chars):       " & crypto_random_hex(16) & "\n")
puts(1, "  Base64URL (24B -> 32 chars): " & crypto_random_base64url(24) & "\n\n")

-- 2) Argon2id password hashing (INTERACTIVE uses ~64 MiB RAM; MODERATE ~256 MiB)
--    Notice: embedded NUL bytes ({0}) are preserved because eu-crypto always
--    passes explicit (pw, pw_len) to libsodium.
puts(1, "[2] Argon2id password hashing & upgrade checks\n")
sequence password = "correct horse battery staple"
sequence pw_hash  = crypto_password_hash(password, CRYPTO_PW_INTERACTIVE)
puts(1, "  Encoded hash:            " & pw_hash & "\n")
printf(1, "  Verify right password:   %d\n", {crypto_password_verify(pw_hash, password)})
printf(1, "  Verify wrong password:   %d\n", {crypto_password_verify(pw_hash, "wrong password")})
printf(1, "  Needs rehash (INTER):    %d\n", {crypto_password_needs_rehash(pw_hash, CRYPTO_PW_INTERACTIVE)})
printf(1, "  Needs rehash (MODERATE): %d\n\n", {crypto_password_needs_rehash(pw_hash, CRYPTO_PW_MODERATE)})

-- Embedded NUL byte demonstration
sequence nul_pw = "prefix" & {0} & "secret-suffix"
sequence nul_h  = crypto_password_hash(nul_pw, CRYPTO_PW_INTERACTIVE)
printf(1, "  NUL-safe match exact:    %d\n", {crypto_password_verify(nul_h, nul_pw)})
printf(1, "  NUL-safe reject prefix:  %d\n\n", {crypto_password_verify(nul_h, "prefix")})

-- 3) Password-based key derivation (e.g., to feed crypto_encrypt())
puts(1, "[3] Argon2id KDF (16-byte salt -> 32-byte key)\n")
sequence salt = crypto_salt()
sequence key  = crypto_derive_key(password, salt, 32, CRYPTO_PW_INTERACTIVE)
puts(1, "  Salt (16B hex):          " & crypto_hex_encode(salt) & "\n")
puts(1, "  Derived key (32B hex):   " & crypto_hex_encode(key) & "\n\n")

-- 4) Encoding conventions: standard Base64 keeps '=', Base64URL omits '='
puts(1, "[4] Base64 (ORIGINAL) vs Base64URL (URLSAFE_NO_PADDING)\n")
sequence sample = "f"
puts(1, "  Base64('f'):             " & crypto_base64_encode(sample) & "\n")
puts(1, "  Base64URL('f'):          " & crypto_base64url_encode(sample) & "\n")
