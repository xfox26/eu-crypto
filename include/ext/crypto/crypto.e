--**
-- **Public High-Level Cryptography API** (`namespace crypto`).
--
-- Self-contained, thread-safe cryptography and hashing backed by statically
-- linked **libsodium** (ISC license). Exposes zero raw C structs or pointers:
-- all binary values, digests, keys, ciphertexts, and signatures are plain
-- Euphoria byte sequences (`0..255`), and diagnostic messages are stored in
-- thread-local storage (`crypto_last_error()`).
--
-- Features:
-- - CSPRNG (`crypto_random_bytes`, `crypto_random_hex`, `crypto_random_base64url`, `crypto_salt`)
-- - Argon2id password hashing & KDF (`crypto_password_*`, `crypto_derive_key`)
-- - Hashing & 64 KB streaming file hashes (`crypto_sha256*`, `crypto_sha512*`, `crypto_blake2b*`)
-- - Multipart HMAC-SHA256/512 & constant-time comparison (`crypto_equals`)
-- - XChaCha20-Poly1305 AEAD (`crypto_aead_keygen`, `crypto_encrypt`, `crypto_decrypt`)
-- - Ed25519 detached signatures (`crypto_sign_keypair`, `crypto_sign`, `crypto_verify`)
-- - Hex, Base64 (`ORIGINAL`), and Base64URL (`URLSAFE_NO_PADDING`) encodings

namespace crypto

include std/dll.e
include std/machine.e
include ext/crypto/loader.e

-- ============================================================================
-- Public Constants
-- ============================================================================

public constant
	-- Argon2id interactive work level (suitable for online logins and tests).
	CRYPTO_PW_INTERACTIVE = 1,
	-- Argon2id moderate work level (balanced server-side password hashing).
	CRYPTO_PW_MODERATE    = 2,
	-- Argon2id sensitive work level (high-security / offline; uses ~1 GiB RAM).
	CRYPTO_PW_SENSITIVE   = 3,

	-- Required salt length for `crypto_derive_key()` (16 bytes).
	CRYPTO_SALT_BYTES       = 16,
	-- Encoded Argon2id string buffer capacity (128 bytes).
	CRYPTO_PW_STR_BYTES     = 128,
	-- SHA-256 digest length (32 bytes).
	CRYPTO_SHA256_BYTES     = 32,
	-- SHA-512 digest length (64 bytes).
	CRYPTO_SHA512_BYTES     = 64,
	-- Minimum BLAKE2b digest length (16 bytes).
	CRYPTO_BLAKE2B_MIN      = 16,
	-- Maximum BLAKE2b digest length (64 bytes).
	CRYPTO_BLAKE2B_MAX      = 64,
	-- Maximum BLAKE2b key length (64 bytes).
	CRYPTO_BLAKE2B_KEY_MAX  = 64,
	-- XChaCha20-Poly1305 secret key length (32 bytes).
	CRYPTO_AEAD_KEY_BYTES   = 32,
	-- XChaCha20-Poly1305 random nonce length (24 bytes).
	CRYPTO_AEAD_NONCE_BYTES = 24,
	-- XChaCha20-Poly1305 authentication tag length (16 bytes).
	CRYPTO_AEAD_TAG_BYTES   = 16,
	-- Total AEAD overhead (`nonce + tag = 40` bytes).
	CRYPTO_AEAD_OVERHEAD    = 40,
	-- Ed25519 public key length (32 bytes).
	CRYPTO_SIGN_PK_BYTES    = 32,
	-- Ed25519 secret key length (64 bytes).
	CRYPTO_SIGN_SK_BYTES    = 64,
	-- Ed25519 detached signature length (64 bytes).
	CRYPTO_SIGN_BYTES       = 64

-- ============================================================================
-- Internal FFI helpers (explicit free, preserves embedded NUL bytes)
-- ============================================================================

function alloc_bytes(sequence data)
	integer n = length(data)
	if n = 0 then
		return 0
	end if
	atom p = allocate(n)
	poke(p, data)
	return p
end function

procedure free_bytes(atom p, integer n)
	if p != 0 then
		if n > 0 then
			poke(p, repeat(0, n))
		end if
		free(p)
	end if
end procedure

function peek_size_t(atom p)
	ifdef BITS64 then
		return peek8u(p)
	elsedef
		return peek4u(p)
	end ifdef
end function

function read_c_string(atom p)
	if p = 0 then
		return ""
	end if
	return peek_string(p)
end function

function hex_encode_raw(atom bin_ptr, integer bin_len)
	integer cap = bin_len * 2 + 1
	atom out_p = allocate(cap)
	integer rc = c_func(C_EUCRYPTO_HEX_ENCODE, {bin_ptr, bin_len, out_p, cap})
	sequence result = ""
	if rc = 0 then
		result = peek_string(out_p)
	end if
	free(out_p)
	return result
end function

-- ============================================================================
-- Diagnostics
-- ============================================================================

--**
-- Return the `eu-crypto` library version string.
--
-- Returns:
-- Version string (e.g. `"0.1.0"`).
public function crypto_version()
	return read_c_string(c_func(C_EUCRYPTO_VERSION, {}))
end function

--**
-- Return the last error message recorded on the calling thread.
-- Cleared automatically at the start of the next `crypto_*` call.
--
-- Returns:
-- Diagnostic string, or `""` if no error occurred on this thread.
public function crypto_last_error()
	return read_c_string(c_func(C_EUCRYPTO_LAST_ERROR, {}))
end function

-- ============================================================================
-- CSPRNG
-- ============================================================================

--**
-- Generate `n` cryptographically secure random bytes using `libsodium`'s CSPRNG.
--
-- Parameters:
-- - `n`: number of random bytes to generate (`>= 0`).
--
-- Returns:
-- Byte sequence of length `n`, or `-1` on error.
public function crypto_random_bytes(integer n)
	if n < 0 then
		return -1
	end if
	if n = 0 then
		return {}
	end if
	atom p = allocate(n)
	integer rc = c_func(C_EUCRYPTO_RANDOM_BYTES, {p, n})
	if rc != 0 then
		free(p)
		return -1
	end if
	sequence out = peek({p, n})
	free_bytes(p, n)
	return out
end function

--**
-- Generate `n` random bytes encoded as a lowercase hexadecimal string (`2 * n` chars).
--
-- Parameters:
-- - `n`: number of random bytes (`>= 0`).
--
-- Returns:
-- Lowercase hex string, or `""` on error (when `n < 0`).
public function crypto_random_hex(integer n)
	if n < 0 then
		return ""
	end if
	if n = 0 then
		return ""
	end if
	atom p = allocate(n)
	integer rc = c_func(C_EUCRYPTO_RANDOM_BYTES, {p, n})
	sequence out = ""
	if rc = 0 then
		out = hex_encode_raw(p, n)
	end if
	free_bytes(p, n)
	return out
end function

--**
-- Generate `n` random bytes encoded as an unpadded URL-safe Base64URL token (RFC 4648 §5).
--
-- Parameters:
-- - `n`: number of random bytes (`>= 0`).
--
-- Returns:
-- Base64URL string without `=` padding, or `""` on error.
public function crypto_random_base64url(integer n)
	if n <= 0 then
		return ""
	end if
	atom p = allocate(n)
	integer rc = c_func(C_EUCRYPTO_RANDOM_BYTES, {p, n})
	sequence out = ""
	if rc = 0 then
		atom cap = c_func(C_EUCRYPTO_BASE64_ENCODED_LEN, {n, 1})
		atom out_p = allocate(cap)
		if c_func(C_EUCRYPTO_BASE64URL_ENCODE, {p, n, out_p, cap}) = 0 then
			out = peek_string(out_p)
		end if
		free(out_p)
	end if
	free_bytes(p, n)
	return out
end function

--**
-- Generate a 16-byte random salt suitable for `crypto_derive_key()`.
--
-- Returns:
-- 16-byte sequence, or `-1` on error.
public function crypto_salt()
	atom p = allocate(CRYPTO_SALT_BYTES)
	integer rc = c_func(C_EUCRYPTO_SALT, {p, CRYPTO_SALT_BYTES})
	if rc != 0 then
		free(p)
		return -1
	end if
	sequence out = peek({p, CRYPTO_SALT_BYTES})
	free_bytes(p, CRYPTO_SALT_BYTES)
	return out
end function

-- ============================================================================
-- Argon2id (Password Hashing & Key Derivation)
-- ============================================================================

--**
-- Hash a password using Argon2id13 (`crypto_pwhash_str_alg`).
-- Safely supports UTF-8 passwords and embedded NUL (`0`) bytes.
--
-- Parameters:
-- - `password`: password byte/string sequence.
-- - `level`: work level (`CRYPTO_PW_INTERACTIVE`, `CRYPTO_PW_MODERATE`, or `CRYPTO_PW_SENSITIVE`).
--
-- Returns:
-- Encoded Argon2id ASCII string (suitable for database storage), or `""` on error.
public function crypto_password_hash(sequence password, integer level = CRYPTO_PW_INTERACTIVE)
	integer pw_len = length(password)
	atom pw_p = alloc_bytes(password)
	atom out_p = allocate(CRYPTO_PW_STR_BYTES)
	integer rc = c_func(C_EUCRYPTO_PW_HASH, {pw_p, pw_len, level, out_p, CRYPTO_PW_STR_BYTES})
	sequence out = ""
	if rc = 0 then
		out = peek_string(out_p)
	end if
	free_bytes(out_p, CRYPTO_PW_STR_BYTES)
	free_bytes(pw_p, pw_len)
	return out
end function

--**
-- Verify a password against an encoded Argon2id hash string.
-- Safely supports embedded NUL (`0`) bytes in `password`.
--
-- Parameters:
-- - `hash_str`: Argon2id string produced by `crypto_password_hash()`.
-- - `password`: candidate password sequence.
--
-- Returns:
-- `1` if the password matches, `0` if it does not match, or `-1` on invalid arguments.
public function crypto_password_verify(sequence hash_str, sequence password)
	integer pw_len = length(password)
	atom hash_p = allocate_string(hash_str)
	atom pw_p = alloc_bytes(password)
	integer rc = c_func(C_EUCRYPTO_PW_VERIFY, {hash_p, pw_p, pw_len})
	free_bytes(pw_p, pw_len)
	free(hash_p)
	return rc
end function

--**
-- Check whether an existing Argon2id password hash should be upgraded to `level`.
--
-- Parameters:
-- - `hash_str`: encoded Argon2id hash string.
-- - `level`: target work level (`CRYPTO_PW_INTERACTIVE`, `CRYPTO_PW_MODERATE`, or `CRYPTO_PW_SENSITIVE`).
--
-- Returns:
-- `1` if rehashing is recommended, `0` if up to date, or `-1` on malformed hash / invalid level.
public function crypto_password_needs_rehash(sequence hash_str, integer level = CRYPTO_PW_INTERACTIVE)
	atom hash_p = allocate_string(hash_str)
	integer rc = c_func(C_EUCRYPTO_PW_NEEDS_REHASH, {hash_p, level})
	free(hash_p)
	return rc
end function

--**
-- Derive a cryptographic key from a password and 16-byte salt using Argon2id13.
--
-- Parameters:
-- - `password`: input password sequence (may contain embedded NUL bytes).
-- - `salt`: exactly 16 bytes (e.g. from `crypto_salt()`).
-- - `out_len`: desired output key length in bytes (`>= 16`, default `32`).
-- - `level`: Argon2id work level (default `CRYPTO_PW_INTERACTIVE`).
--
-- Returns:
-- Derived key byte sequence of length `out_len`, or `-1` on error.
public function crypto_derive_key(
	sequence password,
	sequence salt,
	integer out_len = 32,
	integer level = CRYPTO_PW_INTERACTIVE
)
	if out_len < 16 or length(salt) != CRYPTO_SALT_BYTES then
		return -1
	end if
	integer pw_len = length(password)
	atom pw_p = alloc_bytes(password)
	atom salt_p = alloc_bytes(salt)
	atom out_p = allocate(out_len)
	integer rc = c_func(C_EUCRYPTO_DERIVE_KEY, {pw_p, pw_len, salt_p, length(salt), level, out_p, out_len})
	if rc != 0 then
		free_bytes(out_p, out_len)
		free_bytes(salt_p, length(salt))
		free_bytes(pw_p, pw_len)
		return -1
	end if
	sequence key = peek({out_p, out_len})
	free_bytes(out_p, out_len)
	free_bytes(salt_p, length(salt))
	free_bytes(pw_p, pw_len)
	return key
end function

-- ============================================================================
-- Hashing & File Streaming (64 KB buffer; UTF-8 paths on Windows)
-- ============================================================================

--**
-- Compute the SHA-256 digest of `data` in memory.
--
-- Parameters:
-- - `data`: input byte/string sequence.
--
-- Returns:
-- 32-byte digest sequence, or `-1` on error.
public function crypto_sha256(sequence data)
	integer n = length(data)
	atom data_p = alloc_bytes(data)
	atom out_p = allocate(CRYPTO_SHA256_BYTES)
	integer rc = c_func(C_EUCRYPTO_SHA256, {data_p, n, out_p})
	free_bytes(data_p, 0)
	if rc != 0 then
		free(out_p)
		return -1
	end if
	sequence digest = peek({out_p, CRYPTO_SHA256_BYTES})
	free(out_p)
	return digest
end function

--**
-- Compute the SHA-256 digest of `data` as a 64-character lowercase hex string.
--
-- Parameters:
-- - `data`: input byte/string sequence.
--
-- Returns:
-- Lowercase hex string, or `""` on error.
public function crypto_sha256_hex(sequence data)
	object digest = crypto_sha256(data)
	if atom(digest) then
		return ""
	end if
	return crypto_hex_encode(digest)
end function

--**
-- Stream-hash a file with SHA-256 using a fixed 64 KB C buffer.
-- Uses `_wfopen` on Windows to support UTF-8 file paths.
--
-- Parameters:
-- - `path`: file path (UTF-8).
--
-- Returns:
-- 64-character lowercase hex string, or `""` on error (check `crypto_last_error()`).
public function crypto_sha256_file(sequence path)
	atom path_p = allocate_string(path)
	atom out_p = allocate(CRYPTO_SHA256_BYTES * 2 + 1)
	integer rc = c_func(C_EUCRYPTO_SHA256_FILE, {path_p, out_p, CRYPTO_SHA256_BYTES * 2 + 1})
	sequence out = ""
	if rc = 0 then
		out = peek_string(out_p)
	end if
	free(out_p)
	free(path_p)
	return out
end function

--**
-- Compute the SHA-512 digest of `data` in memory.
--
-- Parameters:
-- - `data`: input byte/string sequence.
--
-- Returns:
-- 64-byte digest sequence, or `-1` on error.
public function crypto_sha512(sequence data)
	integer n = length(data)
	atom data_p = alloc_bytes(data)
	atom out_p = allocate(CRYPTO_SHA512_BYTES)
	integer rc = c_func(C_EUCRYPTO_SHA512, {data_p, n, out_p})
	free_bytes(data_p, 0)
	if rc != 0 then
		free(out_p)
		return -1
	end if
	sequence digest = peek({out_p, CRYPTO_SHA512_BYTES})
	free(out_p)
	return digest
end function

--**
-- Compute the SHA-512 digest of `data` as a 128-character lowercase hex string.
--
-- Parameters:
-- - `data`: input byte/string sequence.
--
-- Returns:
-- Lowercase hex string, or `""` on error.
public function crypto_sha512_hex(sequence data)
	object digest = crypto_sha512(data)
	if atom(digest) then
		return ""
	end if
	return crypto_hex_encode(digest)
end function

--**
-- Stream-hash a file with SHA-512 using a fixed 64 KB C buffer.
-- Uses `_wfopen` on Windows to support UTF-8 file paths.
--
-- Parameters:
-- - `path`: file path (UTF-8).
--
-- Returns:
-- 128-character lowercase hex string, or `""` on error (check `crypto_last_error()`).
public function crypto_sha512_file(sequence path)
	atom path_p = allocate_string(path)
	atom out_p = allocate(CRYPTO_SHA512_BYTES * 2 + 1)
	integer rc = c_func(C_EUCRYPTO_SHA512_FILE, {path_p, out_p, CRYPTO_SHA512_BYTES * 2 + 1})
	sequence out = ""
	if rc = 0 then
		out = peek_string(out_p)
	end if
	free(out_p)
	free(path_p)
	return out
end function

--**
-- Compute a BLAKE2b digest in memory (unkeyed or keyed).
--
-- Parameters:
-- - `data`: input byte/string sequence.
-- - `out_len`: digest length in bytes (`16..64`, default `32`).
-- - `key`: optional key (up to 64 bytes; `""` for unkeyed hashing).
--
-- Returns:
-- Byte sequence of length `out_len`, or `-1` on error.
public function crypto_blake2b(sequence data, integer out_len = 32, sequence key = "")
	if out_len < CRYPTO_BLAKE2B_MIN or out_len > CRYPTO_BLAKE2B_MAX then
		return -1
	end if
	if length(key) > CRYPTO_BLAKE2B_KEY_MAX then
		return -1
	end if
	integer n = length(data)
	integer klen = length(key)
	atom data_p = alloc_bytes(data)
	atom key_p = alloc_bytes(key)
	atom out_p = allocate(out_len)
	integer rc = c_func(C_EUCRYPTO_BLAKE2B, {data_p, n, key_p, klen, out_p, out_len})
	free_bytes(key_p, klen)
	free_bytes(data_p, 0)
	if rc != 0 then
		free(out_p)
		return -1
	end if
	sequence digest = peek({out_p, out_len})
	free(out_p)
	return digest
end function

--**
-- Compute a BLAKE2b digest as a lowercase hex string.
--
-- Parameters:
-- - `data`: input byte/string sequence.
-- - `out_len`: digest length in bytes (`16..64`, default `32`).
-- - `key`: optional key (up to 64 bytes; `""` for unkeyed).
--
-- Returns:
-- Lowercase hex string, or `""` on error.
public function crypto_blake2b_hex(sequence data, integer out_len = 32, sequence key = "")
	object digest = crypto_blake2b(data, out_len, key)
	if atom(digest) then
		return ""
	end if
	return crypto_hex_encode(digest)
end function

--**
-- Stream-hash a file with BLAKE2b using a fixed 64 KB C buffer.
-- Uses `_wfopen` on Windows to support UTF-8 file paths.
--
-- Parameters:
-- - `path`: file path (UTF-8).
-- - `out_len`: digest length in bytes (`16..64`, default `32`).
-- - `key`: optional key (up to 64 bytes; `""` for unkeyed).
--
-- Returns:
-- Lowercase hex string, or `""` on error (check `crypto_last_error()`).
public function crypto_blake2b_file(sequence path, integer out_len = 32, sequence key = "")
	if out_len < CRYPTO_BLAKE2B_MIN or out_len > CRYPTO_BLAKE2B_MAX then
		return ""
	end if
	if length(key) > CRYPTO_BLAKE2B_KEY_MAX then
		return ""
	end if
	integer klen = length(key)
	integer cap = out_len * 2 + 1
	atom path_p = allocate_string(path)
	atom key_p = alloc_bytes(key)
	atom out_p = allocate(cap)
	integer rc = c_func(C_EUCRYPTO_BLAKE2B_FILE, {path_p, key_p, klen, out_len, out_p, cap})
	sequence out = ""
	if rc = 0 then
		out = peek_string(out_p)
	end if
	free(out_p)
	free_bytes(key_p, klen)
	free(path_p)
	return out
end function

-- ============================================================================
-- HMAC (arbitrary-length keys via multipart API) & Constant-Time Compare
-- ============================================================================

--**
-- Compute HMAC-SHA256 using `libsodium`'s multipart API (supports arbitrary-length keys).
--
-- Parameters:
-- - `key`: secret key of any length.
-- - `data`: message byte/string sequence.
--
-- Returns:
-- 32-byte MAC sequence, or `-1` on error.
public function crypto_hmac_sha256(sequence key, sequence data)
	integer klen = length(key)
	integer dlen = length(data)
	atom key_p = alloc_bytes(key)
	atom data_p = alloc_bytes(data)
	atom out_p = allocate(CRYPTO_SHA256_BYTES)
	integer rc = c_func(C_EUCRYPTO_HMAC_SHA256, {key_p, klen, data_p, dlen, out_p})
	free_bytes(data_p, 0)
	free_bytes(key_p, klen)
	if rc != 0 then
		free(out_p)
		return -1
	end if
	sequence mac = peek({out_p, CRYPTO_SHA256_BYTES})
	free(out_p)
	return mac
end function

--**
-- Compute HMAC-SHA256 as a 64-character lowercase hex string.
--
-- Parameters:
-- - `key`: secret key of any length.
-- - `data`: message byte/string sequence.
--
-- Returns:
-- Lowercase hex string, or `""` on error.
public function crypto_hmac_sha256_hex(sequence key, sequence data)
	object mac = crypto_hmac_sha256(key, data)
	if atom(mac) then
		return ""
	end if
	return crypto_hex_encode(mac)
end function

--**
-- Compute HMAC-SHA512 using `libsodium`'s multipart API (supports arbitrary-length keys).
--
-- Parameters:
-- - `key`: secret key of any length.
-- - `data`: message byte/string sequence.
--
-- Returns:
-- 64-byte MAC sequence, or `-1` on error.
public function crypto_hmac_sha512(sequence key, sequence data)
	integer klen = length(key)
	integer dlen = length(data)
	atom key_p = alloc_bytes(key)
	atom data_p = alloc_bytes(data)
	atom out_p = allocate(CRYPTO_SHA512_BYTES)
	integer rc = c_func(C_EUCRYPTO_HMAC_SHA512, {key_p, klen, data_p, dlen, out_p})
	free_bytes(data_p, 0)
	free_bytes(key_p, klen)
	if rc != 0 then
		free(out_p)
		return -1
	end if
	sequence mac = peek({out_p, CRYPTO_SHA512_BYTES})
	free(out_p)
	return mac
end function

--**
-- Compute HMAC-SHA512 as a 128-character lowercase hex string.
--
-- Parameters:
-- - `key`: secret key of any length.
-- - `data`: message byte/string sequence.
--
-- Returns:
-- Lowercase hex string, or `""` on error.
public function crypto_hmac_sha512_hex(sequence key, sequence data)
	object mac = crypto_hmac_sha512(key, data)
	if atom(mac) then
		return ""
	end if
	return crypto_hex_encode(mac)
end function

--**
-- Compare two byte sequences in constant time (`sodium_memcmp`).
-- Returns `0` immediately when `length(a) != length(b)`.
--
-- Parameters:
-- - `a`: first byte/string sequence.
-- - `b`: second byte/string sequence.
--
-- Returns:
-- `1` if both sequences have the same length and contents, `0` otherwise.
public function crypto_equals(sequence a, sequence b)
	integer la = length(a)
	integer lb = length(b)
	if la != lb then
		return 0
	end if
	if la = 0 then
		return 1
	end if
	atom pa = alloc_bytes(a)
	atom pb = alloc_bytes(b)
	integer eq = c_func(C_EUCRYPTO_MEMCMP, {pa, la, pb, lb})
	free_bytes(pb, lb)
	free_bytes(pa, la)
	return eq
end function

-- ============================================================================
-- AEAD (XChaCha20-Poly1305 IETF)
-- ============================================================================

--**
-- Generate a random 32-byte key for `crypto_encrypt()` / `crypto_decrypt()`.
--
-- Returns:
-- 32-byte key sequence, or `-1` on error.
public function crypto_aead_keygen()
	return crypto_random_bytes(CRYPTO_AEAD_KEY_BYTES)
end function

--**
-- Encrypt `plaintext` with XChaCha20-Poly1305 IETF using a fresh random 24-byte nonce.
--
-- Output wire format: `nonce (24B) || ciphertext || tag (16B)`.
--
-- Parameters:
-- - `key`: 32-byte secret key (e.g. from `crypto_aead_keygen()` or `crypto_derive_key()`).
-- - `plaintext`: bytes/string to encrypt.
-- - `aad`: optional associated authenticated data (authenticated but not encrypted).
--
-- Returns:
-- Encrypted blob sequence of length `length(plaintext) + 40`, or `-1` on error.
public function crypto_encrypt(sequence key, sequence plaintext, sequence aad = "")
	integer klen = length(key)
	integer pt_len = length(plaintext)
	integer aad_len = length(aad)
	integer out_cap = pt_len + CRYPTO_AEAD_OVERHEAD
	atom key_p = alloc_bytes(key)
	atom pt_p = alloc_bytes(plaintext)
	atom aad_p = alloc_bytes(aad)
	atom out_p = allocate(out_cap)
	atom len_p = allocate_data(EU_SIZE_T_BYTES)
	integer rc = c_func(C_EUCRYPTO_AEAD_ENCRYPT, {key_p, klen, pt_p, pt_len, aad_p, aad_len, out_p, out_cap, len_p})
	free_bytes(aad_p, 0)
	free_bytes(pt_p, pt_len)
	free_bytes(key_p, klen)
	if rc != 0 then
		free(len_p)
		free_bytes(out_p, out_cap)
		return -1
	end if
	integer actual_len = peek_size_t(len_p)
	sequence blob = peek({out_p, actual_len})
	free(len_p)
	free(out_p)
	return blob
end function

--**
-- Decrypt and authenticate a blob produced by `crypto_encrypt()`.
-- Rejects blobs shorter than 40 bytes, tampered nonces/ciphertext/tags, or wrong AAD.
--
-- Parameters:
-- - `key`: 32-byte secret key.
-- - `blob`: `nonce (24B) || ciphertext || tag (16B)`.
-- - `aad`: optional associated data matching the value passed to `crypto_encrypt()`.
--
-- Returns:
-- Decrypted plaintext byte sequence (may be `{}` for empty plaintext), or `-1` on error.
public function crypto_decrypt(sequence key, sequence blob, sequence aad = "")
	integer klen = length(key)
	integer blen = length(blob)
	integer aad_len = length(aad)
	if blen < CRYPTO_AEAD_OVERHEAD then
		return -1
	end if
	integer pt_cap = blen - CRYPTO_AEAD_OVERHEAD
	atom key_p = alloc_bytes(key)
	atom blob_p = alloc_bytes(blob)
	atom aad_p = alloc_bytes(aad)
	atom out_p = 0
	if pt_cap > 0 then
		out_p = allocate(pt_cap)
	end if
	atom len_p = allocate_data(EU_SIZE_T_BYTES)
	integer rc = c_func(C_EUCRYPTO_AEAD_DECRYPT, {key_p, klen, blob_p, blen, aad_p, aad_len, out_p, pt_cap, len_p})
	free_bytes(aad_p, 0)
	free_bytes(blob_p, 0)
	free_bytes(key_p, klen)
	if rc != 0 then
		free(len_p)
		free_bytes(out_p, pt_cap)
		return -1
	end if
	integer actual_len = peek_size_t(len_p)
	free(len_p)
	if actual_len = 0 then
		free_bytes(out_p, pt_cap)
		return {}
	end if
	sequence pt = peek({out_p, actual_len})
	free_bytes(out_p, pt_cap)
	return pt
end function

-- ============================================================================
-- Ed25519 Detached Signatures
-- ============================================================================

--**
-- Generate a new Ed25519 signing keypair.
--
-- Returns:
-- `{public_key, secret_key}` where `public_key` is 32 bytes and `secret_key` is 64 bytes,
-- or `-1` on error.
public function crypto_sign_keypair()
	atom pk_p = allocate(CRYPTO_SIGN_PK_BYTES)
	atom sk_p = allocate(CRYPTO_SIGN_SK_BYTES)
	integer rc = c_func(C_EUCRYPTO_SIGN_KEYPAIR, {pk_p, CRYPTO_SIGN_PK_BYTES, sk_p, CRYPTO_SIGN_SK_BYTES})
	if rc != 0 then
		free_bytes(sk_p, CRYPTO_SIGN_SK_BYTES)
		free(pk_p)
		return -1
	end if
	sequence pk = peek({pk_p, CRYPTO_SIGN_PK_BYTES})
	sequence sk = peek({sk_p, CRYPTO_SIGN_SK_BYTES})
	free_bytes(sk_p, CRYPTO_SIGN_SK_BYTES)
	free(pk_p)
	return {pk, sk}
end function

--**
-- Sign `msg` with an Ed25519 64-byte secret key (detached signature).
--
-- Parameters:
-- - `secret_key`: 64-byte Ed25519 secret key.
-- - `msg`: message bytes/string to sign.
--
-- Returns:
-- 64-byte detached signature sequence, or `-1` on error.
public function crypto_sign(sequence secret_key, sequence msg)
	integer sk_len = length(secret_key)
	integer mlen = length(msg)
	atom sk_p = alloc_bytes(secret_key)
	atom msg_p = alloc_bytes(msg)
	atom sig_p = allocate(CRYPTO_SIGN_BYTES)
	integer rc = c_func(C_EUCRYPTO_SIGN, {sk_p, sk_len, msg_p, mlen, sig_p, CRYPTO_SIGN_BYTES})
	free_bytes(msg_p, 0)
	free_bytes(sk_p, sk_len)
	if rc != 0 then
		free(sig_p)
		return -1
	end if
	sequence sig = peek({sig_p, CRYPTO_SIGN_BYTES})
	free(sig_p)
	return sig
end function

--**
-- Verify an Ed25519 detached signature.
--
-- Parameters:
-- - `public_key`: 32-byte Ed25519 public key.
-- - `msg`: signed message bytes/string.
-- - `signature`: 64-byte detached signature.
--
-- Returns:
-- `1` if valid, `0` if invalid signature, or `-1` if key/signature length is invalid.
public function crypto_verify(sequence public_key, sequence msg, sequence signature)
	integer pk_len = length(public_key)
	integer mlen = length(msg)
	integer slen = length(signature)
	atom pk_p = alloc_bytes(public_key)
	atom msg_p = alloc_bytes(msg)
	atom sig_p = alloc_bytes(signature)
	integer rc = c_func(C_EUCRYPTO_VERIFY, {pk_p, pk_len, msg_p, mlen, sig_p, slen})
	free_bytes(sig_p, 0)
	free_bytes(msg_p, 0)
	free_bytes(pk_p, 0)
	return rc
end function

-- ============================================================================
-- Encodings (Hex, Base64 ORIGINAL, Base64URL URLSAFE_NO_PADDING)
-- ============================================================================

--**
-- Encode raw bytes as a lowercase hexadecimal string.
--
-- Parameters:
-- - `data`: input byte sequence.
--
-- Returns:
-- Lowercase hex string (empty string for empty input).
public function crypto_hex_encode(sequence data)
	integer n = length(data)
	if n = 0 then
		return ""
	end if
	atom p = alloc_bytes(data)
	sequence out = hex_encode_raw(p, n)
	free_bytes(p, 0)
	return out
end function

--**
-- Decode a strict hexadecimal string (even length, no extra characters) into raw bytes.
--
-- Parameters:
-- - `hex_str`: hex string to decode.
--
-- Returns:
-- Decoded byte sequence, or `-1` on invalid input.
public function crypto_hex_decode(sequence hex_str)
	integer hlen = length(hex_str)
	if hlen = 0 then
		return {}
	end if
	if remainder(hlen, 2) != 0 then
		return -1
	end if
	integer cap = floor(hlen / 2)
	atom in_p = alloc_bytes(hex_str)
	atom out_p = allocate(cap)
	atom len_p = allocate_data(EU_SIZE_T_BYTES)
	integer rc = c_func(C_EUCRYPTO_HEX_DECODE, {in_p, hlen, out_p, cap, len_p})
	free_bytes(in_p, 0)
	if rc != 0 then
		free(len_p)
		free_bytes(out_p, cap)
		return -1
	end if
	integer actual_len = peek_size_t(len_p)
	sequence out = peek({out_p, actual_len})
	free(len_p)
	free(out_p)
	return out
end function

--**
-- Encode raw bytes as standard Base64 (`ORIGINAL` variant, with `=` padding).
--
-- Parameters:
-- - `data`: input byte sequence.
--
-- Returns:
-- Standard Base64 string, or `""` on error / empty input.
public function crypto_base64_encode(sequence data)
	integer n = length(data)
	if n = 0 then
		return ""
	end if
	atom cap = c_func(C_EUCRYPTO_BASE64_ENCODED_LEN, {n, 0})
	atom in_p = alloc_bytes(data)
	atom out_p = allocate(cap)
	sequence out = ""
	if c_func(C_EUCRYPTO_BASE64_ENCODE, {in_p, n, out_p, cap}) = 0 then
		out = peek_string(out_p)
	end if
	free(out_p)
	free_bytes(in_p, 0)
	return out
end function

--**
-- Decode a standard Base64 string (`ORIGINAL` variant, with `=` padding).
-- Rejects URL-safe alphabet characters or trailing garbage.
--
-- Parameters:
-- - `b64_str`: Base64 string to decode.
--
-- Returns:
-- Decoded byte sequence, or `-1` on invalid input.
public function crypto_base64_decode(sequence b64_str)
	integer n = length(b64_str)
	if n = 0 then
		return {}
	end if
	integer cap = n
	atom in_p = alloc_bytes(b64_str)
	atom out_p = allocate(cap)
	atom len_p = allocate_data(EU_SIZE_T_BYTES)
	integer rc = c_func(C_EUCRYPTO_BASE64_DECODE, {in_p, n, out_p, cap, len_p})
	free_bytes(in_p, 0)
	if rc != 0 then
		free(len_p)
		free_bytes(out_p, cap)
		return -1
	end if
	integer actual_len = peek_size_t(len_p)
	sequence out = peek({out_p, actual_len})
	free(len_p)
	free(out_p)
	return out
end function

--**
-- Encode raw bytes as URL-safe Base64URL without padding (`URLSAFE_NO_PADDING`, RFC 4648 §5).
--
-- Parameters:
-- - `data`: input byte sequence.
--
-- Returns:
-- Unpadded Base64URL string, or `""` on error / empty input.
public function crypto_base64url_encode(sequence data)
	integer n = length(data)
	if n = 0 then
		return ""
	end if
	atom cap = c_func(C_EUCRYPTO_BASE64_ENCODED_LEN, {n, 1})
	atom in_p = alloc_bytes(data)
	atom out_p = allocate(cap)
	sequence out = ""
	if c_func(C_EUCRYPTO_BASE64URL_ENCODE, {in_p, n, out_p, cap}) = 0 then
		out = peek_string(out_p)
	end if
	free(out_p)
	free_bytes(in_p, 0)
	return out
end function

--**
-- Decode an unpadded URL-safe Base64URL string (`URLSAFE_NO_PADDING`, RFC 4648 §5).
-- Rejects `=` padding or trailing garbage.
--
-- Parameters:
-- - `b64url_str`: Base64URL string to decode.
--
-- Returns:
-- Decoded byte sequence, or `-1` on invalid input.
public function crypto_base64url_decode(sequence b64url_str)
	integer n = length(b64url_str)
	if n = 0 then
		return {}
	end if
	integer cap = n
	atom in_p = alloc_bytes(b64url_str)
	atom out_p = allocate(cap)
	atom len_p = allocate_data(EU_SIZE_T_BYTES)
	integer rc = c_func(C_EUCRYPTO_BASE64URL_DECODE, {in_p, n, out_p, cap, len_p})
	free_bytes(in_p, 0)
	if rc != 0 then
		free(len_p)
		free_bytes(out_p, cap)
		return -1
	end if
	integer actual_len = peek_size_t(len_p)
	sequence out = peek({out_p, actual_len})
	free(len_p)
	free(out_p)
	return out
end function
