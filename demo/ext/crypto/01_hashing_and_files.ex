-- ============================================================================
-- Demo 01: Hashing, 64 KB File Streaming, Multipart HMAC & Constant-Time Eq
-- ============================================================================
-- Run: eui demo/ext/crypto/01_hashing_and_files.ex
--
-- What you will learn:
--   1. Computing SHA-256, SHA-512, and BLAKE2b (unkeyed & keyed) in memory.
--   2. Streaming a file >64 KB in fixed C chunks so RAM stays tiny.
--   3. Authenticating messages with HMAC-SHA256 using both short keys and
--      keys larger than the 64-byte block size (multipart HMAC API).
--   4. Comparing digests/tags safely with crypto_equals() (constant time).

include std/io.e
include std/filesys.e
include ext/crypto/crypto.e

puts(1, "=== eu-crypto Demo 01: Hashing & Files ===\n")
puts(1, "Library version: " & crypto_version() & "\n\n")

-- 1) In-memory cryptographic hashes
sequence msg = "abc"
puts(1, "[1] In-memory digests for \"abc\"\n")
puts(1, "  SHA-256:       " & crypto_sha256_hex(msg) & "\n")
puts(1, "  SHA-512:       " & crypto_sha512_hex(msg) & "\n")
puts(1, "  BLAKE2b-256:   " & crypto_blake2b_hex(msg, 32) & "\n")
puts(1, "  BLAKE2b-keyed: " & crypto_blake2b_hex(msg, 32, "my-secret-key") & "\n\n")

-- 2) Streaming file hash (80 KB file forces multiple 64 KB read chunks in C)
puts(1, "[2] Streaming file hashes (80 KB sample via 64 KB C buffer)\n")
sequence tmp_path = "demo_stream_sample.bin"
integer fn = open(tmp_path, "wb")
if fn = -1 then
	puts(2, "ERROR: failed to create temporary file\n")
	abort(1)
end if
sequence chunk = repeat('E', 4096)
for i = 1 to 20 do
	puts(fn, chunk)
end for
close(fn)

sequence file_sha256 = crypto_sha256_file(tmp_path)
sequence file_sha512 = crypto_sha512_file(tmp_path)
sequence file_blake2 = crypto_blake2b_file(tmp_path, 32)
delete_file(tmp_path)

puts(1, "  File SHA-256:     " & file_sha256 & "\n")
puts(1, "  File SHA-512:     " & file_sha512[1..48] & "...\n")
puts(1, "  File BLAKE2b-256: " & file_blake2 & "\n\n")

-- 3) Multipart HMAC supports keys of ANY length (short, 32B, >64B, etc.)
puts(1, "[3] Multipart HMAC-SHA256 & constant-time comparison\n")
sequence mac_short = crypto_hmac_sha256_hex("short-key", msg)
sequence mac_long  = crypto_hmac_sha256_hex(repeat('K', 131), msg)
puts(1, "  HMAC (short key): " & mac_short & "\n")
puts(1, "  HMAC (131B key):  " & mac_long & "\n")

-- Always use crypto_equals() instead of equal() for secrets/tags/MACs
printf(1, "  crypto_equals(same): %d\n", {crypto_equals(mac_short, mac_short)})
printf(1, "  crypto_equals(diff): %d\n", {crypto_equals(mac_short, mac_long)})
