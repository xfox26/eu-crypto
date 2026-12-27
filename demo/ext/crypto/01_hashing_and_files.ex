-- Demo 01: Hashing, 64 KB File Streaming, HMAC, and Constant-Time Compare

include std/io.e
include std/filesys.e
include ext/crypto/crypto.e

puts(1, "=== eu-crypto Demo 01: Hashing & Files ===\n")
puts(1, "Version: " & crypto_version() & "\n\n")

sequence msg = "abc"
puts(1, "SHA-256(\"abc\"):     " & crypto_sha256_hex(msg) & "\n")
puts(1, "SHA-512(\"abc\"):     " & crypto_sha512_hex(msg) & "\n")
puts(1, "BLAKE2b-256(\"abc\"): " & crypto_blake2b_hex(msg, 32) & "\n")
puts(1, "BLAKE2b-keyed:      " & crypto_blake2b_hex(msg, 32, "my-secret-key") & "\n\n")

-- Streaming file hash (> 64 KB to exercise chunked reading)
sequence tmp_path = "demo_stream_sample.bin"
integer fn = open(tmp_path, "wb")
if fn = -1 then
	puts(2, "Failed to create temp file\n")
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

puts(1, "File SHA-256:       " & file_sha256 & "\n")
puts(1, "File SHA-512:       " & file_sha512[1..48] & "...\n")
puts(1, "File BLAKE2b-256:   " & file_blake2 & "\n\n")

-- Multipart HMAC supports keys of any length (e.g. > 64 bytes)
sequence mac_short = crypto_hmac_sha256_hex("short-key", msg)
sequence mac_long  = crypto_hmac_sha256_hex(repeat('K', 131), msg)
puts(1, "HMAC-SHA256 (short): " & mac_short & "\n")
puts(1, "HMAC-SHA256 (131B):  " & mac_long & "\n")
printf(1, "Constant-time eq (same): %d\n", {crypto_equals(mac_short, mac_short)})
printf(1, "Constant-time eq (diff): %d\n", {crypto_equals(mac_short, mac_long)})
