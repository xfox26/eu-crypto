include std/unittest.e
include std/filesys.e
include std/io.e
include ext/crypto/crypto.e

-- Note: CRYPTO_PW_SENSITIVE (1 GiB RAM) is intentionally NOT executed in
-- automated tests ([RISK-085]); only its constant mapping via needs_rehash is checked.

-- Version & diagnostics
test_true("crypto_version non-empty", length(crypto_version()) > 0)
test_equal("initial crypto_last_error empty", "", crypto_last_error())

-- CSPRNG & salt
sequence r1 = crypto_random_bytes(32)
sequence r2 = crypto_random_bytes(32)
test_equal("random_bytes length", 32, length(r1))
test_equal("random_bytes distinct", 0, equal(r1, r2))
test_equal("random_bytes empty", {}, crypto_random_bytes(0))
test_equal("random_bytes negative rejected", -1, crypto_random_bytes(-5))
test_equal("random_hex length", 32, length(crypto_random_hex(16)))
test_true("random_base64url non-empty no pad", length(crypto_random_base64url(24)) = 32)
test_equal("salt length 16", 16, length(crypto_salt()))

-- SHA-256 / SHA-512 known NIST vectors
test_equal("SHA-256('') hex",
	"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	crypto_sha256_hex(""))
test_equal("SHA-256('abc') hex",
	"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	crypto_sha256_hex("abc"))
test_equal("SHA-256 raw length", 32, length(crypto_sha256("abc")))
test_equal("SHA-512('abc') hex",
	"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" &
	"2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
	crypto_sha512_hex("abc"))
test_equal("SHA-512 raw length", 64, length(crypto_sha512("abc")))

-- BLAKE2b (RFC 7693 Appendix A) + keyed + bounds
test_equal("BLAKE2b-512('abc') hex",
	"ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" &
	"7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
	crypto_blake2b_hex("abc", 64))
test_equal("BLAKE2b-16 length", 16, length(crypto_blake2b("abc", 16)))
test_equal("BLAKE2b keyed length", 32, length(crypto_blake2b("abc", 32, "key")))
test_equal("BLAKE2b out_len=15 rejected", -1, crypto_blake2b("abc", 15))
test_equal("BLAKE2b out_len=65 rejected", -1, crypto_blake2b("abc", 65))
test_equal("BLAKE2b key>64 rejected", -1, crypto_blake2b("abc", 32, repeat('k', 65)))

-- Streaming file hashes (> 64 KB)
sequence tmp_file = "t_crypto_core_stream.bin"
sequence payload = {}
for i = 1 to 1400 do
	payload &= repeat(remainder(i, 251), 64)
end for
integer fn = open(tmp_file, "wb")
test_true("create temp stream file", fn != -1)
puts(fn, payload)
close(fn)

test_equal("sha256_file matches mem", crypto_sha256_hex(payload), crypto_sha256_file(tmp_file))
test_equal("sha512_file matches mem", crypto_sha512_hex(payload), crypto_sha512_file(tmp_file))
test_equal("blake2b_file matches mem", crypto_blake2b_hex(payload, 32), crypto_blake2b_file(tmp_file, 32))
test_equal("blake2b_file keyed matches mem",
	crypto_blake2b_hex(payload, 48, "stream-secret"),
	crypto_blake2b_file(tmp_file, 48, "stream-secret"))
test_equal("sha256_file missing returns empty", "", crypto_sha256_file("no_such_crypto_file_999.bin"))
test_equal("sha512_file missing returns empty", "", crypto_sha512_file("no_such_crypto_file_999.bin"))
test_equal("blake2b_file missing returns empty", "", crypto_blake2b_file("no_such_crypto_file_999.bin"))
test_equal("blake2b_file bad out_len returns empty", "", crypto_blake2b_file(tmp_file, 12))
delete_file(tmp_file)

-- Multipart HMAC (RFC 4231 TC2 short key + TC6 131-byte key)
test_equal("HMAC-SHA256 TC2",
	"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
	crypto_hmac_sha256_hex("Jefe", "what do ya want for nothing?"))
test_equal("HMAC-SHA512 TC2",
	"164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554" &
	"9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
	crypto_hmac_sha512_hex("Jefe", "what do ya want for nothing?"))
test_equal("HMAC-SHA256 TC6 (131B key)",
	"60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
	crypto_hmac_sha256_hex(repeat(#AA, 131), "Test Using Larger Than Block-Size Key - Hash Key First"))
test_equal("HMAC-SHA512 TC6 (131B key)",
	"80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352" &
	"6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
	crypto_hmac_sha512_hex(repeat(#AA, 131), "Test Using Larger Than Block-Size Key - Hash Key First"))

-- Constant-time equality
test_equal("crypto_equals equal", 1, crypto_equals("abcdef", "abcdef"))
test_equal("crypto_equals diff content", 0, crypto_equals("abcdef", "abcdeg"))
test_equal("crypto_equals diff length", 0, crypto_equals("abcdef", "abcde"))
test_equal("crypto_equals empty", 1, crypto_equals("", ""))

-- Argon2id password hashing (including embedded NUL byte) & KDF
sequence pw_a = "pass" & {0} & "alpha"
sequence pw_b = "pass" & {0} & "beta"
sequence pw_h = crypto_password_hash(pw_a, CRYPTO_PW_INTERACTIVE)
test_true("password_hash non-empty", length(pw_h) > 0)
test_equal("password_verify matching NUL", 1, crypto_password_verify(pw_h, pw_a))
test_equal("password_verify rejects diff after NUL", 0, crypto_password_verify(pw_h, pw_b))
test_equal("password_verify rejects prefix", 0, crypto_password_verify(pw_h, "pass"))
test_equal("needs_rehash INTERACTIVE=0", 0, crypto_password_needs_rehash(pw_h, CRYPTO_PW_INTERACTIVE))
test_equal("needs_rehash MODERATE=1", 1, crypto_password_needs_rehash(pw_h, CRYPTO_PW_MODERATE))
test_equal("needs_rehash SENSITIVE=1", 1, crypto_password_needs_rehash(pw_h, CRYPTO_PW_SENSITIVE))
test_equal("password_hash invalid level", "", crypto_password_hash(pw_a, 99))

sequence salt = crypto_salt()
sequence k1 = crypto_derive_key(pw_a, salt, 32, CRYPTO_PW_INTERACTIVE)
sequence k2 = crypto_derive_key(pw_a, salt, 32, CRYPTO_PW_INTERACTIVE)
sequence k3 = crypto_derive_key(pw_b, salt, 32, CRYPTO_PW_INTERACTIVE)
test_equal("derive_key length 32", 32, length(k1))
test_equal("derive_key deterministic", 1, crypto_equals(k1, k2))
test_equal("derive_key distinguishes embedded NUL", 0, crypto_equals(k1, k3))
test_equal("derive_key bad salt length", -1, crypto_derive_key(pw_a, "short", 32))
test_equal("derive_key out_len < 16", -1, crypto_derive_key(pw_a, salt, 15))

-- Encodings: Hex, Base64 (ORIGINAL), Base64URL (URLSAFE_NO_PADDING)
sequence raw_bin = {#00, #FB, #FF, #FE, #42}
sequence hex_s = crypto_hex_encode(raw_bin)
test_equal("hex roundtrip", raw_bin, crypto_hex_decode(hex_s))
test_equal("hex decode invalid char", -1, crypto_hex_decode("0a1bzz"))
test_equal("hex decode odd length", -1, crypto_hex_decode("abc"))
test_equal("hex empty", "", crypto_hex_encode({}))
test_equal("hex decode empty", {}, crypto_hex_decode(""))

test_equal("Base64 ORIGINAL padding", "Zg==", crypto_base64_encode("f"))
test_equal("Base64 ORIGINAL roundtrip", raw_bin, crypto_base64_decode(crypto_base64_encode(raw_bin)))
test_equal("Base64URL NO_PADDING", "Zg", crypto_base64url_encode("f"))
test_equal("Base64URL alphabet", "-__-", crypto_base64url_encode({#FB, #FF, #FE}))
test_equal("Base64URL roundtrip", raw_bin, crypto_base64url_decode(crypto_base64url_encode(raw_bin)))
test_equal("Base64URL rejects padding", -1, crypto_base64url_decode("Zg=="))
test_equal("Base64 rejects urlsafe char", -1, crypto_base64_decode("-__-"))

test_report()
