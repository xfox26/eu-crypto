-- Demo 04: Multi-Threaded Stress with std/thread.e

include std/thread.e
include ext/crypto/crypto.e

function worker_task(object item)
	sequence item_str = sprintf("worker-item-%d", {item})
	sequence digest = crypto_sha256_hex(item_str)
	sequence key = crypto_aead_keygen()
	sequence blob = crypto_encrypt(key, item_str, "demo04")
	object pt = crypto_decrypt(key, blob, "demo04")
	sequence kp = crypto_sign_keypair()
	sequence sig = crypto_sign(kp[2], digest)
	integer ok = crypto_verify(kp[1], digest, sig)
	return {item, equal(pt, item_str), ok, digest[1..16]}
end function

puts(1, "=== eu-crypto Demo 04: Threaded Stress ===\n\n")

sequence items = {}
for i = 1 to 16 do
	items = append(items, i)
end for

sequence pool = pool_create(4)
sequence results = pool_map(pool, routine_id("worker_task"), items)
pool_shutdown(pool)

integer passed = 0
for i = 1 to length(results) do
	sequence r = results[i]
	if r[2] = 1 and r[3] = 1 then
		passed += 1
	end if
end for

printf(1, "Completed %d/%d parallel crypto jobs (pool of 4 workers)\n", {passed, length(items)})
if passed != length(items) then
	puts(2, "ERROR: one or more threaded jobs failed\n")
	abort(1)
end if
