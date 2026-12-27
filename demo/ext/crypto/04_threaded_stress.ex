-- ============================================================================
-- Demo 04: Multi-Threaded Crypto Stress with std/thread.e
-- ============================================================================
-- Run: eui demo/ext/crypto/04_threaded_stress.ex
--
-- What you will learn:
--   1. Dispatching CPU-bound crypto jobs across a pool of OS threads with
--      pool_create() / pool_map() / pool_shutdown().
--   2. Mixing CSPRNG, SHA-256, AEAD, and Ed25519 safely with zero global locks.
--   3. Confirming thread-local errors stay isolated inside each worker thread.

include std/thread.e
include ext/crypto/crypto.e

function worker_task(object item)
	sequence item_str = sprintf("worker-item-%d", {item})
	sequence digest   = crypto_sha256_hex(item_str)

	-- Each worker generates independent keys, encrypts/decrypts, and signs
	sequence key  = crypto_aead_keygen()
	sequence blob = crypto_encrypt(key, item_str, "demo04")
	object   pt   = crypto_decrypt(key, blob, "demo04")
	sequence kp   = crypto_sign_keypair()
	sequence sig  = crypto_sign(kp[2], digest)
	integer  ok   = crypto_verify(kp[1], digest, sig)

	-- Deliberately trigger an error on odd items to verify TLS isolation
	integer err_isolated = 1
	if remainder(item, 2) = 1 then
		object bad = crypto_decrypt(key, blob, "bad-aad")
		if not atom(bad) or length(crypto_last_error()) = 0 then
			err_isolated = 0
		end if
	else
		if length(crypto_last_error()) != 0 then
			err_isolated = 0
		end if
	end if

	return {item, equal(pt, item_str), ok, err_isolated}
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
	if r[2] = 1 and r[3] = 1 and r[4] = 1 then
		passed += 1
	end if
end for

printf(1, "Completed %d/%d parallel crypto jobs (pool of 4 workers, TLS errors isolated)\n",
	{passed, length(items)})
if passed != length(items) then
	puts(2, "ERROR: one or more threaded jobs failed\n")
	abort(1)
end if
