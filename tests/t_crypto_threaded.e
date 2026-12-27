include std/unittest.e
include std/thread.e
include ext/crypto/crypto.e

function worker_ops(integer id)
	sequence item_str = sprintf("thread-%d", {id})
	sequence d = crypto_sha256_hex(item_str)
	if length(d) != 64 then
		return -1
	end if

	-- AEAD roundtrip
	sequence key = crypto_aead_keygen()
	sequence blob = crypto_encrypt(key, item_str, "thr")
	object pt = crypto_decrypt(key, blob, "thr")
	if not equal(pt, item_str) then
		return -2
	end if

	-- Ed25519 roundtrip
	sequence kp = crypto_sign_keypair()
	sequence sig = crypto_sign(kp[2], item_str)
	if crypto_verify(kp[1], item_str, sig) != 1 then
		return -3
	end if

	-- Argon2id (only first 2 workers to keep CI/WSL2 fast & low-RAM)
	if id <= 2 then
		sequence h = crypto_password_hash(item_str, CRYPTO_PW_INTERACTIVE)
		if crypto_password_verify(h, item_str) != 1 then
			return -4
		end if
	end if

	-- Verify per-thread error isolation on odd workers
	if remainder(id, 2) = 1 then
		object bad = crypto_decrypt(key, blob, "wrong-aad")
		if not atom(bad) then
			return -5
		end if
		if length(crypto_last_error()) = 0 then
			return -6
		end if
		-- Next valid call clears this thread's error
		sequence d2 = crypto_sha256_hex(item_str)
		if length(d2) != 64 or length(crypto_last_error()) != 0 then
			return -7
		end if
	else
		if length(crypto_last_error()) != 0 then
			return -8
		end if
	end if

	return 1
end function

-- 1) Concurrent explicit threads
sequence tids = {}
integer num_threads = 6
for i = 1 to num_threads do
	tids = append(tids, thread_create(routine_id("worker_ops"), {i}, 1))
end for

for i = 1 to num_threads do
	object res = thread_join(tids[i])
	test_equal(sprintf("thread_create worker %d ok", {i}), {1, 1}, res)
end for

-- 2) Thread pool map
function pool_hash_item(object x)
	return crypto_blake2b_hex(x, 32)
end function

sequence pool = pool_create(4)
sequence inputs = {"one", "two", "three", "four", "five", "six", "seven", "eight"}
sequence outputs = pool_map(pool, routine_id("pool_hash_item"), inputs)
pool_shutdown(pool)

test_equal("pool_map output count", length(inputs), length(outputs))
for i = 1 to length(inputs) do
	test_equal(sprintf("pool_map item %d matches", {i}),
		crypto_blake2b_hex(inputs[i], 32), outputs[i])
end for

test_report()
