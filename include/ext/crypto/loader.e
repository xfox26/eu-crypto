--**
-- **Low-Level FFI Loader & Bindings** (`namespace eucrypto_loader`).
--
-- Handles zero-config native library discovery (`<eu_root>/lib/`, `$EUDIR/lib/`,
-- `./lib/`, then OS loader fallback — never calls `SetDllDirectoryW`), provides
-- `dlerror()` diagnostics on POSIX, defines portable cross-architecture C types
-- (`EU_C_PTR`, `EU_C_SIZE_T`), and binds all 30 flat C shim functions exported by
-- `libeucrypto.so` / `eucrypto.dll`.
--
-- Most applications should `include ext/crypto/crypto.e` instead of importing
-- this module directly.

namespace eucrypto_loader

include std/dll.e
include std/filesys.e
include std/machine.e
include std/os.e

-- Portable exact-width C integer types across all 6 target architectures
-- and Euphoria 4.1 / 4.2 `std/dll.e` versions ([EINS-011]).
ifdef BITS64 then
	public constant
		-- Pointer-width unsigned integer FFI type (`C_POINTER`).
		EU_C_PTR = C_POINTER,
		-- Portable `size_t` FFI type (`C_POINTER` on 64-bit, `C_UINT` on 32-bit).
		EU_C_SIZE_T = C_POINTER,
		-- Byte width of C `size_t` (`8` on 64-bit, `4` on 32-bit).
		EU_SIZE_T_BYTES = 8
elsedef
	public constant
		-- Pointer-width unsigned integer FFI type (`C_POINTER`).
		EU_C_PTR = C_POINTER,
		-- Portable `size_t` FFI type (`C_POINTER` on 64-bit, `C_UINT` on 32-bit).
		EU_C_SIZE_T = C_UINT,
		-- Byte width of C `size_t` (`8` on 64-bit, `4` on 32-bit).
		EU_SIZE_T_BYTES = 4
end ifdef

function parent_dir(sequence path)
	integer n = length(path)
	while n > 0 and path[n] != '/' and path[n] != '\\' do
		n -= 1
	end while
	if n <= 1 then
		return ""
	end if
	return path[1 .. n - 1]
end function

function exe_eu_root()
	sequence cmd = command_line()
	if length(cmd) < 1 or length(cmd[1]) = 0 then
		return ""
	end if
	sequence bin_dir = parent_dir(cmd[1])
	if length(bin_dir) = 0 then
		return ""
	end if
	return parent_dir(bin_dir)
end function

function join_lib_path(sequence base, sequence lib_name)
	if length(base) = 0 then
		return lib_name
	end if
	if base[$] = '/' or base[$] = '\\' then
		return base & "lib" & SLASH & lib_name
	end if
	return base & SLASH & "lib" & SLASH & lib_name
end function

sequence g_last_load_error = ""
integer  g_dlerr_inited = 0
integer  g_c_dlerror = -1

procedure init_dlerror()
	if g_dlerr_inited then
		return
	end if
	g_dlerr_inited = 1
	ifdef UNIX then
		atom dl_lib = open_dll("libc.so.6")
		if dl_lib != 0 then
			g_c_dlerror = define_c_func(dl_lib, "dlerror", {}, C_POINTER)
		end if
		if g_c_dlerror = -1 then
			dl_lib = open_dll("libdl.so.2")
			if dl_lib != 0 then
				g_c_dlerror = define_c_func(dl_lib, "dlerror", {}, C_POINTER)
			end if
		end if
	end ifdef
end procedure

function last_dl_error()
	ifdef UNIX then
		if g_c_dlerror != -1 then
			atom p = c_func(g_c_dlerror, {})
			if p != 0 then
				return peek_string(p)
			end if
		end if
	end ifdef
	return ""
end function

--**
-- Locate and open a shared library using the canonical zero-config Bundle search
-- order (`<eu_root>/lib/`, `$EUDIR/lib/`, `./lib/`, then OS loader fallback).
-- Thread-safety note: never calls `SetDllDirectoryW`.
--
-- Parameters:
-- - `candidates`: sequence of library filenames to try.
-- - `display_name`: human-readable package label for diagnostics.
--
-- Returns:
-- Non-zero `open_dll()` handle on success, or `0` if none could be loaded.
public function load_ext_library(sequence candidates, sequence display_name)
	sequence roots = {}
	sequence eu_root = exe_eu_root()
	object env_eudir = getenv("EUDIR")
	g_last_load_error = ""
	init_dlerror()

	if length(eu_root) > 0 then
		roots = append(roots, eu_root)
	end if
	if atom(env_eudir) = 0 and length(env_eudir) > 0 then
		roots = append(roots, env_eudir)
	end if
	roots = append(roots, ".")

	for r = 1 to length(roots) do
		for i = 1 to length(candidates) do
			sequence full_path = join_lib_path(roots[r], candidates[i])
			if file_exists(full_path) then
				atom lib = open_dll(full_path)
				if lib != 0 then
					return lib
				end if
				sequence err = last_dl_error()
				if length(err) > 0 then
					g_last_load_error = err
				else
					g_last_load_error = full_path & ": open_dll() failed"
				end if
			end if
		end for
	end for

	for i = 1 to length(candidates) do
		atom lib = open_dll(candidates[i])
		if lib != 0 then
			return lib
		end if
	end for

	return 0
end function

--**
-- Apply the `'+'` `cdecl` symbol prefix automatically on Windows 32-bit builds (`[EINS-002]`).
--
-- Parameters:
-- - `name`: bare exported C symbol name (without `'+'`).
--
-- Returns:
-- `"+" & name` on Windows 32-bit, or `name` unchanged on all other targets.
public function c_sym(sequence name)
	ifdef WINDOWS then
		ifdef BITS32 then
			return "+" & name
		end ifdef
	end ifdef
	return name
end function

--**
-- Cached native shared-library handle (`libeucrypto.so` / `eucrypto.dll`).
-- Populated lazily by `get_eucrypto_dll()`.
public atom eucrypto_dll = 0

--**
-- Lazily load and return the native `eu-crypto` shared library handle.
-- Aborts with a diagnostic message on `stderr` if the library cannot be found.
--
-- Returns:
-- Non-zero shared library handle (`libeucrypto.so` on Linux, `eucrypto.dll` on Windows).
public function get_eucrypto_dll()
	if eucrypto_dll != 0 then
		return eucrypto_dll
	end if
	sequence candidates
	ifdef WINDOWS then
		candidates = {"eucrypto.dll"}
	elsedef
		candidates = {"libeucrypto.so", "libeucrypto.so.0"}
	end ifdef
	eucrypto_dll = load_ext_library(candidates, "eu-crypto")
	if eucrypto_dll = 0 then
		puts(2, "ERROR [eu-crypto]: could not load shared library (expected lib/libeucrypto.so or lib/eucrypto.dll).\n")
		if length(g_last_load_error) > 0 then
			puts(2, "  cause: " & g_last_load_error & "\n")
		end if
		abort(1)
	end if
	return eucrypto_dll
end function

--**
-- Bind a C function exported by `eucrypto` using portable `cdecl` naming (`c_sym()`).
-- Aborts with a diagnostic message if the symbol is missing.
--
-- Parameters:
-- - `name`: exported C function symbol name.
-- - `args`: sequence of `std/dll.e` parameter type constants.
-- - `ret`: `std/dll.e` return type constant.
--
-- Returns:
-- Integer C routine ID suitable for `c_func()`.
public function eucrypto_bind_func(sequence name, sequence args, atom ret)
	atom lib = get_eucrypto_dll()
	integer rid = define_c_func(lib, c_sym(name), args, ret)
	if rid = -1 then
		puts(2, "ERROR [eu-crypto]: missing exported C function '" & name & "'.\n")
		abort(1)
	end if
	return rid
end function

--**
-- Bind a C procedure (void return) exported by `eucrypto` using portable `cdecl` naming.
-- Aborts with a diagnostic message if the symbol is missing.
--
-- Parameters:
-- - `name`: exported C procedure symbol name.
-- - `args`: sequence of `std/dll.e` parameter type constants.
--
-- Returns:
-- Integer C routine ID suitable for `c_proc()`.
public function eucrypto_bind_proc(sequence name, sequence args)
	atom lib = get_eucrypto_dll()
	integer rid = define_c_proc(lib, c_sym(name), args)
	if rid = -1 then
		puts(2, "ERROR [eu-crypto]: missing exported C procedure '" & name & "'.\n")
		abort(1)
	end if
	return rid
end function

-- ============================================================================
-- Bound C Shim Routines (matching c_src/eucrypto.h)
-- ============================================================================

public constant
	-- C binding: `const char *eucrypto_version(void)`.
	C_EUCRYPTO_VERSION             = eucrypto_bind_func("eucrypto_version", {}, C_POINTER),
	-- C binding: `const char *eucrypto_last_error(void)`.
	C_EUCRYPTO_LAST_ERROR          = eucrypto_bind_func("eucrypto_last_error", {}, C_POINTER),
	-- C binding: `int eucrypto_init(void)`.
	C_EUCRYPTO_INIT                = eucrypto_bind_func("eucrypto_init", {}, C_INT),

	-- C binding: `int eucrypto_random_bytes(uint8_t *out, size_t len)`.
	C_EUCRYPTO_RANDOM_BYTES        = eucrypto_bind_func("eucrypto_random_bytes", {EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_salt(uint8_t *out, size_t out_len)`.
	C_EUCRYPTO_SALT                = eucrypto_bind_func("eucrypto_salt", {EU_C_PTR, EU_C_SIZE_T}, C_INT),

	-- C binding: `int eucrypto_pw_hash(const char *pw, size_t pw_len, int level, char *out_str, size_t out_cap)`.
	C_EUCRYPTO_PW_HASH             = eucrypto_bind_func("eucrypto_pw_hash", {EU_C_PTR, EU_C_SIZE_T, C_INT, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_pw_verify(const char *hash_str, const char *pw, size_t pw_len)`.
	C_EUCRYPTO_PW_VERIFY           = eucrypto_bind_func("eucrypto_pw_verify", {EU_C_PTR, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_pw_needs_rehash(const char *hash_str, int level)`.
	C_EUCRYPTO_PW_NEEDS_REHASH     = eucrypto_bind_func("eucrypto_pw_needs_rehash", {EU_C_PTR, C_INT}, C_INT),
	-- C binding: `int eucrypto_derive_key(const char *pw, size_t pw_len, const uint8_t *salt, size_t salt_len, int level, uint8_t *out_key, size_t out_len)`.
	C_EUCRYPTO_DERIVE_KEY          = eucrypto_bind_func("eucrypto_derive_key", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, C_INT, EU_C_PTR, EU_C_SIZE_T}, C_INT),

	-- C binding: `int eucrypto_sha256(const uint8_t *data, size_t len, uint8_t *out32)`.
	C_EUCRYPTO_SHA256              = eucrypto_bind_func("eucrypto_sha256", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR}, C_INT),
	-- C binding: `int eucrypto_sha256_file(const char *path, char *out_hex, size_t out_cap)`.
	C_EUCRYPTO_SHA256_FILE         = eucrypto_bind_func("eucrypto_sha256_file", {EU_C_PTR, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_sha512(const uint8_t *data, size_t len, uint8_t *out64)`.
	C_EUCRYPTO_SHA512              = eucrypto_bind_func("eucrypto_sha512", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR}, C_INT),
	-- C binding: `int eucrypto_sha512_file(const char *path, char *out_hex, size_t out_cap)`.
	C_EUCRYPTO_SHA512_FILE         = eucrypto_bind_func("eucrypto_sha512_file", {EU_C_PTR, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_blake2b(const uint8_t *data, size_t len, const uint8_t *key, size_t key_len, uint8_t *out, size_t out_len)`.
	C_EUCRYPTO_BLAKE2B             = eucrypto_bind_func("eucrypto_blake2b", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_blake2b_file(const char *path, const uint8_t *key, size_t key_len, size_t out_len, char *out_hex, size_t out_cap)`.
	C_EUCRYPTO_BLAKE2B_FILE        = eucrypto_bind_func("eucrypto_blake2b_file", {EU_C_PTR, EU_C_PTR, EU_C_SIZE_T, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T}, C_INT),

	-- C binding: `int eucrypto_hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t *out32)`.
	C_EUCRYPTO_HMAC_SHA256         = eucrypto_bind_func("eucrypto_hmac_sha256", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR}, C_INT),
	-- C binding: `int eucrypto_hmac_sha512(const uint8_t *key, size_t key_len, const uint8_t *data, size_t data_len, uint8_t *out64)`.
	C_EUCRYPTO_HMAC_SHA512         = eucrypto_bind_func("eucrypto_hmac_sha512", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR}, C_INT),
	-- C binding: `int eucrypto_memcmp(const uint8_t *a, size_t len_a, const uint8_t *b, size_t len_b)`.
	C_EUCRYPTO_MEMCMP              = eucrypto_bind_func("eucrypto_memcmp", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T}, C_INT),

	-- C binding: `int eucrypto_aead_encrypt(...)`.
	C_EUCRYPTO_AEAD_ENCRYPT        = eucrypto_bind_func("eucrypto_aead_encrypt", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR}, C_INT),
	-- C binding: `int eucrypto_aead_decrypt(...)`.
	C_EUCRYPTO_AEAD_DECRYPT        = eucrypto_bind_func("eucrypto_aead_decrypt", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR}, C_INT),

	-- C binding: `int eucrypto_sign_keypair(uint8_t *pk32, size_t pk_len, uint8_t *sk64, size_t sk_len)`.
	C_EUCRYPTO_SIGN_KEYPAIR        = eucrypto_bind_func("eucrypto_sign_keypair", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_sign(const uint8_t *sk64, size_t sk_len, const uint8_t *msg, size_t msg_len, uint8_t *sig64, size_t sig_len)`.
	C_EUCRYPTO_SIGN                = eucrypto_bind_func("eucrypto_sign", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_verify(const uint8_t *pk32, size_t pk_len, const uint8_t *msg, size_t msg_len, const uint8_t *sig64, size_t sig_len)`.
	C_EUCRYPTO_VERIFY              = eucrypto_bind_func("eucrypto_verify", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T}, C_INT),

	-- C binding: `int eucrypto_hex_encode(const uint8_t *bin, size_t bin_len, char *out_hex, size_t out_cap)`.
	C_EUCRYPTO_HEX_ENCODE          = eucrypto_bind_func("eucrypto_hex_encode", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_hex_decode(const char *hex, size_t hex_len, uint8_t *out_bin, size_t out_cap, size_t *out_len)`.
	C_EUCRYPTO_HEX_DECODE          = eucrypto_bind_func("eucrypto_hex_decode", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR}, C_INT),
	-- C binding: `size_t eucrypto_base64_encoded_len(size_t bin_len, int urlsafe_nopad)`.
	C_EUCRYPTO_BASE64_ENCODED_LEN  = eucrypto_bind_func("eucrypto_base64_encoded_len", {EU_C_SIZE_T, C_INT}, EU_C_SIZE_T),
	-- C binding: `int eucrypto_base64_encode(const uint8_t *bin, size_t bin_len, char *out, size_t out_cap)`.
	C_EUCRYPTO_BASE64_ENCODE       = eucrypto_bind_func("eucrypto_base64_encode", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_base64_decode(const char *b64, size_t b64_len, uint8_t *out_bin, size_t out_cap, size_t *out_len)`.
	C_EUCRYPTO_BASE64_DECODE       = eucrypto_bind_func("eucrypto_base64_decode", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR}, C_INT),
	-- C binding: `int eucrypto_base64url_encode(const uint8_t *bin, size_t bin_len, char *out, size_t out_cap)`.
	C_EUCRYPTO_BASE64URL_ENCODE    = eucrypto_bind_func("eucrypto_base64url_encode", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T}, C_INT),
	-- C binding: `int eucrypto_base64url_decode(const char *b64, size_t b64_len, uint8_t *out_bin, size_t out_cap, size_t *out_len)`.
	C_EUCRYPTO_BASE64URL_DECODE    = eucrypto_bind_func("eucrypto_base64url_decode", {EU_C_PTR, EU_C_SIZE_T, EU_C_PTR, EU_C_SIZE_T, EU_C_PTR}, C_INT)
