# AGENTS.md — `eu-crypto`

## Project Overview
- **Package:** `eu-crypto` (official self-contained cryptography and hashing extension for the **Threaded Euphoria Bundle**)
- **Underlying C Library:** `libsodium` (ISC License, statically linked)
- **Single Native Binary:** `lib/libeucrypto.so` (Linux) / `lib/eucrypto.dll` (Windows) exporting **only `eucrypto_*` symbols**
- **Targets:** `linux-x64`, `linux-x86`, `linux-arm64`, `linux-arm`, `windows-x64`, `windows-x86`

## Shared Ecosystem Hub (READ FIRST)
Before starting any phase, read `/home/doug/eu-ecosystem/`:
- `SPEC_BUNDLE.md` — package layout (`lib/`, `include/ext/crypto/`, `demo/ext/crypto/`, `docs/ext/crypto/`), archive naming, `linux-arm`, `refresh-bundle.yml`
- `SPEC_API_STYLE.md` — clean `snake_case` API, zero raw C structs/pointers in Layer 1, thread-local errors
- `LOADER_TEMPLATE.e` — zero-config shared-library loader (never `SetDllDirectoryW`, `object env_eudir = getenv("EUDIR")`, `dlerror()`, `c_sym()`)
- `DOCS_TEMPLATE.md` & `gen_ext_docs.py` — `--**` Markdown docstrings -> `docs/ext/crypto/{README,API,THREADING}.md`
- `CI_MATRIX.md` & `INSIGHTS_SHARED.md` — MinGW `-static-libgcc`, TSan/ASan, WSL2 3.8 GiB RAM limit (`-j2`), `[EINS-002]` (`'+'` prefix on Win32 `cdecl`), `[EINS-011]` (`EU_C_PTR`/`EU_C_SIZE_T`), `[EINS-013]` (native Win32 TLS `TlsAlloc`/`DllMain` instead of `_Thread_local` to avoid `libwinpthread-1.dll` on MinGW `posix`)
- `BUGS_AND_RISKS.md` — track `[RISK-080..084]`

## Project-Specific Design Rules (Locked)
1. **Namespace:** `namespace crypto` in `include/ext/crypto/crypto.e` (verified zero collision with `std/*.e`).
2. **Thread-Safe Init & Errors:**
   - Initialize `sodium_init()` via `pthread_once` (POSIX) / `InitOnceExecuteOnce` (Windows).
   - Store `eucrypto_last_error()` in `_Thread_local` (POSIX) and native Win32 TLS (`TlsAlloc`/`TlsGetValue`/`TlsSetValue` + cleanup in `DllMain(DLL_THREAD_DETACH)`) on Windows (`[EINS-013]`).
3. **Zero Leaked Symbols & `glibc <= 2.36`:**
   - Use linker version script `c_src/eucrypto.map` (`-Wl,--version-script` + `-Wl,--exclude-libs,ALL`) on Linux and `__declspec(dllexport)` + `-static-libgcc` on Windows.
   - Linux `release.yml` MUST build all 4 Linux targets inside `debian:bookworm` and verify `readelf --version-info` <= `GLIBC_2.36`, `nm -D` (zero leaked `sodium_*`/`crypto_*`/`randombytes_*` symbols), and `objdump -p` (zero `libgcc`/`libwinpthread` DLL deps on Windows).
4. **Windows Build & Paths:**
   - Define `-DSODIUM_STATIC=1` when compiling `eucrypto.c`/`test_eucrypto.c` against static `libsodium.a` on Windows.
   - Open files in `eucrypto_sha256_file` / `eucrypto_sha512_file` / `eucrypto_blake2b_file` via `_wfopen` (UTF-8 -> UTF-16) on Windows.
   - On GitHub `windows-latest`, run tests/demos with `eui.exe -batch </dev/null` (avoids MSYS2 UCRT vs `msvcrt` `eu.a` mismatch seen in `eu-image`).
5. **libsodium Safety Rules:**
   - Use multipart `crypto_auth_hmacsha{256,512}_init/_update/_final` for HMAC (supports arbitrary-length keys, unlike one-shot 32/64B variants).
   - Always pass `(const char *pw, size_t pw_len)` to `crypto_pwhash_str*()` / `crypto_pwhash()` (supports embedded `\0` bytes).
   - Validate BLAKE2b `out_len` in `16..64`; return hex (or `""` on error) from all `*_file` hash functions (`sha256`, `sha512`, `blake2b` with optional `key=""`).
   - Standardize Base64 as `ORIGINAL` (with `=`) and Base64URL as `URLSAFE_NO_PADDING` (RFC 4648 §5).
   - `eucrypto_memcmp` returns `0` immediately on length mismatch; otherwise calls `sodium_memcmp`.
   - Do **not** run `CRYPTO_PW_SENSITIVE` (1 GiB RAM) inside automated tests on WSL2 (~3.8 GiB) or sanitizer runners; test `INTERACTIVE` (and optionally 1 `MODERATE` case).
6. **Memory Hygiene & Docs:**
   - Zero temporary key/password buffers in C with `sodium_memzero()` before returning. Document in `docs/ext/crypto/THREADING.md` that Euphoria sequences are immutable VM-heap values.
   - `docs/ext/crypto/` uses `{README.md, API.md, THREADING.md}` (rendered by `build_bundle_docs.py`). Put security guidance inside `THREADING.md` (Security & Threading Guide) so it is included in the offline Bundle HTML manual.
7. **Modern Euphoria style:** call functions directly without dummy `{} = func(...)` discards; use `allocate_string(s)` + explicit `free(p)` in FFI wrappers.

## Rules & Toolchain
- Git identity: `Douglas Pereira <xfox26@gmail.com>`.
- Remote `origin` on `https://github.com/xfox26/eu-crypto.git` (branch `main`). **ALWAYS `git push` immediately after every commit.**
- Execute strictly **one phase at a time** following `/home/doug/eu-ecosystem/prompts/09_eu_crypto.md`. Present a concise plan and wait for approval before starting each phase.
- Toolchain: `threaded_euphoria` `v4.2.0-threaded.10+` (`eui`, `euc`, `eutest` on `PATH` and `/home/doug/threadEU/source/build-linux-x64/`).
- Always pass `-batch </dev/null` when running Windows `.exe` binaries under WSL2 interop (and relative paths only).
- Cap parallel builds at `-j2` (WSL2 ~3.8 GiB RAM + 1 GiB swap).
- Update `/home/doug/eu-ecosystem/STATUS.md` and `ECOSYSTEM_STATE.json` after each milestone (local commit only in `eu-ecosystem`, never push).
