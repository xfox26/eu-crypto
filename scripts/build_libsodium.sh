#!/usr/bin/env bash
# Build static libsodium for one of the 6 canonical Threaded Euphoria targets:
#   linux-x64, linux-x86, linux-arm64, linux-arm, windows-x64, windows-x86
#
# Usage:
#   scripts/build_libsodium.sh <platform> [work_dir] [prefix_dir]
#
# Environment overrides:
#   BUILD_JOBS           Parallel make jobs (default: 2)
#   LIBSODIUM_TARBALL    Path to pre-downloaded libsodium tarball (offline use)
#   EXTRA_CFLAGS         Additional CFLAGS (e.g. sanitizer flags)
#   EXTRA_LDFLAGS        Additional LDFLAGS (e.g. sanitizer flags)
#   RUN_SODIUM_CHECK=1   Run `make check` after building (native targets only)

set -euo pipefail

PLATFORM="${1:?Usage: $0 <platform> [work_dir] [prefix_dir]}"
WORK_DIR="${2:-$(pwd)/build/sodium-${PLATFORM}}"
PREFIX_DIR="${3:-$(pwd)/dist/sodium-${PLATFORM}}"
mkdir -p "$WORK_DIR" "$PREFIX_DIR"
WORK_DIR="$(cd "$WORK_DIR" && pwd)"
PREFIX_DIR="$(cd "$PREFIX_DIR" && pwd)"

# Pinned official stable release (ISC License)
# Verified against both download.libsodium.org and github.com/jedisct1/libsodium (2026-12-27)
LIBSODIUM_VERSION="1.0.23"
LIBSODIUM_URL="https://download.libsodium.org/libsodium/releases/libsodium-${LIBSODIUM_VERSION}.tar.gz"
LIBSODIUM_FALLBACK_URL="https://github.com/jedisct1/libsodium/releases/download/${LIBSODIUM_VERSION}-RELEASE/libsodium-${LIBSODIUM_VERSION}.tar.gz"
LIBSODIUM_SHA256="7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4"

JOBS="${BUILD_JOBS:-2}"
EXTRA_CFLAGS="${EXTRA_CFLAGS:-}"
EXTRA_LDFLAGS="${EXTRA_LDFLAGS:-}"
TARBALL="${LIBSODIUM_TARBALL:-${WORK_DIR}/libsodium-${LIBSODIUM_VERSION}.tar.gz}"
STAMP_FILE="${PREFIX_DIR}/.eucrypto-sodium-stamp"
EXPECTED_STAMP="${LIBSODIUM_VERSION}|${LIBSODIUM_SHA256}|${PLATFORM}|${EXTRA_CFLAGS}|${EXTRA_LDFLAGS}"

if [[ -f "${PREFIX_DIR}/lib/libsodium.a" && -f "${PREFIX_DIR}/include/sodium.h" && -f "$STAMP_FILE" ]]; then
    if [[ "$(cat "$STAMP_FILE")" == "$EXPECTED_STAMP" ]]; then
        echo "[build_libsodium] Reusing cached libsodium ${LIBSODIUM_VERSION} for ${PLATFORM} at ${PREFIX_DIR}"
        exit 0
    fi
fi

IS_WIN=0
HOST_TRIPLET=""
CC_BIN=""
AR_BIN=""
RANLIB_BIN=""
STRIP_BIN=""
BASE_CFLAGS="-O2 -fPIC"
BASE_LDFLAGS=""
CONFIGURE_FLAGS=(
    --enable-static
    --disable-shared
    --disable-pie
    --disable-debug
    --disable-dependency-tracking
)

case "$PLATFORM" in
    linux-x64)
        HOST_TRIPLET="x86_64-linux-gnu"
        CC_BIN="${CC:-x86_64-linux-gnu-gcc}"
        AR_BIN="${AR:-x86_64-linux-gnu-ar}"
        RANLIB_BIN="${RANLIB:-x86_64-linux-gnu-ranlib}"
        STRIP_BIN="${STRIP:-x86_64-linux-gnu-strip}"
        CONFIGURE_FLAGS+=(--with-pic)
        ;;
    linux-x86)
        HOST_TRIPLET="i686-linux-gnu"
        CC_BIN="${CC:-i686-linux-gnu-gcc}"
        AR_BIN="${AR:-i686-linux-gnu-ar}"
        RANLIB_BIN="${RANLIB:-i686-linux-gnu-ranlib}"
        STRIP_BIN="${STRIP:-i686-linux-gnu-strip}"
        BASE_CFLAGS="-O2 -fPIC -m32"
        BASE_LDFLAGS="-m32"
        CONFIGURE_FLAGS+=(--with-pic)
        ;;
    linux-arm64)
        HOST_TRIPLET="aarch64-linux-gnu"
        CC_BIN="${CC:-aarch64-linux-gnu-gcc}"
        AR_BIN="${AR:-aarch64-linux-gnu-ar}"
        RANLIB_BIN="${RANLIB:-aarch64-linux-gnu-ranlib}"
        STRIP_BIN="${STRIP:-aarch64-linux-gnu-strip}"
        CONFIGURE_FLAGS+=(--with-pic)
        ;;
    linux-arm)
        HOST_TRIPLET="arm-linux-gnueabihf"
        CC_BIN="${CC:-arm-linux-gnueabihf-gcc}"
        AR_BIN="${AR:-arm-linux-gnueabihf-ar}"
        RANLIB_BIN="${RANLIB:-arm-linux-gnueabihf-ranlib}"
        STRIP_BIN="${STRIP:-arm-linux-gnueabihf-strip}"
        CONFIGURE_FLAGS+=(--with-pic)
        ;;
    windows-x64)
        IS_WIN=1
        HOST_TRIPLET="x86_64-w64-mingw32"
        CC_BIN="${CC:-x86_64-w64-mingw32-gcc}"
        AR_BIN="${AR:-x86_64-w64-mingw32-ar}"
        RANLIB_BIN="${RANLIB:-x86_64-w64-mingw32-ranlib}"
        STRIP_BIN="${STRIP:-x86_64-w64-mingw32-strip}"
        BASE_CFLAGS="-O2 -D_WIN32_WINNT=0x0600"
        CONFIGURE_FLAGS+=(--disable-ssp)
        ;;
    windows-x86)
        IS_WIN=1
        HOST_TRIPLET="i686-w64-mingw32"
        CC_BIN="${CC:-i686-w64-mingw32-gcc}"
        AR_BIN="${AR:-i686-w64-mingw32-ar}"
        RANLIB_BIN="${RANLIB:-i686-w64-mingw32-ranlib}"
        STRIP_BIN="${STRIP:-i686-w64-mingw32-strip}"
        BASE_CFLAGS="-O2 -D_WIN32_WINNT=0x0600"
        CONFIGURE_FLAGS+=(--disable-ssp)
        ;;
    *)
        echo "[build_libsodium] ERROR: Unsupported platform '${PLATFORM}'" >&2
        exit 1
        ;;
esac

if ! command -v "$CC_BIN" >/dev/null 2>&1; then
    if [[ "$PLATFORM" == "linux-x64" ]] && command -v gcc >/dev/null 2>&1; then
        CC_BIN="gcc"
        AR_BIN="ar"
        RANLIB_BIN="ranlib"
        STRIP_BIN="strip"
    else
        echo "[build_libsodium] ERROR: Compiler not found: ${CC_BIN}" >&2
        exit 1
    fi
fi

# Fallback to generic binutils names if prefixed tools are absent
if ! command -v "$AR_BIN" >/dev/null 2>&1; then AR_BIN="ar"; fi
if ! command -v "$RANLIB_BIN" >/dev/null 2>&1; then RANLIB_BIN="ranlib"; fi
if ! command -v "$STRIP_BIN" >/dev/null 2>&1; then STRIP_BIN="strip"; fi

verify_sha256() {
    local file="$1"
    local actual=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    else
        echo "[build_libsodium] ERROR: Neither sha256sum nor shasum found." >&2
        return 1
    fi
    if [[ "$actual" != "$LIBSODIUM_SHA256" ]]; then
        echo "[build_libsodium] ERROR: SHA-256 mismatch for ${file}" >&2
        echo "  expected: ${LIBSODIUM_SHA256}" >&2
        echo "  actual:   ${actual}" >&2
        return 1
    fi
}

if [[ ! -f "$TARBALL" ]]; then
    echo "[build_libsodium] Downloading libsodium ${LIBSODIUM_VERSION}..."
    mkdir -p "$(dirname "$TARBALL")"
    tmp_tar="${TARBALL}.tmp"
    if ! curl -fsSL --retry 3 --retry-delay 2 -o "$tmp_tar" "$LIBSODIUM_URL"; then
        echo "[build_libsodium] Primary URL failed, trying GitHub release mirror..."
        curl -fsSL --retry 3 --retry-delay 2 -o "$tmp_tar" "$LIBSODIUM_FALLBACK_URL"
    fi
    mv "$tmp_tar" "$TARBALL"
fi

verify_sha256 "$TARBALL"

SRC_DIR="${WORK_DIR}/src/libsodium-${LIBSODIUM_VERSION}"
BUILD_DIR="${WORK_DIR}/build"
rm -rf "${WORK_DIR}/src" "$BUILD_DIR"
mkdir -p "${WORK_DIR}/src" "$BUILD_DIR"
tar -xzf "$TARBALL" -C "${WORK_DIR}/src"

if [[ ! -x "${SRC_DIR}/configure" ]]; then
    echo "[build_libsodium] ERROR: Missing executable configure script at ${SRC_DIR}/configure" >&2
    exit 1
fi

# On Linux/POSIX when building natively for the host without cross-compiler,
# keep --host set only when cross-compiling or when valid.
if [[ "$IS_WIN" -eq 0 ]]; then
    HOST_ARG=("--host=${HOST_TRIPLET}")
else
    HOST_ARG=("--host=${HOST_TRIPLET}")
fi

FULL_CFLAGS="${BASE_CFLAGS}${EXTRA_CFLAGS:+ ${EXTRA_CFLAGS}}"
FULL_LDFLAGS="${BASE_LDFLAGS}${EXTRA_LDFLAGS:+ ${EXTRA_LDFLAGS}}"

echo "[build_libsodium] Configuring libsodium ${LIBSODIUM_VERSION} for ${PLATFORM} (CC=${CC_BIN}, jobs=${JOBS})..."
(
    cd "$BUILD_DIR"
    env \
        CC="$CC_BIN" \
        AR="$AR_BIN" \
        RANLIB="$RANLIB_BIN" \
        STRIP="$STRIP_BIN" \
        CFLAGS="$FULL_CFLAGS" \
        LDFLAGS="$FULL_LDFLAGS" \
        "${SRC_DIR}/configure" \
            "${HOST_ARG[@]}" \
            --prefix="$PREFIX_DIR" \
            "${CONFIGURE_FLAGS[@]}"
)

echo "[build_libsodium] Building libsodium ${LIBSODIUM_VERSION} for ${PLATFORM}..."
make -C "$BUILD_DIR" -j"$JOBS"

if [[ "${RUN_SODIUM_CHECK:-0}" == "1" ]]; then
    echo "[build_libsodium] Running libsodium test suite..."
    make -C "$BUILD_DIR" -j"$JOBS" check
fi

echo "[build_libsodium] Installing libsodium ${LIBSODIUM_VERSION} to ${PREFIX_DIR}..."
make -C "$BUILD_DIR" install

if [[ ! -f "${PREFIX_DIR}/lib/libsodium.a" || ! -f "${PREFIX_DIR}/include/sodium.h" ]]; then
    echo "[build_libsodium] ERROR: Installation incomplete in ${PREFIX_DIR}" >&2
    exit 1
fi

printf '%s\n' "$EXPECTED_STAMP" > "$STAMP_FILE"
echo "[build_libsodium] Done: ${PREFIX_DIR}/lib/libsodium.a"
