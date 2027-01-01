cmake_minimum_required(VERSION 3.16)

# Derive version string automatically from Git tag (or -DEUCRYPTO_VERSION=...)
if(NOT DEFINED EUCRYPTO_VERSION OR EUCRYPTO_VERSION STREQUAL "")
    find_package(Git QUIET)
    if(GIT_FOUND)
        execute_process(
            COMMAND "${GIT_EXECUTABLE}" describe --tags --always --dirty
            WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
            OUTPUT_VARIABLE EUCRYPTO_GIT_VERSION
            OUTPUT_STRIP_TRAILING_WHITESPACE
            ERROR_QUIET
        )
    endif()
    if(EUCRYPTO_GIT_VERSION)
        string(REGEX REPLACE "^v" "" EUCRYPTO_VERSION "${EUCRYPTO_GIT_VERSION}")
    else()
        set(EUCRYPTO_VERSION "0.1.1-dev")
    endif()
endif()

if(EUCRYPTO_VERSION MATCHES "^([0-9]+\\.[0-9]+\\.[0-9]+)")
    set(EUCRYPTO_SEMVER "${CMAKE_MATCH_1}")
else()
    set(EUCRYPTO_SEMVER "0.1.1")
endif()

project(eucrypto
    VERSION "${EUCRYPTO_SEMVER}"
    LANGUAGES C
)
message(STATUS "eu-crypto version: ${EUCRYPTO_VERSION} (semver ${EUCRYPTO_SEMVER})")

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)

set(EUCRYPTO_SODIUM_DIR "" CACHE PATH "Optional local prefix containing include/sodium.h and lib/libsodium.a")
set(EUCRYPTO_SODIUM_PLATFORM "" CACHE STRING "Optional canonical platform name for scripts/build_libsodium.sh")

option(EUCRYPTO_BUILD_TESTS "Build C smoke tests" ON)
option(EUCRYPTO_ENABLE_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(EUCRYPTO_ENABLE_TSAN "Enable ThreadSanitizer" OFF)

if(EUCRYPTO_ENABLE_ASAN AND EUCRYPTO_ENABLE_TSAN)
    message(FATAL_ERROR "EUCRYPTO_ENABLE_ASAN and EUCRYPTO_ENABLE_TSAN cannot be enabled simultaneously.")
endif()

set(EUCRYPTO_SAN_FLAGS "")
if(EUCRYPTO_ENABLE_ASAN)
    list(APPEND EUCRYPTO_SAN_FLAGS -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1)
elseif(EUCRYPTO_ENABLE_TSAN)
    list(APPEND EUCRYPTO_SAN_FLAGS -fsanitize=thread -fno-omit-frame-pointer -g -O1)
endif()

# ============================================================================
# Resolve / build static libsodium ([RISK-083])
# ============================================================================
if(EUCRYPTO_SODIUM_DIR STREQUAL "")
    if(EUCRYPTO_SODIUM_PLATFORM STREQUAL "")
        if(WIN32)
            if(CMAKE_SIZEOF_VOID_P EQUAL 8)
                set(EUCRYPTO_SODIUM_PLATFORM "windows-x64")
            else()
                set(EUCRYPTO_SODIUM_PLATFORM "windows-x86")
            endif()
        else()
            string(TOLOWER "${CMAKE_SYSTEM_PROCESSOR}" _eu_proc)
            if(_eu_proc MATCHES "^(x86_64|amd64)$")
                if(CMAKE_SIZEOF_VOID_P EQUAL 4)
                    set(EUCRYPTO_SODIUM_PLATFORM "linux-x86")
                else()
                    set(EUCRYPTO_SODIUM_PLATFORM "linux-x64")
                endif()
            elseif(_eu_proc MATCHES "^(i[3-6]86|x86)$")
                set(EUCRYPTO_SODIUM_PLATFORM "linux-x86")
            elseif(_eu_proc MATCHES "^(aarch64|arm64)$")
                set(EUCRYPTO_SODIUM_PLATFORM "linux-arm64")
            elseif(_eu_proc MATCHES "^arm")
                set(EUCRYPTO_SODIUM_PLATFORM "linux-arm")
            else()
                message(FATAL_ERROR "Cannot infer EUCRYPTO_SODIUM_PLATFORM from '${CMAKE_SYSTEM_PROCESSOR}'. Pass -DEUCRYPTO_SODIUM_PLATFORM=... or -DEUCRYPTO_SODIUM_DIR=...")
            endif()
        endif()
    endif()

    set(_sodium_work "${CMAKE_BINARY_DIR}/sodium-work")
    set(_sodium_prefix "${CMAKE_BINARY_DIR}/sodium-prefix")
    set(_sodium_script "${CMAKE_CURRENT_SOURCE_DIR}/../scripts/build_libsodium.sh")
    if(NOT EXISTS "${_sodium_script}")
        message(FATAL_ERROR "Missing build script: ${_sodium_script}")
    endif()

    string(JOIN " " _san_flags_str ${EUCRYPTO_SAN_FLAGS})
    set(_env_args "BUILD_JOBS=2")
    if(NOT _san_flags_str STREQUAL "")
        list(APPEND _env_args "EXTRA_CFLAGS=${_san_flags_str}" "EXTRA_LDFLAGS=${_san_flags_str}")
    endif()
    if(DEFINED ENV{LIBSODIUM_TARBALL} AND NOT "$ENV{LIBSODIUM_TARBALL}" STREQUAL "")
        list(APPEND _env_args "LIBSODIUM_TARBALL=$ENV{LIBSODIUM_TARBALL}")
    endif()
    if(DEFINED ENV{BUILD_JOBS} AND NOT "$ENV{BUILD_JOBS}" STREQUAL "")
        list(APPEND _env_args "BUILD_JOBS=$ENV{BUILD_JOBS}")
    endif()

    message(STATUS "Building static libsodium for ${EUCRYPTO_SODIUM_PLATFORM} via ${_sodium_script}")
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env ${_env_args} bash "${_sodium_script}"
                "${EUCRYPTO_SODIUM_PLATFORM}" "${_sodium_work}" "${_sodium_prefix}"
        RESULT_VARIABLE _sodium_rc
    )
    if(NOT _sodium_rc EQUAL 0)
        message(FATAL_ERROR "scripts/build_libsodium.sh failed with exit code ${_sodium_rc}")
    endif()
    set(EUCRYPTO_SODIUM_DIR "${_sodium_prefix}")
endif()

set(EUCRYPTO_SODIUM_INCLUDE_DIR "${EUCRYPTO_SODIUM_DIR}/include")
set(EUCRYPTO_SODIUM_LIB "${EUCRYPTO_SODIUM_DIR}/lib/libsodium.a")

if(NOT EXISTS "${EUCRYPTO_SODIUM_INCLUDE_DIR}/sodium.h")
    message(FATAL_ERROR "sodium.h not found in ${EUCRYPTO_SODIUM_INCLUDE_DIR}")
endif()
if(NOT EXISTS "${EUCRYPTO_SODIUM_LIB}")
    message(FATAL_ERROR "libsodium.a not found at ${EUCRYPTO_SODIUM_LIB}")
endif()

add_library(sodium_static STATIC IMPORTED GLOBAL)
set_target_properties(sodium_static PROPERTIES
    IMPORTED_LOCATION "${EUCRYPTO_SODIUM_LIB}"
    INTERFACE_INCLUDE_DIRECTORIES "${EUCRYPTO_SODIUM_INCLUDE_DIR}"
)

# ============================================================================
# Self-contained shared library: libeucrypto.so (Linux) / eucrypto.dll (Windows)
# ============================================================================
add_library(eucrypto SHARED
    eucrypto.c
)
target_include_directories(eucrypto
    PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}"
    PRIVATE "${EUCRYPTO_SODIUM_INCLUDE_DIR}"
)
target_compile_definitions(eucrypto PRIVATE
    EUCRYPTO_EXPORTS
    EUCRYPTO_VERSION_STR="${EUCRYPTO_VERSION}"
)
target_link_libraries(eucrypto PRIVATE
    sodium_static
)

set_target_properties(eucrypto PROPERTIES
    OUTPUT_NAME "eucrypto"
    PREFIX "${CMAKE_SHARED_LIBRARY_PREFIX}"
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON
    C_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN ON
    VERSION "${PROJECT_VERSION}"
    SOVERSION "${PROJECT_VERSION_MAJOR}"
)

if(MSVC)
    target_compile_options(eucrypto PRIVATE /W4)
else()
    target_compile_options(eucrypto PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(WIN32)
    # Canonical bundle name is eucrypto.dll (no lib prefix on MinGW)
    set_target_properties(eucrypto PROPERTIES PREFIX "")
    # Required when compiling against static libsodium.a on Windows (avoids dllimport)
    target_compile_definitions(eucrypto PRIVATE SODIUM_STATIC=1)
    if(MINGW)
        target_compile_definitions(eucrypto PRIVATE _WIN32_WINNT=0x0600)
        target_link_options(eucrypto PRIVATE -static-libgcc -Wl,--kill-at -Wl,--exclude-libs,ALL)
    endif()
else()
    target_compile_options(eucrypto PRIVATE -pthread)
    target_link_options(eucrypto PRIVATE
        -pthread
        "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/eucrypto.map"
        -Wl,--exclude-libs,ALL
    )
endif()

if(EUCRYPTO_SAN_FLAGS)
    target_compile_options(eucrypto PRIVATE ${EUCRYPTO_SAN_FLAGS})
    target_link_options(eucrypto PRIVATE ${EUCRYPTO_SAN_FLAGS})
endif()

# ============================================================================
# C smoke tests
# ============================================================================
if(EUCRYPTO_BUILD_TESTS)
    enable_testing()
    add_executable(test_eucrypto test_eucrypto.c)
    target_include_directories(test_eucrypto PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(test_eucrypto PRIVATE eucrypto)
    if(NOT MSVC)
        target_compile_options(test_eucrypto PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    if(WIN32)
        target_compile_definitions(test_eucrypto PRIVATE SODIUM_STATIC=1)
        if(MINGW)
            target_link_options(test_eucrypto PRIVATE -static-libgcc)
        endif()
    else()
        target_compile_options(test_eucrypto PRIVATE -pthread)
        target_link_options(test_eucrypto PRIVATE -pthread)
    endif()
    if(EUCRYPTO_SAN_FLAGS)
        target_compile_options(test_eucrypto PRIVATE ${EUCRYPTO_SAN_FLAGS})
        target_link_options(test_eucrypto PRIVATE ${EUCRYPTO_SAN_FLAGS})
    endif()
    add_test(NAME test_eucrypto COMMAND test_eucrypto)
endif()
