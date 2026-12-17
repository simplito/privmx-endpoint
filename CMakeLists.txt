cmake_minimum_required(VERSION 3.10.2)
add_definitions(
    -Wfatal-errors
    -Werror=return-type
)
project(privmxlib)
# set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=thread -g -O1")
# add_compile_options(-fsanitize=thread -O1)
include(FindOpenSSL)

option(BUILD_SHARED_LIBS "Build using shared libraries" ON)

option(PRIVMX_BUILD_CLI "Building privmxcli client" OFF)
option(PRIVMX_BUILD_BENCHMARK "Building privmxBenchmark client" OFF)
option(PRIVMX_CLI_IMPORTED_LIBRARIES "Using CLI imported libraries" OFF)
option(PRIVMX_IMPORTED_LIBRARIES "Using imported libraries" OFF)
option(PRIVMX_ENABLE_TESTS "Enable tests" OFF)
option(PRIVMX_ENABLE_TESTS_E2E "Enable tests e2e" OFF)
option(PRIVMX_BUILD_ENDPOINT "Build endpoint lib" ON)

option(PRIVMX_EMSCRIPTEN "Enable emscripten build" OFF)
message(STATUS "Enable emscripten build - PRIVMX_EMSCRIPTEN=${PRIVMX_EMSCRIPTEN}")

option(PRIVMX_CONAN "Conan build" ON)
message(STATUS "Conan build - PRIVMX_CONAN=${PRIVMX_CONAN}")

option(PRIVMX_INSTALL_PRIVATE_HEADERS OFF)
message(STATUS "Install private header files - PRIVMX_INSTALL_PRIVATE_HEADERS=${PRIVMX_INSTALL_PRIVATE_HEADERS}")

# The algorithm suite used for WRITING container data. It has no effect on reading: the read
# registry is complete in every build, because every frame carries its own suite tag. Were this
# option to narrow reading too, clients built with different values would stop being able to read
# each other's data.
#
# The names match the values of the `cryptoSuite` field in a container's policy (`CryptoSuite::policyValue`).
set(PRIVMX_DEFAULT_CRYPTO_SUITE "aes256gcm-sha256" CACHE STRING "Crypto suite used for writing container data")
set_property(CACHE PRIVMX_DEFAULT_CRYPTO_SUITE PROPERTY STRINGS "aes256gcm-sha256" "aes256gcm-sha512")

if(PRIVMX_DEFAULT_CRYPTO_SUITE STREQUAL "aes256gcm-sha256")
    set(PRIVMX_DEFAULT_CRYPTO_SUITE_ID 1)
elseif(PRIVMX_DEFAULT_CRYPTO_SUITE STREQUAL "aes256gcm-sha512")
    set(PRIVMX_DEFAULT_CRYPTO_SUITE_ID 2)
else()
    message(FATAL_ERROR
        "Unknown PRIVMX_DEFAULT_CRYPTO_SUITE='${PRIVMX_DEFAULT_CRYPTO_SUITE}'. "
        "Known values: aes256gcm-sha256, aes256gcm-sha512")
endif()
message(STATUS "Crypto suite for writing - PRIVMX_DEFAULT_CRYPTO_SUITE=${PRIVMX_DEFAULT_CRYPTO_SUITE} (id ${PRIVMX_DEFAULT_CRYPTO_SUITE_ID})")

# Algorithm new identity keys are generated with. A third axis, independent of the two below: those
# pick how container data is written, this picks what a user *is*.
#
# **Every identity is a signing key plus an X25519 key.** A container key reaches a member by being
# wrapped to their public key, that wrap encapsulates, and X25519 is the only curve here that can —
# Ed25519 has no Diffie-Hellman at all, and OpenSSL refuses to encapsulate to secp256k1. So each name
# below is shorthand for a composition: "secp256k1" is secp256k1 signing plus X25519 agreement, and
# "ed25519" likewise. "ed25519x25519mlkem768" spells all three out because there the composition is
# the point.
# Reading is unaffected: a key says which algorithm it is, so a client built one way still reads keys
# made the other way.
set(PRIVMX_DEFAULT_KEY_ALGORITHM "secp256k1" CACHE STRING "Algorithm used for new identity keys")
set_property(CACHE PRIVMX_DEFAULT_KEY_ALGORITHM PROPERTY STRINGS "secp256k1" "ed25519" "ed25519x25519mlkem768")

if(PRIVMX_DEFAULT_KEY_ALGORITHM STREQUAL "secp256k1")
    # 0x84, not 0x81: that tag named a *bare* secp256k1 key, the one shape a wrap cannot be addressed
    # to. It is retired rather than redefined, so a key written under it fails as unknown instead of
    # being read as a composed identity. See KEY_ALGORITHMS in KeyFormats.cpp.
    set(PRIVMX_DEFAULT_KEY_ALGORITHM_TAG 0x84)
elseif(PRIVMX_DEFAULT_KEY_ALGORITHM STREQUAL "ed25519")
    set(PRIVMX_DEFAULT_KEY_ALGORITHM_TAG 0x82)
elseif(PRIVMX_DEFAULT_KEY_ALGORITHM STREQUAL "ed25519x25519mlkem768")
    # Every algorithm the identity is made of, in the order its encoding carries them: Ed25519 signs,
    # X25519 agrees keys, ML-KEM-768 encapsulates them. Spelled out rather than called "post-quantum",
    # which says what it is for instead of what it is — and ages badly besides.
    #
    # The same name the bridge gives this identity (`VerifyKey.ts`), so one grep finds both sides.
    set(PRIVMX_DEFAULT_KEY_ALGORITHM_TAG 0x83)
else()
    message(FATAL_ERROR
        "Unknown PRIVMX_DEFAULT_KEY_ALGORITHM='${PRIVMX_DEFAULT_KEY_ALGORITHM}'. "
        "Known values: secp256k1, ed25519, ed25519x25519mlkem768")
endif()
message(STATUS "Identity key algorithm - PRIVMX_DEFAULT_KEY_ALGORITHM=${PRIVMX_DEFAULT_KEY_ALGORITHM} (tag ${PRIVMX_DEFAULT_KEY_ALGORITHM_TAG})")

# The file data format in `store`, used for WRITING new files. Deliberately a separate axis from
# PRIVMX_DEFAULT_CRYPTO_SUITE: container suites differ in their hash, file formats in their cipher
# mode, so neither follows from the other. Keeping them apart also allows a piecemeal migration —
# new containers with the old file format, and the other way round.
#
# Reading is complete whatever this value is: every file's `cipherType` sits in its own internal
# meta, and the format is chosen from that.
set(PRIVMX_DEFAULT_FILE_CIPHER "aes256cbc-hmac-sha256" CACHE STRING "File data format used for writing new files")
set_property(CACHE PRIVMX_DEFAULT_FILE_CIPHER PROPERTY STRINGS
    "aes256cbc-hmac-sha256" "aes256gcm" "aes256gcm-sha512")

# The ids are 4, 5 and 6, not 1, 2 and 3: those three were retired at 3.0.0 when the per-chunk key
# derivation moved from a bare digest to an HMAC. The frame layouts did not change, the derivation
# did, so they are different formats and had to say so. See FileCipher.hpp.
if(PRIVMX_DEFAULT_FILE_CIPHER STREQUAL "aes256cbc-hmac-sha256")
    set(PRIVMX_DEFAULT_FILE_CIPHER_ID 4)
elseif(PRIVMX_DEFAULT_FILE_CIPHER STREQUAL "aes256gcm")
    set(PRIVMX_DEFAULT_FILE_CIPHER_ID 5)
elseif(PRIVMX_DEFAULT_FILE_CIPHER STREQUAL "aes256gcm-sha512")
    set(PRIVMX_DEFAULT_FILE_CIPHER_ID 6)
else()
    message(FATAL_ERROR
        "Unknown PRIVMX_DEFAULT_FILE_CIPHER='${PRIVMX_DEFAULT_FILE_CIPHER}'. "
        "Known values: aes256cbc-hmac-sha256, aes256gcm, aes256gcm-sha512")
endif()
message(STATUS "File data format for writing - PRIVMX_DEFAULT_FILE_CIPHER=${PRIVMX_DEFAULT_FILE_CIPHER} (cipherType ${PRIVMX_DEFAULT_FILE_CIPHER_ID})")


set(PRIVMX_DRIVER_NET ON)

if(PRIVMX_EMSCRIPTEN)
    set(BUILD_SHARED_LIBS OFF)
    set(CMAKE_POSITION_INDEPENDENT_CODE ON)
    # Emscripten specific build options
    add_compile_options(-pthread -fexceptions)
    add_link_options(-lembind -lpthread -lwebsocket.js)
    set(PRIVMX_INSTALL_PRIVATE_HEADERS ON)
endif()

if(PRIVMX_CI_BUILD)
    set(PRIVMX_BUILD_ALL ON)
    set(PRIVMX_ENABLE_TESTS ON)
endif()

if(PRIVMX_CI_WERROR)
    set(PRIVMX_WERROR ON)
endif()

if(PRIVMX_BUILD_ALL)
    set(PRIVMX_BUILD_CLI ON)
    set(PRIVMX_BUILD_ENDPOINT ON)
endif()

message(STATUS "Using CLI imported libraries - PRIVMX_CLI_IMPORTED_LIBRARIES=${PRIVMX_CLI_IMPORTED_LIBRARIES}")
message(STATUS "Building privmxcli client - PRIVMX_BUILD_CLI=${PRIVMX_BUILD_CLI}")
message(STATUS "Building privmxBenchmark client - PRIVMX_BUILD_BENCHMARK=${PRIVMX_BUILD_BENCHMARK}")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

file(GLOB_RECURSE SOURCES ${PROJECT_SOURCE_DIR}/src/*.cpp)

message(STATUS "Using imported libraries - PRIVMX_IMPORTED_LIBRARIES=${PRIVMX_IMPORTED_LIBRARIES}")
if(PRIVMX_IMPORTED_LIBRARIES)
    if(PRIVMX_POCO_FOUNDATION)
        add_library(PocoFoundation SHARED IMPORTED GLOBAL)
        set_property(TARGET PocoFoundation PROPERTY IMPORTED_LOCATION ${PRIVMX_POCO_FOUNDATION})
        add_library(Poco::Foundation ALIAS PocoFoundation)
    endif(PRIVMX_POCO_FOUNDATION)
    if(PRIVMX_POCO_JSON)
        add_library(PocoJSON SHARED IMPORTED GLOBAL)
        set_property(TARGET PocoJSON PROPERTY IMPORTED_LOCATION ${PRIVMX_POCO_JSON})
        add_library(Poco::JSON ALIAS PocoJSON)
    endif(PRIVMX_POCO_JSON)
    if(PRIVMX_POCO_INCLUDES)
       include_directories(${PRIVMX_POCO_INCLUDES})
    endif(PRIVMX_POCO_INCLUDES)
    if(PRIVMX_PSON)
        add_library(Pson SHARED IMPORTED GLOBAL)
        set_property(TARGET Pson PROPERTY IMPORTED_LOCATION ${PRIVMX_PSON})
        include_directories(${PRIVMX_PSON_INCLUDES})
    endif(PRIVMX_PSON)
    if(PRIVMX_GMP)
        add_library(gmp SHARED IMPORTED GLOBAL)
        set_property(TARGET gmp PROPERTY IMPORTED_LOCATION ${PRIVMX_GMP})
        include_directories(${PRIVMX_GMP_INCLUDES})
    endif(PRIVMX_GMP)
    if(PRIVMX_BUILD_CLI AND PRIVMX_CLI_READLINE)
        add_library(readline SHARED IMPORTED GLOBAL)
        set_property(TARGET readline PROPERTY IMPORTED_LOCATION ${PRIVMX_CLI_READLINE})
        include_directories(${PRIVMX_CLI_READLINE_INCLUDES})
    endif(PRIVMX_BUILD_CLI AND PRIVMX_CLI_READLINE)
    # No crypto plugins are pulled in any more — all cryptography goes through pmx-crypto.
    if(PRIVMX_DRVNET)
        add_library(privmxdrvnet SHARED IMPORTED GLOBAL)
        set_property(TARGET privmxdrvnet PROPERTY IMPORTED_LOCATION ${PRIVMX_DRVNET})
        include_directories(${PRIVMX_DRVNET_INCLUDES})
    endif(PRIVMX_DRVNET)
    if(NOT PRIVMX_EMSCRIPTEN) # tmp fix
        if(PRIVMX_POCO_NET)
            add_library(PocoNet SHARED IMPORTED GLOBAL)
            set_property(TARGET PocoNet PROPERTY IMPORTED_LOCATION ${PRIVMX_POCO_NET})
            add_library(Poco::Net ALIAS PocoNet)
        endif(PRIVMX_POCO_NET)
        if(PRIVMX_POCO_CRYPTO)
            add_library(PocoCrypto SHARED IMPORTED GLOBAL)
            set_property(TARGET PocoCrypto PROPERTY IMPORTED_LOCATION ${PRIVMX_POCO_CRYPTO})
            add_library(Poco::Crypto ALIAS PocoCrypto)
        endif(PRIVMX_POCO_CRYPTO)
        if(PRIVMX_POCO_NETSSL)
            add_library(PocoNetSSL SHARED IMPORTED GLOBAL)
            set_property(TARGET PocoNetSSL PROPERTY IMPORTED_LOCATION ${PRIVMX_POCO_NETSSL})
            add_library(Poco::NetSSL ALIAS PocoNetSSL)
        endif(PRIVMX_POCO_NETSSL)
    endif()
    if(PRIVMX_OPENSSL_CRYPTO)
        add_library(crypto SHARED IMPORTED GLOBAL)
        set_property(TARGET crypto PROPERTY IMPORTED_LOCATION ${PRIVMX_OPENSSL_CRYPTO})
        add_library(OpenSSL::Crypto ALIAS crypto)
        include_directories(${PRIVMX_OPENSSL_INCLUDES})
    endif(PRIVMX_OPENSSL_CRYPTO)
else(PRIVMX_IMPORTED_LIBRARIES)
    if(NOT PRIVMX_EMSCRIPTEN) # tmp fix
        find_package(OpenSSL)
        find_package(Poco REQUIRED COMPONENTS Foundation JSON)
        find_package(Poco REQUIRED COMPONENTS Net NetSSL Crypto)
    else()
        find_package(Poco REQUIRED COMPONENTS Foundation JSON)
    endif()
endif(PRIVMX_IMPORTED_LIBRARIES)
find_package(Threads REQUIRED)
find_package(SQLite3)
if(PRIVMX_CONAN)
    find_package(Pson REQUIRED)
    add_library(Pson ALIAS pson::Pson)
    find_package(gmp REQUIRED)
    add_library(gmp ALIAS gmp::gmp)
    # Cryptography goes entirely through pmx-crypto (crypto/pmxcrypto) — no plugins.
    # Of the privmxdrv* drivers only networking remains.
    if(PRIVMX_DRIVER_NET)
        find_package(privmxdrvnet REQUIRED)
        add_library(privmxdrvnet ALIAS privmxdrvnet::privmxdrvnet)
    endif()
    if(PRIVMX_BUILD_CLI)
        find_package(readline REQUIRED)
        add_library(readline ALIAS readline::readline)
    endif()
    if(PRIVMX_ENABLE_TESTS) 
        find_package(GTest REQUIRED)
        add_library(Gtest ALIAS gtest::gtest)
    endif()
endif()

message(STATUS "Enable tests - PRIVMX_ENABLE_TESTS=${PRIVMX_ENABLE_TESTS}")

if(PRIVMX_ENABLE_TESTS)
    include(FindGTest)
    include(GoogleTest)
    enable_testing()
endif()


# pmx-crypto — the cryptographic provider. A Conan dependency, no longer a git submodule built with
# add_subdirectory: a checkout of this repository no longer carries its sources, and the version in
# use is the one named in conanfile.txt rather than whatever commit the submodule pointer happened
# to reference.
#
# The alias keeps the bare target name `privmxcryptolib` that crypto/, endpoint/core/ and the tests
# link against, so moving between a source build and a package build changes nothing below this
# line. fPIC is the package's own default option, which is what the POSITION_INDEPENDENT_CODE line
# here used to have to set by hand on the subdirectory target.
#
# pmx-crypto requires C++20 (`check_min_cppstd`), so `conan install` must be given
# `-s compiler.cppstd=20`; the default detected profile settles on gnu17 and is rejected.
find_package(pmx-crypto REQUIRED)
add_library(privmxcryptolib ALIAS pmx-crypto::privmxcryptolib)

add_subdirectory(utils)
add_subdirectory(crypto)
add_subdirectory(rpc)
add_subdirectory(privfs)
message(STATUS "Build enpoint - PRIVMX_BUILD_ENDPOINT=${PRIVMX_BUILD_ENDPOINT}")
if(PRIVMX_BUILD_ENDPOINT)
    add_subdirectory(endpoint)
    set_target_properties(privmx PROPERTIES COMPILE_DEFINITIONS "MINIMAL_BUILD")
endif()

if(PRIVMX_BUILD_DEBUG_APPS)
    add_subdirectory(__DEBUG)
    set_target_properties(privmx PROPERTIES COMPILE_DEFINITIONS "MINIMAL_BUILD")
endif()

if(PRIVMX_ENABLE_TESTS)
    message(STATUS "Build enpoint - PRIVMX_ENABLE_TESTS_E2E=${PRIVMX_ENABLE_TESTS_E2E}")
    if(PRIVMX_ENABLE_TESTS_E2E)
        add_subdirectory(test)
    endif()
endif()