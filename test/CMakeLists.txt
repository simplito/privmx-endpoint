cmake_minimum_required(VERSION 3.10.2)

option(PRIVMX_CONAN "Conan build" OFF)
message(STATUS "Conan build - PRIVMX_CONAN=${PRIVMX_CONAN}")
project(privmx_testing)

find_package(GTest REQUIRED)
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/fixtures)

# Data set Generator
# The bridge-side half. It links the endpoint because it derives the dataset's user keys with it, so
# they are always of the algorithm this build generates — see the comment at the top of the source.
add_executable(test_env_DockerSetupInit ${CMAKE_CURRENT_SOURCE_DIR}/env/create_dataset/DockerSetupInit.cpp)
target_link_libraries(test_env_DockerSetupInit privmx privmxendpointcore Poco::Foundation Poco::JSON)

add_executable(test_env_DockerSetupData ${CMAKE_CURRENT_SOURCE_DIR}/env/create_dataset/DockerSetupData.cpp)
target_link_libraries(test_env_DockerSetupData privmx privmxendpointcore privmxendpointcrypto privmxendpointthread privmxendpointstore privmxendpointinbox privmxendpointevent privmxendpointkvdb privmxendpointlock privmxendpointsearch privmxendpointgroup Poco::Foundation Poco::Util)



## END to End TESTS
# Core
add_executable(test_e2e_CoreTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/CoreTest.cpp)
target_link_libraries(test_e2e_CoreTest privmx privmxendpointcore Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_CoreModuleEventsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/CoreModuleEventsTest.cpp)
target_link_libraries(test_e2e_CoreModuleEventsTest privmx privmxendpointcore Poco::Foundation Poco::Util GTest::GTest)
# Thread
add_executable(test_e2e_ThreadTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/ThreadTest.cpp)
target_link_libraries(test_e2e_ThreadTest privmx privmxendpointcore privmxendpointthread Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_ThreadModuleEventsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/ThreadModuleEventsTest.cpp)
target_link_libraries(test_e2e_ThreadModuleEventsTest privmx privmxendpointcore privmxendpointthread Poco::Foundation Poco::Util GTest::GTest)
# Store
add_executable(test_e2e_StoreTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StoreTest.cpp)
target_link_libraries(test_e2e_StoreTest privmx privmxendpointcore privmxendpointstore Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_StoreRandomWriteTruncateTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StoreRandomWriteTruncateTest.cpp)
target_link_libraries(test_e2e_StoreRandomWriteTruncateTest privmx privmxendpointcore privmxendpointstore Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_StoreModuleEventsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StoreModuleEventsTest.cpp)
target_link_libraries(test_e2e_StoreModuleEventsTest privmx privmxendpointcore privmxendpointstore Poco::Foundation Poco::Util GTest::GTest)
# Inbox
add_executable(test_e2e_InboxTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/InboxTest.cpp)
target_link_libraries(test_e2e_InboxTest privmx privmxendpointcore privmxendpointthread privmxendpointstore privmxendpointinbox Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_InboxModuleEventsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/InboxModuleEventsTest.cpp)
target_link_libraries(test_e2e_InboxModuleEventsTest privmx privmxendpointcore privmxendpointthread privmxendpointstore privmxendpointinbox Poco::Foundation Poco::Util GTest::GTest)
# Event
add_executable(test_e2e_EventsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/EventsTest.cpp)
target_link_libraries(test_e2e_EventsTest privmx privmxendpointcore privmxendpointevent Poco::Foundation Poco::Util GTest::GTest)
# Kvdb
add_executable(test_e2e_KvdbTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/KvdbTest.cpp)
target_link_libraries(test_e2e_KvdbTest privmx privmxendpointcore privmxendpointkvdb Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_KvdbModuleEventsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/KvdbModuleEventsTest.cpp)
target_link_libraries(test_e2e_KvdbModuleEventsTest privmx privmxendpointcore privmxendpointkvdb Poco::Foundation Poco::Util GTest::GTest)
# Group
add_executable(test_e2e_GroupTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/GroupTest.cpp)
target_link_libraries(test_e2e_GroupTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_GroupCustomEventsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/GroupCustomEventsTest.cpp)
target_link_libraries(test_e2e_GroupCustomEventsTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)

add_executable(test_e2e_ThreadUsingGroupsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/ThreadUsingGroupsTest.cpp)
target_link_libraries(test_e2e_ThreadUsingGroupsTest privmx privmxendpointcore privmxendpointthread privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_StoreUsingGroupsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StoreUsingGroupsTest.cpp)
target_link_libraries(test_e2e_StoreUsingGroupsTest privmx privmxendpointcore privmxendpointstore privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_KvdbUsingGroupsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/KvdbUsingGroupsTest.cpp)
target_link_libraries(test_e2e_KvdbUsingGroupsTest privmx privmxendpointcore privmxendpointkvdb privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_InboxUsingGroupsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/InboxUsingGroupsTest.cpp)
target_link_libraries(test_e2e_InboxUsingGroupsTest privmx privmxendpointcore privmxendpointthread privmxendpointstore privmxendpointinbox privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_StreamRoomUsingGroupsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StreamRoomUsingGroupsTest.cpp)
target_link_libraries(test_e2e_StreamRoomUsingGroupsTest privmx privmxendpointcore privmxendpointstream privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_LockUsingGroupsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/LockUsingGroupsTest.cpp)
target_link_libraries(test_e2e_LockUsingGroupsTest privmx privmxendpointcore privmxendpointstore privmxendpointlock privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_SearchUsingGroupsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/SearchUsingGroupsTest.cpp)
target_link_libraries(test_e2e_SearchUsingGroupsTest privmx privmxendpointcore privmxendpointstore privmxendpointkvdb privmxendpointlock privmxendpointsearch privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_SearchGroupRejectedWriteTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/SearchGroupRejectedWriteTest.cpp)
target_link_libraries(test_e2e_SearchGroupRejectedWriteTest privmx privmxendpointcore privmxendpointstore privmxendpointkvdb privmxendpointlock privmxendpointsearch privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_SearchDocumentPagingTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/SearchDocumentPagingTest.cpp)
target_link_libraries(test_e2e_SearchDocumentPagingTest privmx privmxendpointcore privmxendpointstore privmxendpointkvdb privmxendpointlock privmxendpointsearch privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
# One long Module+Group flow across a member removal, with three sessions kept alive so their key caches carry over
add_executable(test_e2e_ThreadGroupScenarioTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/ThreadGroupScenarioTest.cpp)
target_link_libraries(test_e2e_ThreadGroupScenarioTest privmx privmxendpointcore privmxendpointthread privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_StoreGroupScenarioTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StoreGroupScenarioTest.cpp)
target_link_libraries(test_e2e_StoreGroupScenarioTest privmx privmxendpointcore privmxendpointstore privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_KvdbGroupScenarioTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/KvdbGroupScenarioTest.cpp)
target_link_libraries(test_e2e_KvdbGroupScenarioTest privmx privmxendpointcore privmxendpointkvdb privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_InboxGroupScenarioTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/InboxGroupScenarioTest.cpp)
target_link_libraries(test_e2e_InboxGroupScenarioTest privmx privmxendpointcore privmxendpointthread privmxendpointstore privmxendpointinbox privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
# Tree-backed groups end to end (only place the full round trip runs; unit tests and the conformance fixture each cover just one side)
add_executable(test_e2e_GroupKeyTreeTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/GroupKeyTreeTest.cpp)
target_link_libraries(test_e2e_GroupKeyTreeTest privmx privmxendpointcore privmxendpointthread privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
add_executable(test_e2e_GroupSpaceTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/GroupSpaceTest.cpp)
target_link_libraries(test_e2e_GroupSpaceTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)

# A hostile client against the key tree: a group's key worn as a user's, nested groups, seat churn, a concurrent
# add and remove of one member. Needs the Bridge management API key from the dataset ini to register context users.
add_executable(test_e2e_GroupKeyTreeIntegrityTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/GroupKeyTreeIntegrityTest.cpp)
target_link_libraries(test_e2e_GroupKeyTreeIntegrityTest privmx privmxendpointcore privmxendpointthread privmxendpointgroup Poco::Foundation Poco::Util GTest::GTest)
# Lock
add_executable(test_e2e_LockTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/LockTest.cpp)
target_link_libraries(test_e2e_LockTest privmx privmxendpointcore privmxendpointstore privmxendpointlock Poco::Foundation Poco::Util GTest::GTest)
# Search
add_executable(test_e2e_SearchTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/SearchTest.cpp)
target_link_libraries(test_e2e_SearchTest privmx privmxendpointcore privmxendpointstore privmxendpointkvdb privmxendpointlock privmxendpointsearch Poco::Foundation Poco::Util GTest::GTest GTest::Main)

add_executable(test_e2e_SearchConcurrencyTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/SearchConcurrencyTest.cpp)
target_link_libraries(test_e2e_SearchConcurrencyTest privmx privmxendpointcore privmxendpointstore privmxendpointkvdb privmxendpointlock privmxendpointsearch Poco::Foundation Poco::Util GTest::GTest)

add_executable(test_e2e_SearchOptimizationTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/SearchOptimizationTest.cpp)
target_link_libraries(test_e2e_SearchOptimizationTest privmx privmxendpointcore privmxendpointstore privmxendpointkvdb privmxendpointlock privmxendpointsearch Poco::Foundation Poco::Util GTest::GTest GTest::Main)
# Crash safety of commits, run by hand (all cases DISABLED_), see the file
add_executable(test_e2e_SearchCrashTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/SearchCrashTest.cpp)
target_link_libraries(test_e2e_SearchCrashTest privmx privmxendpointcore privmxendpointstore privmxendpointkvdb privmxendpointlock privmxendpointsearch Poco::Foundation Poco::Util GTest::GTest)
# StreamLow
add_executable(test_e2e_StreamLowTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StreamLowTest.cpp)
target_link_libraries(test_e2e_StreamLowTest privmx privmxendpointcore privmxendpointstream Poco::Foundation Poco::Util GTest::GTest GTest::Main)
# Stream low-level events (room lifecycle + subscribe/unsubscribe contract, no WebRTC required)
add_executable(test_e2e_StreamEventsLowTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StreamEventsLowTest.cpp)
target_link_libraries(test_e2e_StreamEventsLowTest privmx privmxendpointcore privmxendpointstream Poco::Foundation Poco::Util GTest::GTest GTest::Main)

if(PRIVMX_BUILD_WITH_WEBRTC)
    if(PRIVMX_IMPORT_LIBWEBRTC)
        add_library(libwebrtc SHARED IMPORTED)
        set_target_properties(libwebrtc PROPERTIES
            IMPORTED_LOCATION ${PRIVMX_LIBWEBRTC}
            INTERFACE_INCLUDE_DIRECTORIES ${PRIVMX_LIBWEBRTC_INCLUDE}
        )
    else()
        find_package(libwebrtc REQUIRED CONFIG)
        if(PRIVMX_CONAN)
            add_library(libwebrtc ALIAS libwebrtc::libwebrtc)
        endif()
    endif()
    # Stream
    add_executable(test_e2e_StreamTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StreamTest.cpp)
    target_link_libraries(test_e2e_StreamTest privmx privmxendpointcore privmxendpointstream privmxendpointstream_webrtc libwebrtc Poco::Foundation Poco::Util GTest::GTest GTest::Main)
    add_executable(test_e2e_StreamEventsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/e2e/StreamEventsTest.cpp)
    target_link_libraries(test_e2e_StreamEventsTest privmx privmxendpointcore privmxendpointstream privmxendpointstream_webrtc libwebrtc Poco::Foundation Poco::Util GTest::GTest GTest::Main)
    # Stream connection state aggregation, grace period and recovery policy (offline, no Bridge required)
    add_executable(test_unit_ConnectionStateTrackerTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/ConnectionStateTrackerTest.cpp)
    target_link_libraries(test_unit_ConnectionStateTrackerTest privmx privmxendpointcore privmxendpointstream privmxendpointstream_webrtc libwebrtc Poco::Foundation Poco::Util GTest::GTest GTest::Main)
    # Key refresh in-flight guard and cooldown (offline, no Bridge required)
    add_executable(test_unit_KeyRefreshSchedulerTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/KeyRefreshSchedulerTest.cpp)
    target_link_libraries(test_unit_KeyRefreshSchedulerTest privmx privmxendpointcore privmxendpointstream privmxendpointstream_webrtc libwebrtc Poco::Foundation Poco::Util GTest::GTest GTest::Main)
endif()

## UNIT TESTS
# No server, docker, or network needed

add_executable(test_unit_CryptoTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/CryptoTest.cpp)
target_link_libraries(test_unit_CryptoTest privmx privmxendpointcore privmxendpointcrypto Poco::Foundation GTest::GTest GTest::Main)

# The official BIP-32 vectors, kept at the public API so they outlive any one ExtKey backend.
add_executable(test_unit_ExtKeyBip32VectorsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/ExtKeyBip32VectorsTest.cpp)
target_link_libraries(test_unit_ExtKeyBip32VectorsTest privmx privmxendpointcore privmxendpointcrypto Poco::Foundation GTest::GTest GTest::Main)

add_executable(test_unit_ChunkCacheTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/ChunkCacheTest.cpp)
target_link_libraries(test_unit_ChunkCacheTest privmx privmxendpointcore privmxendpointstore Poco::Foundation GTest::GTest GTest::Main)

add_executable(test_unit_UtilsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/UtilsTest.cpp)
target_link_libraries(test_unit_UtilsTest privmx privmxendpointcore Poco::Foundation GTest::GTest GTest::Main)

add_executable(test_unit_PolicyVarTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/PolicyVarTest.cpp)
target_link_libraries(test_unit_PolicyVarTest privmx privmxendpointcore Poco::Foundation GTest::GTest GTest::Main)

add_executable(test_unit_SpaceLogTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/SpaceLogTest.cpp)
target_link_libraries(test_unit_SpaceLogTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)
target_compile_definitions(test_unit_SpaceLogTest PRIVATE PRIVMX_TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

add_executable(test_unit_KeyContinuityVerifierTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/KeyContinuityVerifierTest.cpp)
target_link_libraries(test_unit_KeyContinuityVerifierTest privmx privmxendpointcore Poco::Foundation GTest::GTest GTest::Main)

# Choosing between several group-addressed routes to one container key. Stubs the group key resolver, which is
# the only way to make a route unopenable on demand and to assert that a route was NOT attempted.
add_executable(test_unit_KeyProviderGroupKeysTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/KeyProviderGroupKeysTest.cpp)
target_link_libraries(test_unit_KeyProviderGroupKeysTest privmx privmxendpointcore privmxendpointcrypto Poco::Foundation GTest::GTest GTest::Main)

# Key-tree arithmetic must match the bridge exactly (it computes the same refresh set; keytree_conformance_dump.cpp emits diff vectors, see test/tools/README.md)
add_executable(test_unit_TreeMathTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/TreeMathTest.cpp)
target_link_libraries(test_unit_TreeMathTest privmxendpointgroup GTest::GTest GTest::Main)

add_executable(test_unit_LadderMathTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/LadderMathTest.cpp)
target_link_libraries(test_unit_LadderMathTest privmxendpointgroup GTest::GTest GTest::Main)

add_executable(test_unit_StoreFileFormatTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/StoreFileFormatTest.cpp)
target_link_libraries(test_unit_StoreFileFormatTest privmx privmxendpointcore privmxendpointstore GTest::GTest GTest::Main)
# The test gets the same definition as the library, so it can check that the CMake option **reached**
# the compilation of `privmxendpointstore`. Without this, setting the option can quietly do nothing
# (as it did when `set_target_properties(... COMPILE_DEFINITIONS ...)` overwrote the definitions).
target_compile_definitions(test_unit_StoreFileFormatTest
    PRIVATE PRIVMX_DEFAULT_FILE_CIPHER_ID=${PRIVMX_DEFAULT_FILE_CIPHER_ID})

# The entry frame's two framings, and the marker that tells them apart.
add_executable(test_unit_InboxEntryFrameTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/InboxEntryFrameTest.cpp)
target_link_libraries(test_unit_InboxEntryFrameTest
    privmx privmxendpointcore privmxendpointstore privmxendpointinbox Poco::Foundation GTest::GTest GTest::Main)

# The file format an Inbox publishes for its senders, who may be unauthenticated.
add_executable(test_unit_InboxPublicCipherTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/InboxPublicCipherTest.cpp)
target_link_libraries(test_unit_InboxPublicCipherTest
    privmx privmxendpointcore privmxendpointstore privmxendpointinbox Poco::Foundation GTest::GTest GTest::Main)

# The container's crypto-agility layer: the suite registry and the tagged frame.
add_executable(test_unit_CryptoSuiteTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/CryptoSuiteTest.cpp)
target_link_libraries(test_unit_CryptoSuiteTest privmx privmxendpointcore Poco::Foundation GTest::GTest GTest::Main)
target_compile_definitions(test_unit_CryptoSuiteTest
    PRIVATE PRIVMX_DEFAULT_CRYPTO_SUITE_ID=${PRIVMX_DEFAULT_CRYPTO_SUITE_ID})

# The integrity layer's half of the suite choice: the suite a DIO records, and that the signature covers it.
add_executable(test_unit_DioSuiteTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/DioSuiteTest.cpp)
target_link_libraries(test_unit_DioSuiteTest privmx privmxendpointcore Poco::Foundation Poco::JSON GTest::GTest GTest::Main)

# The policy's trip through `Var`, which is how every wrapper language passes one in. A field the
# serializer writes and the deserializer does not read works in C++ and nowhere else.
add_executable(test_unit_ContainerPolicyVarTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/ContainerPolicyVarTest.cpp)
target_link_libraries(test_unit_ContainerPolicyVarTest privmx privmxendpointcore Poco::Foundation Poco::JSON GTest::GTest GTest::Main)

# Real EC keys and ECIES (creates, climbs, commits and removes members from trees entirely in-process; still no server/docker/network)
add_executable(test_unit_TreeKeysTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/TreeKeysTest.cpp)
target_link_libraries(test_unit_TreeKeysTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

# Tree and roster hashes and the signed bytes of a commit statement, against fixed vectors the bridge must reproduce
add_executable(test_unit_TreeCommitsTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/TreeCommitsTest.cpp)
target_link_libraries(test_unit_TreeCommitsTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)
# The shared vectors `fixtures/keytree/reference.py` writes from the spec (the bridge reads a byte-identical copy)
target_compile_definitions(test_unit_TreeCommitsTest PRIVATE PRIVMX_TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

# Seeded random commit sequences against an in-test fake bridge: the node-key invariant, removal confidentiality and commit statements after every step; tree verification against a lying bridge
add_executable(test_unit_TreeInvariantTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/TreeInvariantTest.cpp)
target_link_libraries(test_unit_TreeInvariantTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

add_executable(test_unit_LadderKeysTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/LadderKeysTest.cpp)
target_link_libraries(test_unit_LadderKeysTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

# Goes through the wire types (server::GroupInfo, where tree and ladder meet the server API; needs core for JSON struct machinery)
add_executable(test_unit_GroupKeyResolverTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/GroupKeyResolverTest.cpp)
target_link_libraries(test_unit_GroupKeyResolverTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)
# GroupApiImpl's wiring against a lying bridge: real clients over an in-memory gateway (ConnectionImpl::connectOver)
add_executable(test_unit_GroupApiLyingBridgeTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/GroupApiLyingBridgeTest.cpp)
target_link_libraries(test_unit_GroupApiLyingBridgeTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

# Local state sealing, the compare-and-swap update and the Var store (core alone)
add_executable(test_unit_LocalSealTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/LocalSealTest.cpp)
target_link_libraries(test_unit_LocalSealTest privmx privmxendpointcore Poco::Foundation GTest::GTest GTest::Main)
# The pin blob codec and the merge of two instances' pins
add_executable(test_unit_PinBlobTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/PinBlobTest.cpp)
target_link_libraries(test_unit_PinBlobTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

# Roster attestation and the monotone version pin (builds signed server::GroupInfo by hand via GroupDataSchemaMapper::encrypt, no live bridge)
add_executable(test_unit_GroupRosterTagTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/GroupRosterTagTest.cpp)
target_link_libraries(test_unit_GroupRosterTagTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

# Format-only roster validation (that "format only" still refuses malformed keys)
add_executable(test_unit_RosterValidatorTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/RosterValidatorTest.cpp)
target_link_libraries(test_unit_RosterValidatorTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

# Group envelope wire format (pack/parse/crypto only, keys passed in, no bridge; pins the tamper, replay and
# ladder-rung-confusion refusals the format exists for)
add_executable(test_unit_GroupEnvelopeTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/GroupEnvelopeTest.cpp)
target_link_libraries(test_unit_GroupEnvelopeTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

# Narrowing a group's key routes to the one an envelope names — what keeps opening an envelope O(1) rather
# than costing one grant-key resolution per key the group has ever held
add_executable(test_unit_GroupEnvelopeKeyFilterTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/GroupEnvelopeKeyFilterTest.cpp)
target_link_libraries(test_unit_GroupEnvelopeKeyFilterTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

# Commit plans to the wire shapes the bridge receives (real EC keys; each state is climbed to prove members who should still have access do)
add_executable(test_unit_TreeWireTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/TreeWireTest.cpp)
target_link_libraries(test_unit_TreeWireTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)
# Context listings and context custom events bound to the context asked for; event keys only to vouched keys
add_executable(test_unit_ContextBindingTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/ContextBindingTest.cpp)
target_link_libraries(test_unit_ContextBindingTest privmx privmxendpointcore privmxendpointevent privmxendpointthread privmxendpointstore privmxendpointkvdb privmxendpointinbox privmxendpointstream privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)
# Stopping a live publication runs every step whatever the others do (fake gateway and WebRTC)
add_executable(test_unit_StreamPublicationStopTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/StreamPublicationStopTest.cpp)
target_link_libraries(test_unit_StreamPublicationStopTest privmx privmxendpointcore privmxendpointstream privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)
add_executable(test_unit_GroupCustomChannelTest ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/GroupCustomChannelTest.cpp)
target_link_libraries(test_unit_GroupCustomChannelTest privmx privmxendpointcore privmxendpointgroup Poco::Foundation GTest::GTest GTest::Main)

# Emits the tree states this client produces (for the bridge's validator to run against; see test/tools/README.md)
add_executable(keytree_state_dump ${CMAKE_CURRENT_SOURCE_DIR}/tools/keytree_state_dump.cpp)
target_link_libraries(keytree_state_dump privmx privmxendpointcore privmxendpointgroup Poco::Foundation)

# Emits the conformance vectors for the cross-implementation diff (not a test, a tool)
add_executable(keytree_conformance_dump ${CMAKE_CURRENT_SOURCE_DIR}/tools/keytree_conformance_dump.cpp)
target_link_libraries(keytree_conformance_dump privmxendpointgroup)

# Every e2e fixture can build the dataset in Contexts of its own (fixtures/OwnDataset.hpp), so every e2e binary
# links the modules the dataset is made of.
get_property(_test_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
foreach(_test_target ${_test_targets})
    if(_test_target MATCHES "^test_e2e_")
        target_link_libraries(${_test_target} privmxendpointthread privmxendpointstore privmxendpointinbox privmxendpointkvdb privmxendpointlock privmxendpointsearch privmxendpointgroup)
    endif()
endforeach()
