cmake_minimum_required(VERSION 3.15)
project(webdav_bridge)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# Default to Debug for local dev, but let packaging pass -DCMAKE_BUILD_TYPE=Release.
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Debug)
endif()

# Find required packages
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)

# Find gRPC
find_package(gRPC CONFIG REQUIRED)
# Module mode (FindProtobuf.cmake) — Fedora's protobuf-devel ships no
# ProtobufConfig.cmake; the module still provides the protobuf::libprotobuf target.
find_package(Protobuf REQUIRED)

# Find Poco
find_package(Poco COMPONENTS Foundation Util Net JSON Crypto )
if(NOT Poco_FOUND)
    message(FATAL_ERROR "Poco library not found")
endif()

# Find OpenLDAP. Fedora's openldap-devel ships no pkg-config (.pc) file, so
# locate the headers and the ldap/lber libraries directly.
find_path(LDAP_INCLUDE_DIR ldap.h)
find_library(LDAP_LIBRARY NAMES ldap)
find_library(LBER_LIBRARY NAMES lber)
if(NOT LDAP_INCLUDE_DIR OR NOT LDAP_LIBRARY)
    message(FATAL_ERROR "OpenLDAP development files not found (install openldap-devel)")
endif()
set(LDAP_LIBRARIES ${LDAP_LIBRARY} ${LBER_LIBRARY})
include_directories(${LDAP_INCLUDE_DIR})

# Find PostgreSQL
pkg_check_modules(PostgreSQL REQUIRED libpq)
if(NOT PostgreSQL_FOUND)
    message(FATAL_ERROR "PostgreSQL library not found")
endif()

# Include directories
include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)
include_directories(${CMAKE_CURRENT_BINARY_DIR})
include_directories(${CMAKE_CURRENT_BINARY_DIR}/proto/include)

# Generate gRPC files from proto
set(proto_path "${CMAKE_CURRENT_SOURCE_DIR}/proto")
set(proto_file ${proto_path}/fileservice.proto)
set(proto_srcs_dir ${CMAKE_CURRENT_BINARY_DIR}/proto/src)
set(proto_hdrs_dir ${CMAKE_CURRENT_BINARY_DIR}/proto/include)

file(MAKE_DIRECTORY ${proto_srcs_dir})
file(MAKE_DIRECTORY ${proto_hdrs_dir})

# Generate gRPC code
add_custom_command(
    OUTPUT ${proto_srcs_dir}/fileservice.pb.cc ${proto_hdrs_dir}/fileservice.pb.h
           ${proto_srcs_dir}/fileservice.grpc.pb.cc ${proto_hdrs_dir}/fileservice.grpc.pb.h
    COMMAND ${CMAKE_CURRENT_SOURCE_DIR}/generate_grpc.sh
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
    DEPENDS ${proto_file}
    COMMENT "Generating gRPC code for FileService"
)

set(PROTO_SRCS 
    ${proto_srcs_dir}/fileservice.pb.cc
    ${proto_srcs_dir}/fileservice.grpc.pb.cc
)
set(PROTO_HDRS 
    ${proto_hdrs_dir}/fileservice.pb.h
    ${proto_hdrs_dir}/fileservice.grpc.pb.h
)

# ONE target owns the generated sources; everything else links it.
#
# Listing ${PROTO_SRCS} directly in two executables made CMake attach a copy of
# the codegen custom command to EACH of them. Under `make -j` both copies run at
# once, and the second loses a race to install the header:
#
#   cp: cannot create regular file './proto/include/fileservice.grpc.pb.h': File exists
#
# which fails the build. It only bites at high parallelism, so it looked
# intermittent and machine-specific rather than structural. A single library
# makes the generation happen exactly once by construction, and mirrors what
# file_engine_core already does with its own proto_lib.
add_library(webdav_proto STATIC ${PROTO_SRCS})
target_include_directories(webdav_proto PUBLIC ${proto_hdrs_dir})
target_link_libraries(webdav_proto PUBLIC
    gRPC::grpc++
    gRPC::grpc
    protobuf::libprotobuf
)

# Define the executable
add_executable(webdav_bridge
    src/main.cpp
    src/webdav_server.cpp
    src/grpc_client_wrapper.cpp
    src/path_resolver.cpp
    src/ldap_authenticator.cpp
    src/webdav_hardening.cpp
    src/utils.cpp
)

# Link libraries
target_link_libraries(webdav_bridge
    webdav_proto
    gRPC::grpc++
    gRPC::grpc
    protobuf::libprotobuf
    Poco::Net
    Poco::Util
    Poco::JSON
    Poco::Crypto
    Poco::Foundation
    ${LDAP_LIBRARIES}
    ${PostgreSQL_LIBRARIES}
    pqxx
    Threads::Threads
)

# Optional hiredis for the WebDAV session gate (reads the presence set http_bridge
# writes, PROPOSAL §14). Without it the gate can't verify a session and falls back
# to fail-open/closed per WEBDAV_IP_BINDING_FAIL_OPEN.
find_library(HIREDIS_LIB hiredis)
find_path(HIREDIS_INC hiredis/hiredis.h)
if(HIREDIS_LIB AND HIREDIS_INC)
    target_compile_definitions(webdav_bridge PRIVATE WEBDAV_HAS_HIREDIS=1)
    target_include_directories(webdav_bridge PRIVATE ${HIREDIS_INC})
    target_link_libraries(webdav_bridge ${HIREDIS_LIB})
    message(STATUS "webdav_bridge session gate ENABLED (hiredis: ${HIREDIS_LIB})")
else()
    message(WARNING "hiredis not found; webdav_bridge session gate compiled out")
endif()

# Install target
install(TARGETS webdav_bridge DESTINATION bin)

# ---------------------------------------------------------------------------
# Unit tests (CTest)
# ---------------------------------------------------------------------------
enable_testing()
find_package(GTest REQUIRED)

# Production sources under test (the webdav_bridge target above, minus main.cpp).
set(WEBDAV_TEST_SRCS
    src/webdav_server.cpp
    src/grpc_client_wrapper.cpp
    src/path_resolver.cpp
    src/ldap_authenticator.cpp
    src/webdav_hardening.cpp
    src/utils.cpp
)

# gtest suites:
#  - test_utils: pure utilities (tenant parsing, string/URL helpers, Digest).
#  - test_ldap_authenticator: LDAP authenticator surface + tenant-from-hostname.
#  - test_path_resolver: PathResolver::resolvePath, mocking GRPCClientWrapper's
#    listDirectory (hermetic — no DB, no live core).
#  - test_webdav_server: handler/factory dependency-wiring guard.
# (The former tests/test_grpc_client.cpp was dropped: it only verified that a
# gmock returns its canned value — no production code — and targeted the
# pre-rename `fileengine::*` proto. Real GRPCClientWrapper coverage needs a live
# core and lives in the e2e suite.)
add_executable(webdav_tests
    tests/test_main.cpp
    tests/test_utils.cpp
    tests/test_ldap_authenticator.cpp
    tests/test_tenant_role_policy.cpp
    tests/test_path_resolver.cpp
    tests/test_tenant_state_policy.cpp
    tests/test_webdav_server.cpp
    tests/test_webdav_hardening.cpp
    ${WEBDAV_TEST_SRCS}
)
target_link_libraries(webdav_tests
    webdav_proto
    gRPC::grpc++
    gRPC::grpc
    protobuf::libprotobuf
    Poco::Net
    Poco::Util
    Poco::JSON
    Poco::Crypto
    Poco::Foundation
    ${LDAP_LIBRARIES}
    ${PostgreSQL_LIBRARIES}
    pqxx
    Threads::Threads
    GTest::gtest
    GTest::gmock
)
add_test(NAME webdav_tests COMMAND webdav_tests)

# --- seeded property fuzzing (tests/test_fuzz.cpp; FUZZ_ITERATIONS, FUZZ_SEED) ---
# test_fuzz.cpp #includes src/webdav_server.cpp to reach its anonymous-namespace
# response helpers, so that one file is not listed again here.
add_executable(fuzz_tests
    tests/test_main.cpp
    tests/test_fuzz.cpp
    src/grpc_client_wrapper.cpp
    src/path_resolver.cpp
    src/ldap_authenticator.cpp
    src/webdav_hardening.cpp
    src/utils.cpp
)
target_link_libraries(fuzz_tests
    webdav_proto gRPC::grpc++ gRPC::grpc protobuf::libprotobuf
    Poco::Net Poco::Util Poco::JSON Poco::Crypto Poco::Foundation
    ${LDAP_LIBRARIES} ${PostgreSQL_LIBRARIES} pqxx Threads::Threads GTest::gtest GTest::gmock
)
add_test(NAME fuzz_tests COMMAND fuzz_tests)
# Known product defects, pinned: each runs one DISABLED_KnownBug_ test and is
# expected to FAIL (WILL_FAIL). When a defect is fixed its entry starts
# "failing" — flip the test to enabled and delete the entry.
foreach(kb
        TenantFromHostAdmitsDnAndControlCharacters
        UrlDecodeInventsBytesForInvalidEscapes
        XmlEscapeEmitsCharactersXmlForbids
        CidrPrefixWrapsModulo2To32
        DateFormattersThrowOutsidePocoRange
        InvalidPercentEscapeIs500
        BareBasicAuthorizationDropsTheConnection)
    add_test(NAME known_bug_${kb}
             COMMAND fuzz_tests --gtest_also_run_disabled_tests
                     --gtest_filter=Fuzz.DISABLED_KnownBug_${kb})
    set_tests_properties(known_bug_${kb} PROPERTIES WILL_FAIL TRUE LABELS "known_bug")
endforeach()

# --- header-only failover circuit-breaker ---
add_executable(failover_tests tests/test_failover.cpp)
target_include_directories(failover_tests PRIVATE include)
target_compile_features(failover_tests PRIVATE cxx_std_17)
add_test(NAME failover_tests COMMAND failover_tests)

# ---------------------------------------------------------------------------
# Service-token coverage: asserts that every outbound gRPC ClientContext in the
# client wrapper attaches the service credential. Hermetic — it reads the source
# rather than making a call, because the failure it guards against (a streaming
# call site that builds its own context and skips the token) is invisible to a
# unit suite with no core to talk to, and cost a round of "previews return 500
# and nothing else does" to find.
add_executable(service_token_tests tests/test_main.cpp tests/test_service_token_coverage.cpp)
target_include_directories(service_token_tests PRIVATE include)
target_compile_features(service_token_tests PRIVATE cxx_std_17)
target_compile_definitions(service_token_tests PRIVATE
    GRPC_CLIENT_WRAPPER_SOURCE="${CMAKE_CURRENT_SOURCE_DIR}/src/grpc_client_wrapper.cpp")
target_link_libraries(service_token_tests
    Threads::Threads
    GTest::gtest
)
add_test(NAME service_token_tests COMMAND service_token_tests)

# ---------------------------------------------------------------------------
# Load stress: does the service survive traffic beyond its worker count without
# crashing or soft-locking?
#
# Labelled `stress` because it needs the stack up, and excluded from a default
# `ctest` run for the same reason: run it with `ctest -L stress`.
#
# The point is the RATIO, not the volume — the harness is pointed at a service
# whose pool has been shrunk so ordinary traffic overwhelms it:
#
#   WEBDAV_THREAD_POOL=2 ./build/webdav_bridge &
#   ctest -L stress
#
# That is what surfaced the behaviour this suite now guards: past its accept
# queue the bridge used to drop connections at the TCP level, giving clients a
# reset they could not tell from a network fault. It now answers 503 + Retry-After.
add_test(NAME load_stress
         COMMAND python3 ${CMAKE_CURRENT_SOURCE_DIR}/tests/load_stress.py
                 --target webdav --requests 200 --concurrency 32)
set_tests_properties(load_stress PROPERTIES LABELS "stress" TIMEOUT 600 SKIP_RETURN_CODE 77)
