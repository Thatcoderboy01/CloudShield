find_package(OpenSSL REQUIRED COMPONENTS Crypto)
option(
    CLOUDSHIELD_FETCH_NLOHMANN_JSON
    "Fetch the pinned nlohmann/json release when no system package is available"
    OFF
)
option(
    CLOUDSHIELD_BUILD_JWT_FUZZER
    "Build the optional libFuzzer JWT verification target (Clang only)"
    OFF
)

if(POLICY CMP0135)
    cmake_policy(SET CMP0135 NEW)
endif()

find_package(nlohmann_json 3.11 CONFIG QUIET)
if(NOT TARGET nlohmann_json::nlohmann_json)
    if(CLOUDSHIELD_FETCH_NLOHMANN_JSON)
        include(FetchContent)
        FetchContent_Declare(
            nlohmann_json
            URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
            URL_HASH SHA256=d6c65aca6b1ed68e7a182f4757257b107ae403032760ed6ef121c9d55e81757d
        )
        FetchContent_MakeAvailable(nlohmann_json)
    else()
        message(FATAL_ERROR
            "nlohmann_json >= 3.11 is required. Install the system package, "
            "or opt in to the pinned download with "
            "-DCLOUDSHIELD_FETCH_NLOHMANN_JSON=ON."
        )
    endif()
endif()

add_executable(cloudshield
    src/core/main.cpp
    src/network/tcp_server.cpp
    src/http/http_request.cpp
    src/http/http_response.cpp
    src/router/http_router.cpp
    src/proxy/reverse_proxy.cpp
    src/proxy/backend_response.cpp
    src/security/token_bucket.cpp
    src/security/ipv4_access_control.cpp
    src/security/authentication.cpp
    src/security/jwt.cpp
    src/observability/metrics.cpp
    src/observability/logger.cpp
    src/observability/request_id.cpp
)

target_include_directories(cloudshield
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(
    cloudshield
    PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json
)

add_executable(http_request_test
    tests/unit/http_request_test.cpp
    src/http/http_request.cpp
)

target_include_directories(http_request_test
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_executable(http_response_test
    tests/unit/http_response_test.cpp
    src/http/http_response.cpp
)

target_include_directories(http_response_test
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

enable_testing()

add_test(
    NAME HttpRequestParserTests
    COMMAND http_request_test
)

add_test(
    NAME HttpResponseTests
    COMMAND http_response_test
)

add_executable(http_router_test
    tests/unit/http_router_test.cpp
    src/router/http_router.cpp
    src/http/http_response.cpp
)

target_include_directories(http_router_test
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_test(
    NAME HttpRouterTests
    COMMAND http_router_test
)

add_executable(backend_response_test
    tests/unit/backend_response_test.cpp
    src/proxy/backend_response.cpp
)

target_include_directories(backend_response_test
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_test(
    NAME BackendResponseTests
    COMMAND backend_response_test
)

add_executable(token_bucket_test
    tests/unit/token_bucket_test.cpp
    src/security/token_bucket.cpp
)

target_include_directories(token_bucket_test
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_test(
    NAME TokenBucketTests
    COMMAND token_bucket_test
)

add_executable(ipv4_access_control_test
    tests/unit/ipv4_access_control_test.cpp
    src/security/ipv4_access_control.cpp
)

target_include_directories(ipv4_access_control_test
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

add_test(
    NAME Ipv4AccessControlTests
    COMMAND ipv4_access_control_test
)

add_executable(authentication_test
    tests/unit/authentication_test.cpp
    src/security/authentication.cpp
    src/security/jwt.cpp
    src/http/http_request.cpp
)

target_include_directories(authentication_test
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(
    authentication_test
    PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json
)

add_test(
    NAME AuthenticationTests
    COMMAND authentication_test
)

add_executable(jwt_test
    tests/unit/jwt_test.cpp
    src/security/jwt.cpp
)
target_include_directories(jwt_test
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(
    jwt_test
    PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json
)

add_test(
    NAME JwtVerificationTests
    COMMAND jwt_test
)

add_executable(jwt_revocation_test
    tests/unit/jwt_revocation_test.cpp
    src/security/jwt.cpp
)
target_include_directories(
    jwt_revocation_test
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(
    jwt_revocation_test
    PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json
)

add_test(
    NAME JwtRevocationTests
    COMMAND jwt_revocation_test
)

add_executable(
    observability_test
    tests/unit/observability_test.cpp
    src/observability/metrics.cpp
    src/observability/logger.cpp
    src/observability/request_id.cpp
)
target_include_directories(
    observability_test
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_link_libraries(
    observability_test
    PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json
)
add_test(
    NAME ObservabilityTests
    COMMAND observability_test
)

find_package(Python3 COMPONENTS Interpreter REQUIRED)

add_test(
    NAME BenchmarkHttpClientTests
    COMMAND
        ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/benchmark/benchmark_http_test.py
)

add_test(
    NAME NetworkLifecycleIntegration
    COMMAND
        ${Python3_EXECUTABLE}
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/network_lifecycle_test.py
        $<TARGET_FILE:cloudshield>
)

set_tests_properties(
    NetworkLifecycleIntegration
    PROPERTIES TIMEOUT 90
)

if(CLOUDSHIELD_BUILD_JWT_FUZZER)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR
            "CLOUDSHIELD_BUILD_JWT_FUZZER requires a Clang compiler with libFuzzer."
        )
    endif()

    add_executable(
        jwt_fuzz
        tests/fuzz/jwt_fuzz.cpp
        src/security/jwt.cpp
    )
    target_include_directories(
        jwt_fuzz
        PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include
    )
    target_link_libraries(
        jwt_fuzz
        PRIVATE OpenSSL::Crypto nlohmann_json::nlohmann_json
    )
    target_compile_options(
        jwt_fuzz
        PRIVATE -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer
    )
    target_link_options(jwt_fuzz PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
