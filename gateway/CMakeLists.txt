find_package(OpenSSL REQUIRED COMPONENTS Crypto)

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
)

target_include_directories(cloudshield
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(cloudshield PRIVATE OpenSSL::Crypto)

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
target_link_libraries(authentication_test PRIVATE OpenSSL::Crypto)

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
target_link_libraries(jwt_test PRIVATE OpenSSL::Crypto)

add_test(
    NAME JwtVerificationTests
    COMMAND jwt_test
)

find_package(Python3 COMPONENTS Interpreter REQUIRED)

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