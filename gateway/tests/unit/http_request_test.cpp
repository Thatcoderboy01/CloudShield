
#include "http/http_request.hpp"

#include <cassert>
#include <iostream>
#include <string>

using cloudshield::http::ParseStatus;
using cloudshield::http::parseHttpRequest;

int main() {
    // Test 1: Valid GET
    {
        auto result = parseHttpRequest(
            "GET /health HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "\r\n"
        );

        assert(result.status == ParseStatus::Complete);
        assert(result.request.method == "GET");
        assert(result.request.target == "/health");
    }

    // Test 2: Valid POST
    {
        auto result = parseHttpRequest(
            "POST /api HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello"
        );

        assert(result.status == ParseStatus::Complete);
        assert(result.request.body == "hello");
    }

    // Test 3: Incomplete headers
    {
        auto result = parseHttpRequest(
            "GET / HTTP/1.1\r\nHost:"
        );

        assert(result.status == ParseStatus::Incomplete);
    }

    // Test 4: Missing Host
    {
        auto result = parseHttpRequest(
            "GET / HTTP/1.1\r\n\r\n"
        );

        assert(result.status == ParseStatus::BadRequest);
    }

    // Test 5: Incomplete body
    {
        auto result = parseHttpRequest(
            "POST / HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Content-Length: 10\r\n"
            "\r\n"
            "hello"
        );

        assert(result.status == ParseStatus::Incomplete);
    }

    // Test 6: Oversized request
    {
        auto result = parseHttpRequest(
            "POST / HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Content-Length: 5000\r\n\r\n"
        );

        assert(result.status == ParseStatus::RequestTooLarge);
    }

    // Test 7: Configured header limit is distinguished from request size.
    {
        const cloudshield::http::RequestLimits limits{
            .max_request_bytes = 1024,
            .max_header_bytes = 64
        };
        auto result = parseHttpRequest(
            "GET / HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-Long: 1234567890123456789012345678901234567890\r\n"
            "\r\n",
            limits
        );

        assert(result.status == ParseStatus::HeaderTooLarge);
    }

    // Test 8: Unsupported Transfer-Encoding
    {
        auto result = parseHttpRequest(
            "POST / HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
        );

        assert(result.status == ParseStatus::BadRequest);
    }

    // Test 9: duplicate authentication headers are preserved as metadata.
    {
        auto result = parseHttpRequest(
            "GET /api/health HTTP/1.1\r\n"
            "Host: localhost\r\n"
            "X-API-Key: first\r\n"
            "x-api-key: second\r\n"
            "\r\n"
        );

        assert(result.status == ParseStatus::Complete);
        assert(result.request.duplicate_headers.contains("x-api-key"));
    }

    std::cout << "All 9 HTTP parser tests passed!\n";
    return 0;
}
