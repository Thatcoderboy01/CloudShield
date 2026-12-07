
#pragma once

#include <cstddef>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace cloudshield::http {

enum class ParseStatus {
    Complete,
    Incomplete,
    BadRequest,
    HeaderTooLarge,
    RequestTooLarge
};

struct RequestLimits {
    std::size_t max_request_bytes = 4096;
    std::size_t max_header_bytes = 2048;
};

struct HttpRequest {
    std::string method;
    std::string target;
    std::string version;
    std::unordered_map<std::string, std::string> headers;
    std::unordered_set<std::string> duplicate_headers;
    std::string body;
};

struct ParseResult {
    ParseStatus status = ParseStatus::Incomplete;
    HttpRequest request;
    std::string error;
};

ParseResult parseHttpRequest(
    std::string_view raw,
    const RequestLimits& limits = {}
);

}  // namespace cloudshield::http
