#include "observability/request_id.hpp"

#include <array>

#include <openssl/rand.h>

namespace cloudshield::observability {

bool isValidRequestId(std::string_view value) {
    if (value.empty() || value.size() > 64) {
        return false;
    }

    for (unsigned char character : value) {
        const bool alphanumeric =
            (character >= 'A' && character <= 'Z') ||
            (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9');
        if (!alphanumeric && character != '.' &&
            character != '_' && character != '-') {
            return false;
        }
    }
    return true;
}

std::optional<std::string> generateRequestId() {
    std::array<unsigned char, 16> random_bytes{};
    if (RAND_bytes(random_bytes.data(), random_bytes.size()) != 1) {
        return std::nullopt;
    }

    constexpr char hex[] = "0123456789abcdef";
    std::string result;
    result.reserve(random_bytes.size() * 2);
    for (const unsigned char byte : random_bytes) {
        result.push_back(hex[(byte >> 4) & 0x0f]);
        result.push_back(hex[byte & 0x0f]);
    }
    return result;
}

std::string selectRequestId(
    const cloudshield::http::HttpRequest& request,
    std::string_view generated_id
) {
    if (request.duplicate_headers.contains("x-request-id")) {
        return std::string(generated_id);
    }

    const auto header = request.headers.find("x-request-id");
    if (header != request.headers.end() &&
        isValidRequestId(header->second)) {
        return header->second;
    }
    return std::string(generated_id);
}

}  // namespace cloudshield::observability
