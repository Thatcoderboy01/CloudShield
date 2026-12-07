#pragma once

#include <chrono>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace cloudshield::security {

struct JwtConfig {
    std::string secret;
    std::string issuer;
    std::string audience;
    std::chrono::seconds clock_skew{30};
    std::size_t max_token_bytes = 8192;
};

struct JwtVerification {
    bool valid = false;
    std::vector<std::string> roles;
};

JwtVerification verifyJwt(
    std::string_view token,
    const JwtConfig& config,
    std::chrono::system_clock::time_point now =
        std::chrono::system_clock::now()
);

}  // namespace cloudshield::security
