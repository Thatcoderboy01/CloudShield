#include "security/jwt.hpp"

#include <cassert>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>

#include <openssl/evp.h>
#include <openssl/hmac.h>

namespace {

std::string base64Url(std::string_view input) {
    std::string encoded((input.size() + 2) / 3 * 4, '\0');
    const int length = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(encoded.data()),
        reinterpret_cast<const unsigned char*>(input.data()),
        static_cast<int>(input.size())
    );
    assert(length >= 0);
    encoded.resize(static_cast<std::size_t>(length));
    while (!encoded.empty() && encoded.back() == '=') {
        encoded.pop_back();
    }
    for (char& character : encoded) {
        if (character == '+') {
            character = '-';
        } else if (character == '/') {
            character = '_';
        }
    }
    return encoded;
}

std::string makeToken(
    std::string_view header,
    std::string_view claims,
    std::string_view secret
) {
    const std::string encoded_header = base64Url(header);
    const std::string encoded_claims = base64Url(claims);
    const std::string signing_input =
        encoded_header + "." + encoded_claims;
    unsigned char signature[EVP_MAX_MD_SIZE]{};
    unsigned int signature_length = 0;
    const auto* result = HMAC(
        EVP_sha256(),
        secret.data(),
        static_cast<int>(secret.size()),
        reinterpret_cast<const unsigned char*>(signing_input.data()),
        signing_input.size(),
        signature,
        &signature_length
    );
    assert(result != nullptr);
    const std::string raw_signature(
        reinterpret_cast<const char*>(signature),
        signature_length
    );
    return signing_input + "." + base64Url(raw_signature);
}

bool valid(
    std::string_view claims,
    const cloudshield::security::JwtConfig& config,
    std::string_view header = R"({"alg":"HS256","typ":"JWT"})"
) {
    return cloudshield::security::verifyJwt(
        makeToken(header, claims, config.secret),
        config,
        std::chrono::system_clock::time_point{
            std::chrono::seconds{1'700'000'000}
        }
    ).valid;
}

}  // namespace

int main() {
    using cloudshield::security::JwtConfig;

    JwtConfig config;
    config.secret = "jwt-test-secret-with-at-least-32-bytes";
    config.issuer = "cloudshield-test";
    config.audience = "cloudshield-api";

    constexpr std::string_view valid_claims =
        R"({"iss":"cloudshield-test","aud":["other","cloudshield-api"],)"
        R"("iat":1700000000,"nbf":1699999990,"exp":1700000300,)"
        R"("roles":["admin","viewer"]})";
    const auto valid_result = cloudshield::security::verifyJwt(
        makeToken(
            R"({"alg":"HS256","typ":"JWT"})",
            valid_claims,
            config.secret
        ),
        config,
        std::chrono::system_clock::time_point{
            std::chrono::seconds{1'700'000'000}
        }
    );
    assert(valid_result.valid);
    assert(valid_result.roles.size() == 2);
    assert(valid_result.roles[0] == "admin");

    {
        JwtConfig wrong_secret = config;
        wrong_secret.secret = "a-different-secret-with-32-bytes-or-more";
        assert(!cloudshield::security::verifyJwt(
            makeToken(
                R"({"alg":"HS256"})",
                valid_claims,
                wrong_secret.secret
            ),
            config,
            std::chrono::system_clock::time_point{
                std::chrono::seconds{1'700'000'000}
            }
        ).valid);
    }

    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
        R"("iat":1699999000,"exp":1699999900})",
        config
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
        R"("iat":1700000000,"nbf":1700000100,"exp":1700000300})",
        config
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
        R"("iat":1700000100,"exp":1700000300})",
        config
    ));
    assert(!valid(
        R"({"iss":"wrong-issuer","aud":"cloudshield-api",)"
        R"("iat":1700000000,"exp":1700000300})",
        config
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"wrong-audience",)"
        R"("iat":1700000000,"exp":1700000300})",
        config
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
        R"("iat":1700000000})",
        config
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
        R"("iat":1700000000,"exp":1700000300})",
        config,
        R"({"alg":"none"})"
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
        R"("iat":1700000000,"exp":1700000300})",
        config,
        R"({"alg":"HS384"})"
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api","iat":,)"
        R"("exp":1700000300})",
        config
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","iss":"cloudshield-test",)"
        R"("aud":"cloudshield-api","iat":1700000000,"exp":1700000300})",
        config
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
        R"("iat":1700000000,"exp":1700000300,"role":"root"})",
        config
    ));
    assert(valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
        R"("iat":1700000000,"exp":1700000300,"display":"\uD83D\uDE00"})",
        config
    ));
    assert(!valid(
        R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
        R"("iat":1700000000,"exp":1700000300,"display":"\uD83D"})",
        config
    ));
    {
        std::string invalid_utf8 =
            R"({"iss":"cloudshield-test","aud":"cloudshield-api",)"
            R"("iat":1700000000,"exp":1700000300,"display":")";
        invalid_utf8.push_back(static_cast<char>(0xFF));
        invalid_utf8 += R"("})";
        assert(!valid(invalid_utf8, config));
    }

    {
        JwtConfig small_limit = config;
        small_limit.max_token_bytes = 128;
        assert(!cloudshield::security::verifyJwt(
            makeToken(
                R"({"alg":"HS256"})",
                valid_claims,
                config.secret
            ),
            small_limit,
            std::chrono::system_clock::time_point{
                std::chrono::seconds{1'700'000'000}
            }
        ).valid);
    }

    {
        const auto token = makeToken(
            R"({"alg":"HS256"})",
            valid_claims,
            config.secret
        );
        assert(!cloudshield::security::verifyJwt(
            token + ".extra",
            config,
            std::chrono::system_clock::time_point{
                std::chrono::seconds{1'700'000'000}
            }
        ).valid);
    }
    {
        std::string padded_token = makeToken(
            R"({"alg":"HS256"})",
            valid_claims,
            config.secret
        );
        padded_token.insert(padded_token.find('.'), "=");
        assert(!cloudshield::security::verifyJwt(
            padded_token,
            config,
            std::chrono::system_clock::time_point{
                std::chrono::seconds{1'700'000'000}
            }
        ).valid);
    }

    std::cout << "JWT HS256 verification tests passed.\n";
    return 0;
}
