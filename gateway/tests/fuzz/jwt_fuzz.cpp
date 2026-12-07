#include "security/jwt.hpp"

#include <cstddef>
#include <cstdint>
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
    if (length < 0) {
        return {};
    }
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

std::string signedClaims(std::string_view claims, std::string_view secret) {
    const std::string header = base64Url(R"({"alg":"HS256"})");
    const std::string payload = base64Url(claims);
    const std::string signing_input = header + "." + payload;
    unsigned char signature[EVP_MAX_MD_SIZE]{};
    unsigned int signature_length = 0;
    if (HMAC(
            EVP_sha256(),
            secret.data(),
            static_cast<int>(secret.size()),
            reinterpret_cast<const unsigned char*>(signing_input.data()),
            signing_input.size(),
            signature,
            &signature_length
        ) == nullptr) {
        return {};
    }
    const std::string raw_signature(
        reinterpret_cast<const char*>(signature),
        signature_length
    );
    return signing_input + "." + base64Url(raw_signature);
}

std::string escapedJsonString(std::string_view input) {
    constexpr char hex[] = "0123456789abcdef";
    std::string escaped;
    escaped.reserve(input.size() * 6 + 2);
    escaped.push_back('"');
    for (unsigned char character : input) {
        escaped += "\\u00";
        escaped.push_back(hex[character >> 4]);
        escaped.push_back(hex[character & 0x0F]);
    }
    escaped.push_back('"');
    return escaped;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(
    const std::uint8_t* data,
    std::size_t size
) {
    constexpr std::string_view secret =
        "cloudshield-fuzz-secret-with-more-than-32-bytes";
    cloudshield::security::JwtConfig config;
    config.secret = secret;
    config.max_token_bytes = 65'536;

    const std::string_view input(
        size == 0 ? "" : reinterpret_cast<const char*>(data),
        size
    );
    cloudshield::security::verifyJwt(input, config);
    if (size <= 16 * 1024) {
        cloudshield::security::verifyJwt(
            signedClaims(input, secret),
            config
        );
    }
    if (size <= 2048) {
        const std::size_t nesting =
            size == 0 ? 0 : static_cast<std::size_t>(data[0] % 40);
        std::string claims =
            R"({"iat":1700000000,"exp":2000000000,"fuzz":)";
        claims += escapedJsonString(input);
        claims += R"(,"nested":)";
        claims.append(nesting, '[');
        claims += '0';
        claims.append(nesting, ']');
        claims += '}';
        cloudshield::security::verifyJwt(
            signedClaims(claims, secret),
            config
        );
    }
    return 0;
}
