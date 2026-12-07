#include "security/jwt.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <limits>
#include <string>
#include <unordered_map>
#include <variant>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

namespace cloudshield::security {
namespace {

struct JsonValue {
    using Array = std::vector<JsonValue>;
    using Object = std::unordered_map<std::string, JsonValue>;
    using Value = std::variant<
        std::nullptr_t,
        bool,
        long double,
        std::string,
        Array,
        Object
    >;

    Value value = nullptr;
};

class JsonParser {
public:
    explicit JsonParser(std::string_view input) : input_(input) {}

    bool parse(JsonValue& value) {
        skipWhitespace();
        if (!parseValue(value, 0)) {
            return false;
        }
        skipWhitespace();
        return position_ == input_.size();
    }

private:
    static constexpr std::size_t MAX_DEPTH = 32;

    void skipWhitespace() {
        while (position_ < input_.size()) {
            const char character = input_[position_];
            if (character != ' ' && character != '\t' &&
                character != '\r' && character != '\n') {
                break;
            }
            ++position_;
        }
    }

    bool parseValue(JsonValue& value, std::size_t depth) {
        if (depth > MAX_DEPTH || position_ >= input_.size()) {
            return false;
        }

        switch (input_[position_]) {
            case '{':
                return parseObject(value, depth + 1);
            case '[':
                return parseArray(value, depth + 1);
            case '"': {
                std::string parsed;
                if (!parseString(parsed)) {
                    return false;
                }
                value.value = std::move(parsed);
                return true;
            }
            case 't':
                return parseLiteral("true", value, JsonValue{true});
            case 'f':
                return parseLiteral("false", value, JsonValue{false});
            case 'n':
                return parseLiteral("null", value, JsonValue{nullptr});
            default:
                return parseNumber(value);
        }
    }

    bool parseLiteral(
        std::string_view literal,
        JsonValue& output,
        JsonValue value
    ) {
        if (input_.substr(position_, literal.size()) != literal) {
            return false;
        }
        position_ += literal.size();
        output = std::move(value);
        return true;
    }

    bool parseObject(JsonValue& value, std::size_t depth) {
        ++position_;
        skipWhitespace();
        JsonValue::Object object;
        if (consume('}')) {
            value.value = std::move(object);
            return true;
        }

        while (position_ < input_.size()) {
            std::string key;
            if (!parseString(key)) {
                return false;
            }
            skipWhitespace();
            if (!consume(':')) {
                return false;
            }
            skipWhitespace();

            JsonValue member;
            if (!parseValue(member, depth)) {
                return false;
            }
            if (!object.emplace(std::move(key), std::move(member)).second) {
                return false;
            }

            skipWhitespace();
            if (consume('}')) {
                value.value = std::move(object);
                return true;
            }
            if (!consume(',')) {
                return false;
            }
            skipWhitespace();
        }
        return false;
    }

    bool parseArray(JsonValue& value, std::size_t depth) {
        ++position_;
        skipWhitespace();
        JsonValue::Array array;
        if (consume(']')) {
            value.value = std::move(array);
            return true;
        }

        while (position_ < input_.size()) {
            JsonValue item;
            if (!parseValue(item, depth)) {
                return false;
            }
            array.push_back(std::move(item));
            skipWhitespace();
            if (consume(']')) {
                value.value = std::move(array);
                return true;
            }
            if (!consume(',')) {
                return false;
            }
            skipWhitespace();
        }
        return false;
    }

    bool parseString(std::string& value) {
        if (!consume('"')) {
            return false;
        }

        while (position_ < input_.size()) {
            const unsigned char character =
                static_cast<unsigned char>(input_[position_++]);
            if (character == '"') {
                return validUtf8(value);
            }
            if (character < 0x20) {
                return false;
            }
            if (character != '\\') {
                value.push_back(static_cast<char>(character));
                continue;
            }
            if (position_ >= input_.size()) {
                return false;
            }

            const char escape = input_[position_++];
            switch (escape) {
                case '"': value.push_back('"'); break;
                case '\\': value.push_back('\\'); break;
                case '/': value.push_back('/'); break;
                case 'b': value.push_back('\b'); break;
                case 'f': value.push_back('\f'); break;
                case 'n': value.push_back('\n'); break;
                case 'r': value.push_back('\r'); break;
                case 't': value.push_back('\t'); break;
                case 'u': {
                    std::uint32_t codepoint = 0;
                    if (!parseHexCodepoint(codepoint)) {
                        return false;
                    }
                    if (codepoint >= 0xD800 && codepoint <= 0xDBFF) {
                        if (input_.size() - position_ < 6 ||
                            input_[position_] != '\\' ||
                            input_[position_ + 1] != 'u') {
                            return false;
                        }
                        position_ += 2;
                        std::uint32_t low = 0;
                        if (!parseHexCodepoint(low) ||
                            low < 0xDC00 || low > 0xDFFF) {
                            return false;
                        }
                        codepoint =
                            0x10000 + ((codepoint - 0xD800) << 10) +
                            (low - 0xDC00);
                    } else if (codepoint >= 0xDC00 &&
                               codepoint <= 0xDFFF) {
                        return false;
                    }
                    appendUtf8(value, codepoint);
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool parseHexCodepoint(std::uint32_t& codepoint) {
        if (input_.size() - position_ < 4) {
            return false;
        }
        codepoint = 0;
        for (int i = 0; i < 4; ++i) {
            const char digit = input_[position_++];
            codepoint <<= 4;
            if (digit >= '0' && digit <= '9') {
                codepoint |= static_cast<std::uint32_t>(digit - '0');
            } else if (digit >= 'a' && digit <= 'f') {
                codepoint |= static_cast<std::uint32_t>(digit - 'a' + 10);
            } else if (digit >= 'A' && digit <= 'F') {
                codepoint |= static_cast<std::uint32_t>(digit - 'A' + 10);
            } else {
                return false;
            }
        }
        return true;
    }

    static void appendUtf8(std::string& output, std::uint32_t codepoint) {
        if (codepoint <= 0x7F) {
            output.push_back(static_cast<char>(codepoint));
        } else if (codepoint <= 0x7FF) {
            output.push_back(static_cast<char>(0xC0 | (codepoint >> 6)));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        } else if (codepoint <= 0xFFFF) {
            output.push_back(static_cast<char>(0xE0 | (codepoint >> 12)));
            output.push_back(static_cast<char>(
                0x80 | ((codepoint >> 6) & 0x3F)
            ));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        } else {
            output.push_back(static_cast<char>(0xF0 | (codepoint >> 18)));
            output.push_back(static_cast<char>(
                0x80 | ((codepoint >> 12) & 0x3F)
            ));
            output.push_back(static_cast<char>(
                0x80 | ((codepoint >> 6) & 0x3F)
            ));
            output.push_back(static_cast<char>(0x80 | (codepoint & 0x3F)));
        }
    }

    static bool validUtf8(std::string_view value) {
        std::size_t index = 0;
        while (index < value.size()) {
            const auto first = static_cast<unsigned char>(value[index]);
            if (first < 0x80) {
                ++index;
                continue;
            }

            std::size_t count = 0;
            std::uint32_t codepoint = 0;
            if ((first & 0xE0) == 0xC0) {
                count = 2;
                codepoint = first & 0x1F;
            } else if ((first & 0xF0) == 0xE0) {
                count = 3;
                codepoint = first & 0x0F;
            } else if ((first & 0xF8) == 0xF0) {
                count = 4;
                codepoint = first & 0x07;
            } else {
                return false;
            }

            if (index + count > value.size()) {
                return false;
            }
            for (std::size_t offset = 1; offset < count; ++offset) {
                const auto continuation =
                    static_cast<unsigned char>(value[index + offset]);
                if ((continuation & 0xC0) != 0x80) {
                    return false;
                }
                codepoint = (codepoint << 6) | (continuation & 0x3F);
            }

            if ((count == 2 && codepoint < 0x80) ||
                (count == 3 && codepoint < 0x800) ||
                (count == 4 && codepoint < 0x10000) ||
                codepoint > 0x10FFFF ||
                (codepoint >= 0xD800 && codepoint <= 0xDFFF)) {
                return false;
            }
            index += count;
        }
        return true;
    }

    bool parseNumber(JsonValue& value) {
        const std::size_t start = position_;
        if (consume('-') && position_ == input_.size()) {
            return false;
        }

        if (consume('0')) {
            if (position_ < input_.size() &&
                input_[position_] >= '0' && input_[position_] <= '9') {
                return false;
            }
        } else {
            if (position_ >= input_.size() ||
                input_[position_] < '1' || input_[position_] > '9') {
                return false;
            }
            while (position_ < input_.size() &&
                   input_[position_] >= '0' && input_[position_] <= '9') {
                ++position_;
            }
        }

        if (consume('.')) {
            const std::size_t fraction_start = position_;
            while (position_ < input_.size() &&
                   input_[position_] >= '0' && input_[position_] <= '9') {
                ++position_;
            }
            if (position_ == fraction_start) {
                return false;
            }
        }

        if (position_ < input_.size() &&
            (input_[position_] == 'e' || input_[position_] == 'E')) {
            ++position_;
            if (position_ < input_.size() &&
                (input_[position_] == '+' || input_[position_] == '-')) {
                ++position_;
            }
            const std::size_t exponent_start = position_;
            while (position_ < input_.size() &&
                   input_[position_] >= '0' && input_[position_] <= '9') {
                ++position_;
            }
            if (position_ == exponent_start) {
                return false;
            }
        }

        const std::string number(input_.substr(start, position_ - start));
        char* end = nullptr;
        errno = 0;
        const long double parsed = std::strtold(number.c_str(), &end);
        if (errno == ERANGE || end != number.c_str() + number.size() ||
            !std::isfinite(parsed)) {
            return false;
        }
        value.value = parsed;
        return true;
    }

    bool consume(char expected) {
        if (position_ >= input_.size() || input_[position_] != expected) {
            return false;
        }
        ++position_;
        return true;
    }

    std::string_view input_;
    std::size_t position_ = 0;
};

const JsonValue* member(
    const JsonValue::Object& object,
    std::string_view key
) {
    const auto it = object.find(std::string(key));
    return it == object.end() ? nullptr : &it->second;
}

bool decodeBase64Url(
    std::string_view encoded,
    std::string& decoded
) {
    if (encoded.empty() || encoded.size() % 4 == 1 ||
        encoded.size() > static_cast<std::size_t>(
                             std::numeric_limits<int>::max() - 4
                         )) {
        return false;
    }

    std::string base64;
    base64.reserve(encoded.size() + 3);
    for (char character : encoded) {
        if ((character >= 'A' && character <= 'Z') ||
            (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9')) {
            base64.push_back(character);
        } else if (character == '-') {
            base64.push_back('+');
        } else if (character == '_') {
            base64.push_back('/');
        } else {
            return false;
        }
    }

    const std::size_t padding = (4 - base64.size() % 4) % 4;
    base64.append(padding, '=');
    std::string buffer((base64.size() / 4) * 3, '\0');
    const int decoded_length = EVP_DecodeBlock(
        reinterpret_cast<unsigned char*>(buffer.data()),
        reinterpret_cast<const unsigned char*>(base64.data()),
        static_cast<int>(base64.size())
    );
    if (decoded_length < 0 ||
        static_cast<std::size_t>(decoded_length) < padding) {
        return false;
    }
    buffer.resize(static_cast<std::size_t>(decoded_length) - padding);

    std::string canonical((buffer.size() + 2) / 3 * 4, '\0');
    const int encoded_length = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(canonical.data()),
        reinterpret_cast<const unsigned char*>(buffer.data()),
        static_cast<int>(buffer.size())
    );
    if (encoded_length < 0) {
        return false;
    }
    canonical.resize(static_cast<std::size_t>(encoded_length));
    while (!canonical.empty() && canonical.back() == '=') {
        canonical.pop_back();
    }
    std::replace(canonical.begin(), canonical.end(), '+', '-');
    std::replace(canonical.begin(), canonical.end(), '/', '_');
    if (canonical != encoded) {
        return false;
    }

    decoded = std::move(buffer);
    return true;
}

bool isKnownRole(std::string_view role) {
    return role == "admin" || role == "developer" || role == "viewer";
}

bool parseRoles(
    const JsonValue::Object& claims,
    std::vector<std::string>& roles
) {
    const JsonValue* role = member(claims, "role");
    const JsonValue* role_list = member(claims, "roles");
    if (role != nullptr && role_list != nullptr) {
        return false;
    }

    auto add_role = [&roles](const JsonValue& value) {
        const auto* name = std::get_if<std::string>(&value.value);
        if (name == nullptr || !isKnownRole(*name) ||
            std::find(roles.begin(), roles.end(), *name) != roles.end()) {
            return false;
        }
        roles.push_back(*name);
        return true;
    };

    if (role != nullptr && !add_role(*role)) {
        return false;
    }
    if (role_list != nullptr) {
        const auto* list = std::get_if<JsonValue::Array>(&role_list->value);
        if (list == nullptr || list->empty()) {
            return false;
        }
        for (const JsonValue& item : *list) {
            if (!add_role(item)) {
                return false;
            }
        }
    }
    return true;
}

bool readNumericDate(
    const JsonValue::Object& claims,
    std::string_view name,
    long double& value,
    bool required
) {
    const JsonValue* claim = member(claims, name);
    if (claim == nullptr) {
        return !required;
    }
    const auto* number = std::get_if<long double>(&claim->value);
    if (number == nullptr) {
        return false;
    }
    value = *number;
    return true;
}

bool hasExpectedAudience(
    const JsonValue::Object& claims,
    std::string_view expected
) {
    const JsonValue* audience = member(claims, "aud");
    if (audience == nullptr) {
        return false;
    }
    if (const auto* text = std::get_if<std::string>(&audience->value)) {
        return *text == expected;
    }
    const auto* list = std::get_if<JsonValue::Array>(&audience->value);
    if (list == nullptr || list->empty()) {
        return false;
    }
    bool matched = false;
    for (const auto& item : *list) {
        const auto* text = std::get_if<std::string>(&item.value);
        if (text == nullptr) {
            return false;
        }
        matched = matched || *text == expected;
    }
    return matched;
}

bool validAudience(const JsonValue& audience) {
    if (std::get_if<std::string>(&audience.value) != nullptr) {
        return true;
    }
    const auto* list = std::get_if<JsonValue::Array>(&audience.value);
    if (list == nullptr || list->empty()) {
        return false;
    }
    return std::all_of(list->begin(), list->end(), [](const auto& item) {
        return std::get_if<std::string>(&item.value) != nullptr;
    });
}

}  // namespace

JwtVerification verifyJwt(
    std::string_view token,
    const JwtConfig& config,
    std::chrono::system_clock::time_point now
) {
    JwtVerification failure;
    if (config.secret.size() < 32 ||
        config.secret.size() > 4096 ||
        config.clock_skew.count() < 0 ||
        config.clock_skew > std::chrono::hours(1) ||
        config.max_token_bytes < 128 ||
        config.max_token_bytes > 65'536 ||
        token.empty() || token.size() > config.max_token_bytes) {
        return failure;
    }

    const std::size_t first_dot = token.find('.');
    const std::size_t second_dot =
        first_dot == std::string_view::npos
            ? std::string_view::npos
            : token.find('.', first_dot + 1);
    if (first_dot == std::string_view::npos ||
        second_dot == std::string_view::npos ||
        token.find('.', second_dot + 1) != std::string_view::npos) {
        return failure;
    }

    const std::string_view encoded_header = token.substr(0, first_dot);
    const std::string_view encoded_claims =
        token.substr(first_dot + 1, second_dot - first_dot - 1);
    const std::string_view encoded_signature = token.substr(second_dot + 1);
    std::string header_json;
    std::string signature;
    if (!decodeBase64Url(encoded_header, header_json) ||
        !decodeBase64Url(encoded_signature, signature) ||
        signature.size() != 32) {
        return failure;
    }

    JsonValue header_value;
    if (!JsonParser(header_json).parse(header_value)) {
        return failure;
    }
    const auto* header =
        std::get_if<JsonValue::Object>(&header_value.value);
    if (header == nullptr || header->size() == 0 ||
        header->size() > 2) {
        return failure;
    }
    const JsonValue* algorithm = member(*header, "alg");
    const auto* algorithm_name = algorithm == nullptr
        ? nullptr
        : std::get_if<std::string>(&algorithm->value);
    if (algorithm_name == nullptr || *algorithm_name != "HS256") {
        return failure;
    }
    const JsonValue* type = member(*header, "typ");
    if (type != nullptr) {
        const auto* type_name = std::get_if<std::string>(&type->value);
        if (type_name == nullptr || *type_name != "JWT") {
            return failure;
        }
    }
    for (const auto& [name, value] : *header) {
        (void)value;
        if (name != "alg" && name != "typ") {
            return failure;
        }
    }

    std::array<unsigned char, EVP_MAX_MD_SIZE> expected_signature{};
    unsigned int expected_length = 0;
    const std::string_view signing_input = token.substr(0, second_dot);
    if (HMAC(
            EVP_sha256(),
            config.secret.data(),
            static_cast<int>(config.secret.size()),
            reinterpret_cast<const unsigned char*>(signing_input.data()),
            signing_input.size(),
            expected_signature.data(),
            &expected_length
        ) == nullptr ||
        expected_length != signature.size() ||
        CRYPTO_memcmp(
            expected_signature.data(),
            signature.data(),
            signature.size()
        ) != 0) {
        return failure;
    }

    std::string claims_json;
    if (!decodeBase64Url(encoded_claims, claims_json)) {
        return failure;
    }
    JsonValue claims_value;
    if (!JsonParser(claims_json).parse(claims_value)) {
        return failure;
    }
    const auto* claims =
        std::get_if<JsonValue::Object>(&claims_value.value);
    if (claims == nullptr) {
        return failure;
    }

    const JsonValue* issuer = member(*claims, "iss");
    if (!config.issuer.empty()) {
        const auto* issuer_name = issuer == nullptr
            ? nullptr
            : std::get_if<std::string>(&issuer->value);
        if (issuer_name == nullptr || *issuer_name != config.issuer) {
            return failure;
        }
    } else if (issuer != nullptr &&
               std::get_if<std::string>(&issuer->value) == nullptr) {
        return failure;
    }
    if (!config.audience.empty() &&
        !hasExpectedAudience(*claims, config.audience)) {
        return failure;
    }
    const JsonValue* audience = member(*claims, "aud");
    if (audience != nullptr && !validAudience(*audience)) {
        return failure;
    }

    long double expiration = 0;
    long double not_before = 0;
    long double issued_at = 0;
    if (!readNumericDate(*claims, "exp", expiration, true) ||
        !readNumericDate(*claims, "nbf", not_before, false) ||
        !readNumericDate(*claims, "iat", issued_at, true)) {
        return failure;
    }

    const long double current_seconds =
        std::chrono::duration<long double>(
            now.time_since_epoch()
        ).count();
    const long double skew =
        static_cast<long double>(config.clock_skew.count());
    if (current_seconds - skew >= expiration ||
        issued_at > current_seconds + skew ||
        expiration <= issued_at ||
        (member(*claims, "nbf") != nullptr &&
         (current_seconds + skew < not_before ||
          not_before > expiration))) {
        return failure;
    }

    JwtVerification verified;
    if (!parseRoles(*claims, verified.roles)) {
        return failure;
    }
    verified.valid = true;
    return verified;
}

}  // namespace cloudshield::security
