#include "security/jwt.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <limits>
#include <string>
#include <unordered_set>

#include <nlohmann/json.hpp>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

namespace cloudshield::security {
namespace {

using Json = nlohmann::json;

constexpr std::size_t MAX_JWT_HEADER_JSON_BYTES = 4096;
constexpr std::size_t MAX_JWT_CLAIMS_JSON_BYTES = 16 * 1024;
constexpr std::size_t MAX_JWT_JSON_DEPTH = 32;
constexpr std::size_t MAX_JWT_KEYS = 64;

bool validKid(std::string_view kid) {
    if (kid.empty() || kid.size() > 64) {
        return false;
    }
    return std::all_of(kid.begin(), kid.end(), [](unsigned char character) {
        return (character >= 'A' && character <= 'Z') ||
            (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9') ||
            character == '.' || character == '_' || character == '-';
    });
}

bool depthWithinLimit(std::string_view json) {
    std::size_t depth = 0;
    bool in_string = false;
    bool escaped = false;
    for (char character : json) {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (character == '\\') {
                escaped = true;
            } else if (character == '"') {
                in_string = false;
            }
            continue;
        }

        if (character == '"') {
            in_string = true;
        } else if (character == '{' || character == '[') {
            if (++depth > MAX_JWT_JSON_DEPTH) {
                return false;
            }
        } else if ((character == '}' || character == ']') && depth > 0) {
            --depth;
        }
    }
    return true;
}

bool parseJsonObject(std::string_view input, Json& output) {
    if (input.empty() || input.size() > MAX_JWT_CLAIMS_JSON_BYTES ||
        !depthWithinLimit(input)) {
        return false;
    }

    std::vector<std::unordered_set<std::string>> object_keys;
    bool duplicate_key = false;
    const auto callback = [&object_keys, &duplicate_key](
                              int,
                              Json::parse_event_t event,
                              Json& value
                          ) {
        switch (event) {
            case Json::parse_event_t::object_start:
                object_keys.emplace_back();
                break;
            case Json::parse_event_t::key:
                if (object_keys.empty() ||
                    !object_keys.back().insert(value.get<std::string>()).second) {
                    duplicate_key = true;
                }
                break;
            case Json::parse_event_t::object_end:
                if (object_keys.empty()) {
                    duplicate_key = true;
                } else {
                    object_keys.pop_back();
                }
                break;
            default:
                break;
        }
        return true;
    };

    output = Json::parse(input.begin(), input.end(), callback, false);
    return !duplicate_key && !output.is_discarded() && output.is_object();
}

bool decodeBase64Url(std::string_view encoded, std::string& decoded) {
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

bool parseRoles(const Json& claims, std::vector<std::string>& roles) {
    const auto role = claims.find("role");
    const auto role_list = claims.find("roles");
    if (role != claims.end() && role_list != claims.end()) {
        return false;
    }

    const auto add_role = [&roles](const Json& value) {
        if (!value.is_string()) {
            return false;
        }
        const std::string name = value.get<std::string>();
        if (!isKnownRole(name) ||
            std::find(roles.begin(), roles.end(), name) != roles.end()) {
            return false;
        }
        roles.push_back(name);
        return true;
    };

    if (role != claims.end() && !add_role(*role)) {
        return false;
    }
    if (role_list != claims.end()) {
        if (!role_list->is_array() || role_list->empty()) {
            return false;
        }
        for (const Json& item : *role_list) {
            if (!add_role(item)) {
                return false;
            }
        }
    }
    return true;
}

bool readNumericDate(
    const Json& claims,
    std::string_view name,
    long double& value,
    bool required
) {
    const auto claim = claims.find(std::string(name));
    if (claim == claims.end()) {
        return !required;
    }
    if (!claim->is_number()) {
        return false;
    }
    value = claim->get<long double>();
    return std::isfinite(value);
}

bool validAudience(const Json& audience) {
    if (audience.is_string()) {
        return true;
    }
    if (!audience.is_array() || audience.empty()) {
        return false;
    }
    return std::all_of(
        audience.begin(),
        audience.end(),
        [](const Json& item) { return item.is_string(); }
    );
}

bool hasExpectedAudience(const Json& audience, std::string_view expected) {
    if (audience.is_string()) {
        return audience.get_ref<const std::string&>() == expected;
    }
    if (!validAudience(audience)) {
        return false;
    }
    return std::any_of(
        audience.begin(),
        audience.end(),
        [expected](const Json& item) {
            return item.get_ref<const std::string&>() == expected;
        }
    );
}

}  // namespace

bool isValidJwtId(std::string_view jti) {
    if (jti.empty() || jti.size() > 128) {
        return false;
    }
    return std::all_of(jti.begin(), jti.end(), [](unsigned char character) {
        return (character >= 'A' && character <= 'Z') ||
            (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9') ||
            character == '.' || character == '_' || character == '-';
    });
}

bool isValidJwtConfiguration(
    const JwtConfig& config,
    bool require_verification_key
) {
    if (config.clock_skew.count() < 0 ||
        config.clock_skew > std::chrono::hours(1) ||
        config.max_token_bytes < 128 ||
        config.max_token_bytes > 65'536 ||
        config.revocation_capacity > MAX_JWT_REVOCATION_ENTRIES ||
        (!config.keys.empty() && !config.secret.empty()) ||
        config.keys.size() > MAX_JWT_KEYS) {
        return false;
    }

    if (!config.secret.empty() &&
        (config.secret.size() < 32 || config.secret.size() > 4096)) {
        return false;
    }
    if (config.keys.empty()) {
        if (require_verification_key && config.secret.empty()) {
            return false;
        }
    } else {
        std::unordered_set<std::string> kids;
        for (const JwtVerificationKey& key : config.keys) {
            if (!validKid(key.kid) || key.secret.size() < 32 ||
                key.secret.size() > 4096 ||
                !kids.insert(key.kid).second) {
                return false;
            }
        }
    }

    if (config.revocation_capacity == 0 &&
        !config.revoked_tokens.empty()) {
        return false;
    }
    if (config.revoked_tokens.size() > config.revocation_capacity) {
        return false;
    }
    std::unordered_set<std::string> revoked_ids;
    for (const RevokedJwt& token : config.revoked_tokens) {
        if (!isValidJwtId(token.jti) ||
            !std::isfinite(token.expires_at_unix_seconds) ||
            token.expires_at_unix_seconds <= 0 ||
            !revoked_ids.insert(token.jti).second) {
            return false;
        }
    }
    return true;
}

JwtRevocationStore::JwtRevocationStore(std::size_t capacity)
    : capacity_(std::min(capacity, MAX_JWT_REVOCATION_ENTRIES)) {}

bool JwtRevocationStore::LaterExpiry::operator()(
    const ExpiryEntry& left,
    const ExpiryEntry& right
) const {
    return left.timestamp > right.timestamp;
}

JwtRevocationStatus JwtRevocationStore::revoke(
    std::string_view jti,
    long double expires_at_unix_seconds,
    long double now_unix_seconds
) {
    if (!isValidJwtId(jti) || !std::isfinite(expires_at_unix_seconds) ||
        !std::isfinite(now_unix_seconds)) {
        return JwtRevocationStatus::InvalidIdentifier;
    }
    if (expires_at_unix_seconds <= now_unix_seconds) {
        return JwtRevocationStatus::Expired;
    }

    expire(now_unix_seconds);
    const std::string identifier(jti);
    if (entries_.contains(identifier)) {
        return JwtRevocationStatus::AlreadyRevoked;
    }
    if (capacity_ == 0 || entries_.size() >= capacity_) {
        return JwtRevocationStatus::CapacityReached;
    }

    entries_.emplace(identifier, expires_at_unix_seconds);
    expirations_.push({expires_at_unix_seconds, identifier});
    return JwtRevocationStatus::Added;
}

bool JwtRevocationStore::isRevoked(
    std::string_view jti,
    long double now_unix_seconds
) {
    expire(now_unix_seconds);
    return entries_.contains(std::string(jti));
}

void JwtRevocationStore::expire(long double now_unix_seconds) {
    while (!expirations_.empty() &&
           expirations_.top().timestamp <= now_unix_seconds) {
        const ExpiryEntry& entry = expirations_.top();
        const auto found = entries_.find(entry.jti);
        if (found != entries_.end() &&
            found->second == entry.timestamp) {
            entries_.erase(found);
        }
        expirations_.pop();
    }
}

std::size_t JwtRevocationStore::size() const {
    return entries_.size();
}

JwtVerification verifyJwt(
    std::string_view token,
    const JwtConfig& config,
    std::chrono::system_clock::time_point now
) {
    JwtVerification failure;
    if (!isValidJwtConfiguration(config, true) ||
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
        header_json.size() > MAX_JWT_HEADER_JSON_BYTES ||
        !decodeBase64Url(encoded_signature, signature) ||
        signature.size() != 32) {
        return failure;
    }

    Json header;
    if (!parseJsonObject(header_json, header) || header.empty() ||
        header.size() > 3) {
        return failure;
    }
    const auto algorithm = header.find("alg");
    if (algorithm == header.end() || !algorithm->is_string() ||
        algorithm->get_ref<const std::string&>() != "HS256") {
        return failure;
    }
    const auto type = header.find("typ");
    if (type != header.end() &&
        (!type->is_string() ||
         type->get_ref<const std::string&>() != "JWT")) {
        return failure;
    }

    std::string requested_kid;
    const auto kid = header.find("kid");
    if (kid != header.end()) {
        if (!kid->is_string()) {
            return failure;
        }
        requested_kid = kid->get<std::string>();
        if (!validKid(requested_kid)) {
            return failure;
        }
    }
    for (auto item = header.begin(); item != header.end(); ++item) {
        if (item.key() != "alg" && item.key() != "typ" &&
            item.key() != "kid") {
            return failure;
        }
    }

    const std::size_t key_count =
        config.keys.empty() ? 1 : config.keys.size();
    if (key_count > 1 && requested_kid.empty()) {
        return failure;
    }
    const std::string* secret = nullptr;
    if (config.keys.empty()) {
        if (!requested_kid.empty()) {
            return failure;
        }
        secret = &config.secret;
    } else if (requested_kid.empty()) {
        secret = &config.keys.front().secret;
    } else {
        const auto selected = std::find_if(
            config.keys.begin(),
            config.keys.end(),
            [&requested_kid](const JwtVerificationKey& key) {
                return key.kid == requested_kid;
            }
        );
        if (selected == config.keys.end()) {
            return failure;
        }
        secret = &selected->secret;
    }

    std::array<unsigned char, EVP_MAX_MD_SIZE> expected_signature{};
    unsigned int expected_length = 0;
    const std::string_view signing_input = token.substr(0, second_dot);
    if (HMAC(
            EVP_sha256(),
            secret->data(),
            static_cast<int>(secret->size()),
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
    if (!decodeBase64Url(encoded_claims, claims_json) ||
        claims_json.size() > MAX_JWT_CLAIMS_JSON_BYTES) {
        return failure;
    }
    Json claims;
    if (!parseJsonObject(claims_json, claims)) {
        return failure;
    }

    const auto issuer = claims.find("iss");
    if (!config.issuer.empty()) {
        if (issuer == claims.end() || !issuer->is_string() ||
            issuer->get_ref<const std::string&>() != config.issuer) {
            return failure;
        }
    } else if (issuer != claims.end() && !issuer->is_string()) {
        return failure;
    }

    const auto audience = claims.find("aud");
    if (!config.audience.empty() &&
        (audience == claims.end() ||
         !hasExpectedAudience(*audience, config.audience))) {
        return failure;
    }
    if (audience != claims.end() && !validAudience(*audience)) {
        return failure;
    }

    long double expiration = 0;
    long double not_before = 0;
    long double issued_at = 0;
    if (!readNumericDate(claims, "exp", expiration, true) ||
        !readNumericDate(claims, "nbf", not_before, false) ||
        !readNumericDate(claims, "iat", issued_at, true)) {
        return failure;
    }

    const long double current_seconds =
        std::chrono::duration<long double>(now.time_since_epoch()).count();
    const long double skew =
        static_cast<long double>(config.clock_skew.count());
    if (current_seconds - skew >= expiration ||
        issued_at > current_seconds + skew ||
        expiration <= issued_at ||
        (claims.contains("nbf") &&
         (current_seconds + skew < not_before ||
          not_before > expiration))) {
        return failure;
    }

    std::string jti;
    const auto token_id = claims.find("jti");
    if (token_id != claims.end()) {
        if (!token_id->is_string()) {
            return failure;
        }
        jti = token_id->get<std::string>();
        if (!isValidJwtId(jti)) {
            return failure;
        }
    }
    if (config.revocation_capacity > 0 && jti.empty()) {
        return failure;
    }

    JwtVerification verified;
    if (!parseRoles(claims, verified.roles)) {
        return failure;
    }
    verified.valid = true;
    verified.jti = std::move(jti);
    verified.expiration_unix_seconds = expiration;
    verified.revocation_expiration_unix_seconds = expiration + skew;
    return verified;
}

}  // namespace cloudshield::security
