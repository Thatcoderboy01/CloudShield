#include "security/authentication.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <stdexcept>
#include <string_view>
#include <unordered_set>

#include <openssl/crypto.h>
#include <openssl/evp.h>

namespace cloudshield::security {
namespace {

bool validRoutePrefix(std::string_view prefix) {
    if (prefix.empty() || prefix.front() != '/') {
        return false;
    }

    for (unsigned char character : prefix) {
        if (character <= 32 || character == 127 ||
            character == '?' || character == '#') {
            return false;
        }
    }

    return true;
}

bool validRole(std::string_view role) {
    return role == "admin" || role == "developer" || role == "viewer";
}

bool validMethod(std::string_view method) {
    return !method.empty() && method.size() <= 16 &&
        std::all_of(method.begin(), method.end(), [](unsigned char character) {
            return character >= 'A' && character <= 'Z';
        });
}

bool matchesRoute(std::string_view target, std::string_view prefix) {
    const std::size_t suffix = target.find_first_of("?#");
    const std::string_view path = target.substr(0, suffix);
    if (!path.starts_with(prefix)) {
        return false;
    }

    if (prefix.ends_with('/')) {
        return true;
    }

    return path.size() == prefix.size() || path[prefix.size()] == '/';
}

bool secureEqual(std::string_view candidate, std::string_view expected) {
    std::array<unsigned char, EVP_MAX_MD_SIZE> candidate_digest{};
    std::array<unsigned char, EVP_MAX_MD_SIZE> expected_digest{};
    unsigned int candidate_length = 0;
    unsigned int expected_length = 0;

    if (EVP_Digest(
            candidate.data(),
            candidate.size(),
            candidate_digest.data(),
            &candidate_length,
            EVP_sha256(),
            nullptr
        ) != 1 ||
        EVP_Digest(
            expected.data(),
            expected.size(),
            expected_digest.data(),
            &expected_length,
            EVP_sha256(),
            nullptr
        ) != 1) {
        return false;
    }

    return candidate_length == expected_length &&
        CRYPTO_memcmp(
            candidate_digest.data(),
            expected_digest.data(),
            candidate_length
        ) == 0;
}

bool hasMalformedAuthenticationHeader(
    const cloudshield::http::HttpRequest& request
) {
    for (const std::string_view name : {"x-api-key", "authorization"}) {
        if (request.duplicate_headers.contains(std::string(name))) {
            return true;
        }
    }
    return false;
}

bool isWellFormedApiKey(std::string_view value) {
    if (value.empty()) {
        return false;
    }
    for (unsigned char character : value) {
        if (std::isspace(character) || character < 33 || character == 127) {
            return false;
        }
    }
    return true;
}

bool parseBearerToken(
    std::string_view value,
    std::string_view& token
) {
    const std::size_t separator = value.find(' ');
    if (separator == std::string_view::npos ||
        value.find(' ', separator + 1) != std::string_view::npos ||
        separator == 0 || separator + 1 >= value.size()) {
        return false;
    }

    std::string scheme(value.substr(0, separator));
    std::transform(
        scheme.begin(),
        scheme.end(),
        scheme.begin(),
        [](unsigned char character) {
            return static_cast<char>(std::tolower(character));
        }
    );
    if (scheme != "bearer") {
        return false;
    }
    token = value.substr(separator + 1);
    return true;
}

bool isProtectedRoute(
    std::string_view target,
    const AuthenticationConfig& config
) {
    for (const RouteRoleRequirement& requirement : config.route_roles) {
        if (matchesRoute(target, requirement.path_prefix)) {
            return true;
        }
    }
    for (const MethodRouteRoleRequirement& requirement :
         config.method_route_roles) {
        if (matchesRoute(target, requirement.path_prefix)) {
            return true;
        }
    }

    bool matches_public_route = matchesRoute(target, "/health");
    std::size_t public_prefix_length =
        matches_public_route ? std::string_view("/health").size() : 0;
    std::size_t protected_prefix_length = 0;
    for (const std::string& prefix : config.protected_routes) {
        if (matchesRoute(target, prefix) &&
            prefix.size() > protected_prefix_length) {
            protected_prefix_length = prefix.size();
        }
    }
    for (const std::string& prefix : config.public_routes) {
        if (matchesRoute(target, prefix) &&
            prefix.size() > public_prefix_length) {
            matches_public_route = true;
            public_prefix_length = prefix.size();
        }
    }
    return protected_prefix_length > 0 &&
        (!matches_public_route ||
         protected_prefix_length >= public_prefix_length);
}

const RouteRoleRequirement* requiredPathRole(
    std::string_view target,
    const AuthenticationConfig& config
) {
    const RouteRoleRequirement* selected = nullptr;
    for (const RouteRoleRequirement& requirement : config.route_roles) {
        if (matchesRoute(target, requirement.path_prefix) &&
            (selected == nullptr ||
             requirement.path_prefix.size() >
                 selected->path_prefix.size())) {
            selected = &requirement;
        }
    }
    return selected;
}

const MethodRouteRoleRequirement* requiredMethodPath(
    std::string_view target,
    const AuthenticationConfig& config
) {
    const MethodRouteRoleRequirement* selected = nullptr;
    for (const MethodRouteRoleRequirement& requirement :
         config.method_route_roles) {
        if (matchesRoute(target, requirement.path_prefix) &&
            (selected == nullptr ||
             requirement.path_prefix.size() >
                 selected->path_prefix.size())) {
            selected = &requirement;
        }
    }
    return selected;
}

AccessDecision checkRole(
    const cloudshield::http::HttpRequest& request,
    const AuthenticationConfig& config,
    std::vector<std::string> roles
) {
    const RouteRoleRequirement* path_rule =
        requiredPathRole(request.target, config);
    const MethodRouteRoleRequirement* method_path =
        requiredMethodPath(request.target, config);

    if (method_path != nullptr &&
        (path_rule == nullptr ||
         method_path->path_prefix.size() >= path_rule->path_prefix.size())) {
        const auto method_rule = std::find_if(
            config.method_route_roles.begin(),
            config.method_route_roles.end(),
            [&request, method_path](const MethodRouteRoleRequirement& rule) {
                return rule.path_prefix == method_path->path_prefix &&
                    rule.method == request.method;
            }
        );
        if (method_rule == config.method_route_roles.end()) {
            return {AccessStatus::Forbidden, "method not authorized"};
        }
        const bool has_allowed_role = std::any_of(
            roles.begin(),
            roles.end(),
            [&method_rule](const std::string& role) {
                return std::find(
                    method_rule->roles.begin(),
                    method_rule->roles.end(),
                    role
                ) != method_rule->roles.end();
            }
        );
        if (!has_allowed_role) {
            return {AccessStatus::Forbidden, "required role missing"};
        }
    } else if (path_rule != nullptr &&
               std::find(roles.begin(), roles.end(), path_rule->role) ==
                   roles.end()) {
        return {AccessStatus::Forbidden, "required role missing"};
    }
    return {AccessStatus::Allowed, {}, std::move(roles)};
}

}  // namespace

AuthenticationMode parseAuthenticationMode(std::string_view mode) {
    if (mode == "off") {
        return AuthenticationMode::Disabled;
    }
    if (mode == "api-key") {
        return AuthenticationMode::ApiKey;
    }
    if (mode == "jwt") {
        return AuthenticationMode::Jwt;
    }
    if (mode == "either") {
        return AuthenticationMode::ApiKeyOrJwt;
    }
    throw std::invalid_argument(
        "Authentication mode must be off, api-key, jwt, or either"
    );
}

bool isValidAuthenticationConfig(const AuthenticationConfig& config) {
    const bool requires_api_key =
        config.mode == AuthenticationMode::ApiKey;
    const bool requires_jwt =
        config.mode == AuthenticationMode::Jwt;
    if (requires_api_key && config.api_keys.empty()) {
        return false;
    }
    if (config.mode == AuthenticationMode::ApiKeyOrJwt &&
        config.api_keys.empty() &&
        !isValidJwtConfiguration(config.jwt, true)) {
        return false;
    }
    if (config.mode == AuthenticationMode::Disabled &&
        (!config.route_roles.empty() ||
         !config.method_route_roles.empty())) {
        return false;
    }
    if (!isValidJwtConfiguration(
            config.jwt,
            requires_jwt ||
                (config.mode == AuthenticationMode::ApiKeyOrJwt &&
                 config.api_keys.empty()))) {
        return false;
    }

    std::unordered_set<std::string> keys;
    for (const ApiKeyCredential& credential : config.api_keys) {
        if (credential.value.size() < 32 ||
            credential.value.size() > 4096 ||
            !isWellFormedApiKey(credential.value) ||
            !keys.insert(credential.value).second) {
            return false;
        }
        std::unordered_set<std::string> roles;
        for (const std::string& role : credential.roles) {
            if (!validRole(role) || !roles.insert(role).second) {
                return false;
            }
        }
    }

    for (const std::string& prefix : config.protected_routes) {
        if (!validRoutePrefix(prefix)) {
            return false;
        }
    }
    for (const std::string& prefix : config.public_routes) {
        if (!validRoutePrefix(prefix)) {
            return false;
        }
    }
    for (const std::string& public_prefix : config.public_routes) {
        if (public_prefix != "/health" &&
            std::find(
                config.protected_routes.begin(),
                config.protected_routes.end(),
                public_prefix
            ) != config.protected_routes.end()) {
            return false;
        }
    }
    std::unordered_set<std::string> role_paths;
    for (const RouteRoleRequirement& requirement : config.route_roles) {
        if (!validRoutePrefix(requirement.path_prefix) ||
            !validRole(requirement.role) ||
            !role_paths.insert(requirement.path_prefix).second) {
            return false;
        }
    }

    std::unordered_set<std::string> method_paths;
    for (const MethodRouteRoleRequirement& requirement :
         config.method_route_roles) {
        const std::string identity =
            requirement.method + '\n' + requirement.path_prefix;
        if (!validMethod(requirement.method) ||
            !validRoutePrefix(requirement.path_prefix) ||
            requirement.roles.empty() ||
            !method_paths.insert(identity).second) {
            return false;
        }
        std::unordered_set<std::string> roles;
        for (const std::string& role : requirement.roles) {
            if (!validRole(role) || !roles.insert(role).second) {
                return false;
            }
        }
    }
    return true;
}

AccessDecision authorizeRequest(
    const cloudshield::http::HttpRequest& request,
    const AuthenticationConfig& config,
    JwtRevocationStore* revocations,
    bool force_protected
) {
    if (config.mode != AuthenticationMode::Disabled &&
        hasMalformedAuthenticationHeader(request)) {
        return {AccessStatus::Unauthorized, "invalid authentication header"};
    }
    if (config.mode == AuthenticationMode::Disabled) {
        return force_protected
            ? AccessDecision{
                  AccessStatus::Unauthorized,
                  "credentials required"
              }
            : AccessDecision{};
    }

    const auto api_key = request.headers.find("x-api-key");
    const auto authorization = request.headers.find("authorization");

    if (api_key != request.headers.end() &&
        authorization != request.headers.end()) {
        return {
            AccessStatus::Unauthorized,
            "multiple authentication methods supplied"
        };
    }

    std::string_view bearer_token;
    if (config.mode != AuthenticationMode::Disabled) {
        if (api_key != request.headers.end() &&
            (config.mode == AuthenticationMode::Jwt ||
             !isWellFormedApiKey(api_key->second))) {
            return {
                AccessStatus::Unauthorized,
                "invalid authentication header"
            };
        }
        if (authorization != request.headers.end() &&
            (config.mode == AuthenticationMode::ApiKey ||
             !parseBearerToken(authorization->second, bearer_token))) {
            return {
                AccessStatus::Unauthorized,
                "malformed bearer credentials"
            };
        }
    }

    if (!force_protected && !isProtectedRoute(request.target, config)) {
        return {};
    }

    if (api_key == request.headers.end() &&
        authorization == request.headers.end()) {
        return {AccessStatus::Unauthorized, "credentials required"};
    }

    if (api_key != request.headers.end()) {
        bool matched = false;
        std::vector<std::string> roles;
        for (const ApiKeyCredential& credential : config.api_keys) {
            const bool key_matches =
                secureEqual(api_key->second, credential.value);
            if (key_matches) {
                matched = true;
                roles = credential.roles;
            }
        }
        if (!matched) {
            return {AccessStatus::Unauthorized, "invalid credentials"};
        }
        return checkRole(request, config, std::move(roles));
    }

    const JwtVerification verified =
        verifyJwt(bearer_token, config.jwt);
    if (!verified.valid) {
        return {AccessStatus::Unauthorized, "invalid bearer token"};
    }

    if (config.jwt.revocation_capacity > 0) {
        if (revocations == nullptr) {
            return {AccessStatus::Unauthorized, "revocation unavailable"};
        }
        const long double now_seconds =
            std::chrono::duration<long double>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count();
        if (revocations->isRevoked(verified.jti, now_seconds)) {
            return {AccessStatus::Unauthorized, "revoked bearer token"};
        }
    }

    return checkRole(request, config, verified.roles);
}

}  // namespace cloudshield::security
