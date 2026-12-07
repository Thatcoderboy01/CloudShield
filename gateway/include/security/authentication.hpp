#pragma once

#include "http/http_request.hpp"
#include "security/jwt.hpp"

#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace cloudshield::security {

enum class AuthenticationMode {
    Disabled,
    ApiKey,
    Jwt,
    ApiKeyOrJwt
};

struct ApiKeyCredential {
    std::string value;
    std::vector<std::string> roles;
};

struct RouteRoleRequirement {
    std::string path_prefix;
    std::string role;
};

struct MethodRouteRoleRequirement {
    std::string method;
    std::string path_prefix;
    std::vector<std::string> roles;
};

struct AuthenticationConfig {
    AuthenticationMode mode = AuthenticationMode::Disabled;
    std::vector<ApiKeyCredential> api_keys;
    JwtConfig jwt;
    std::vector<std::string> protected_routes{"/api/"};
    std::vector<std::string> public_routes{"/health"};
    std::vector<RouteRoleRequirement> route_roles;
    std::vector<MethodRouteRoleRequirement> method_route_roles;
};

enum class AccessStatus {
    Allowed,
    Unauthorized,
    Forbidden
};

struct AccessDecision {
    AccessStatus status = AccessStatus::Allowed;
    std::string reason;
    std::vector<std::string> roles;

    AccessDecision() = default;
    AccessDecision(
        AccessStatus access_status,
        std::string access_reason,
        std::vector<std::string> assigned_roles = {}
    )
        : status(access_status),
          reason(std::move(access_reason)),
          roles(std::move(assigned_roles)) {}
};

AuthenticationMode parseAuthenticationMode(std::string_view mode);
bool isValidAuthenticationConfig(const AuthenticationConfig& config);
AccessDecision authorizeRequest(
    const cloudshield::http::HttpRequest& request,
    const AuthenticationConfig& config,
    JwtRevocationStore* revocations = nullptr,
    bool force_protected = false
);

}  // namespace cloudshield::security
