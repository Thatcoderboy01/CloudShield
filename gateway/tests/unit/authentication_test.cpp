#include "security/authentication.hpp"

#include <cassert>
#include <iostream>

namespace {

cloudshield::http::HttpRequest requestFor(std::string target) {
    cloudshield::http::HttpRequest request;
    request.method = "GET";
    request.target = std::move(target);
    request.version = "HTTP/1.1";
    return request;
}

}  // namespace

int main() {
    using cloudshield::security::AccessStatus;
    using cloudshield::security::AuthenticationConfig;
    using cloudshield::security::AuthenticationMode;
    using cloudshield::security::authorizeRequest;

    AuthenticationConfig config;
    config.mode = AuthenticationMode::ApiKey;
    config.api_keys.push_back({
        "0123456789abcdef0123456789abcdef",
        {}
    });
    assert(cloudshield::security::isValidAuthenticationConfig(config));

    {
        const auto result = authorizeRequest(requestFor("/health"), config);
        assert(result.status == AccessStatus::Allowed);
    }
    {
        auto request = requestFor("/health");
        request.headers["authorization"] = "Bearer";
        assert(authorizeRequest(request, config).status ==
               AccessStatus::Unauthorized);
    }

    {
        const auto result = authorizeRequest(requestFor("/api/data"), config);
        assert(result.status == AccessStatus::Unauthorized);
    }

    {
        auto request = requestFor("/api/data");
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        const auto result = authorizeRequest(request, config);
        assert(result.status == AccessStatus::Allowed);
    }

    {
        auto request = requestFor("/api/data");
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdeg";
        const auto result = authorizeRequest(request, config);
        assert(result.status == AccessStatus::Unauthorized);
    }

    {
        auto request = requestFor("/api/data");
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        request.duplicate_headers.insert("x-api-key");
        const auto result = authorizeRequest(request, config);
        assert(result.status == AccessStatus::Unauthorized);
    }

    {
        auto request = requestFor("/api/data");
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        request.headers["authorization"] = "Bearer something";
        const auto result = authorizeRequest(request, config);
        assert(result.status == AccessStatus::Unauthorized);
    }

    {
        AuthenticationConfig invalid;
        invalid.mode = AuthenticationMode::ApiKey;
        invalid.api_keys.push_back({"weak", {}});
        assert(!cloudshield::security::isValidAuthenticationConfig(invalid));
    }

    {
        AuthenticationConfig role_config = config;
        role_config.route_roles.push_back({"/api/admin", "admin"});
        role_config.api_keys[0].roles = {"viewer"};
        auto request = requestFor("/api/admin/users");
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        assert(authorizeRequest(request, role_config).status ==
               AccessStatus::Forbidden);

        role_config.api_keys[0].roles = {"admin"};
        assert(cloudshield::security::isValidAuthenticationConfig(role_config));
        assert(authorizeRequest(request, role_config).status ==
               AccessStatus::Allowed);

        role_config.public_routes.push_back("/api/admin");
        request.headers.clear();
        assert(authorizeRequest(request, role_config).status ==
               AccessStatus::Allowed);

        role_config.public_routes = {"/status"};
        role_config.protected_routes = {"/"};
        assert(authorizeRequest(requestFor("/health"), role_config).status ==
               AccessStatus::Allowed);
    }

    std::cout << "API key authentication tests passed.\n";
    return 0;
}
