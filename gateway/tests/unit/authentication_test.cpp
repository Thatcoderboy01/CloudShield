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
        AuthenticationConfig invalid = config;
        invalid.api_keys[0].value.clear();
        assert(!cloudshield::security::isValidAuthenticationConfig(invalid));
        invalid = config;
        invalid.api_keys[0].value = std::string(4097, 'x');
        assert(!cloudshield::security::isValidAuthenticationConfig(invalid));
        invalid = config;
        invalid.api_keys[0].roles = {"root"};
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
               AccessStatus::Unauthorized);
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        assert(authorizeRequest(request, role_config).status ==
               AccessStatus::Allowed);

        role_config.public_routes = {"/status"};
        role_config.protected_routes = {"/"};
        assert(authorizeRequest(requestFor("/health"), role_config).status ==
               AccessStatus::Allowed);
    }

    {
        AuthenticationConfig method_config = config;
        method_config.method_route_roles = {
            {"GET", "/api/users", {"viewer", "developer", "admin"}},
            {"POST", "/api/users", {"developer", "admin"}},
            {"PUT", "/api/users", {"developer", "admin"}},
            {"PATCH", "/api/users", {"developer", "admin"}},
            {"DELETE", "/api/users", {"admin"}}
        };
        method_config.api_keys[0].roles = {"viewer"};

        auto request = requestFor("/api/users");
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        assert(authorizeRequest(request, method_config).status ==
               AccessStatus::Allowed);

        for (const std::string method : {"POST", "PUT", "PATCH", "DELETE"}) {
            request.method = method;
            assert(authorizeRequest(request, method_config).status ==
                   AccessStatus::Forbidden);
        }
        request.method = "OPTIONS";
        assert(authorizeRequest(request, method_config).status ==
               AccessStatus::Forbidden);

        method_config.api_keys[0].roles = {"admin"};
        for (const std::string method :
             {"GET", "POST", "PUT", "PATCH", "DELETE"}) {
            request.method = method;
            assert(authorizeRequest(request, method_config).status ==
                   AccessStatus::Allowed);
        }

        method_config.route_roles.push_back({"/api/users/admin", "admin"});
        method_config.api_keys[0].roles = {"viewer"};
        request.method = "GET";
        request.target = "/api/users/admin/42";
        assert(authorizeRequest(request, method_config).status ==
               AccessStatus::Forbidden);
        method_config.api_keys[0].roles = {"admin"};
        assert(authorizeRequest(request, method_config).status ==
               AccessStatus::Allowed);

        method_config.route_roles.push_back({"/api/users", "admin"});
        method_config.method_route_roles.push_back(
            {"GET", "/api/users", {"viewer"}}
        );
        method_config.api_keys[0].roles = {"viewer"};
        request.target = "/api/users";
        assert(!cloudshield::security::isValidAuthenticationConfig(
            method_config
        ));
    }

    {
        AuthenticationConfig method_config = config;
        method_config.method_route_roles = {
            {"GET", "/api/users", {"viewer", "developer"}},
            {"POST", "/api/users", {"developer"}}
        };
        method_config.route_roles.push_back({"/api/users", "admin"});
        assert(cloudshield::security::isValidAuthenticationConfig(
            method_config
        ));

        auto request = requestFor("/api/users");
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        method_config.api_keys[0].roles = {"viewer"};
        assert(authorizeRequest(request, method_config).status ==
               AccessStatus::Allowed);

        method_config.public_routes.push_back("/api/users");
        request.headers.clear();
        assert(authorizeRequest(request, method_config).status ==
               AccessStatus::Unauthorized);
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        assert(authorizeRequest(request, method_config).status ==
               AccessStatus::Allowed);

        method_config.method_route_roles[0].roles = {"root"};
        assert(!cloudshield::security::isValidAuthenticationConfig(
            method_config
        ));
    }

    {
        AuthenticationConfig policy = config;
        policy.protected_routes = {"/"};
        policy.public_routes = {"/api/"};
        policy.route_roles = {{"/api/secure", "admin"}};
        policy.method_route_roles = {
            {"GET", "/api/secure", {"admin"}},
            {"DELETE", "/api/users", {"admin"}}
        };
        policy.api_keys[0].roles = {"viewer"};
        assert(cloudshield::security::isValidAuthenticationConfig(policy));

        assert(authorizeRequest(requestFor("/api/open"), policy).status ==
               AccessStatus::Allowed);
        assert(authorizeRequest(requestFor("/health"), policy).status ==
               AccessStatus::Allowed);

        auto request = requestFor("/api/secure");
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Unauthorized);
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Forbidden);
        policy.api_keys[0].roles = {"admin"};
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Allowed);

        request = requestFor("/api/users");
        request.method = "DELETE";
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Unauthorized);
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        policy.api_keys[0].roles = {"viewer"};
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Forbidden);
        policy.api_keys[0].roles = {"admin"};
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Allowed);

        request.method = "PUT";
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Forbidden);
        request.method = "GET";
        policy.api_keys[0].roles = {"viewer"};
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Forbidden);

        request.target = "/api/other";
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Allowed);

        policy.method_route_roles.push_back({"GET", "/health", {"admin"}});
        auto health = requestFor("/health");
        assert(authorizeRequest(health, policy).status ==
               AccessStatus::Unauthorized);
        health.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        assert(authorizeRequest(health, policy).status ==
               AccessStatus::Forbidden);
        policy.api_keys[0].roles = {"admin"};
        assert(authorizeRequest(health, policy).status ==
               AccessStatus::Allowed);
    }

    {
        AuthenticationConfig policy = config;
        policy.protected_routes = {"/api/"};
        policy.public_routes = {"/api/open"};
        assert(cloudshield::security::isValidAuthenticationConfig(policy));
        assert(authorizeRequest(requestFor("/api/open"), policy).status ==
               AccessStatus::Allowed);
        assert(authorizeRequest(requestFor("/api/private"), policy).status ==
               AccessStatus::Unauthorized);

        policy.public_routes = {"/api/private"};
        policy.protected_routes = {"/api/private"};
        assert(!cloudshield::security::isValidAuthenticationConfig(policy));

        policy.public_routes = {"/health"};
        policy.protected_routes = {"/health"};
        assert(cloudshield::security::isValidAuthenticationConfig(policy));
        assert(authorizeRequest(requestFor("/health"), policy).status ==
               AccessStatus::Unauthorized);
    }

    {
        AuthenticationConfig policy = config;
        policy.method_route_roles = {
            {"GET", "/api", {"viewer", "admin"}},
            {"GET", "/api/users", {"admin"}},
            {"DELETE", "/api/users", {"admin"}}
        };
        auto request = requestFor("/api/users/42");
        request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        policy.api_keys[0].roles = {"viewer"};
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Forbidden);
        policy.api_keys[0].roles = {"admin"};
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Allowed);

        request.target = "/api/other";
        policy.api_keys[0].roles = {"viewer"};
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Allowed);

        request.target = "/api/users/42";
        request.method = "PATCH";
        policy.api_keys[0].roles = {"admin"};
        assert(authorizeRequest(request, policy).status ==
               AccessStatus::Forbidden);
    }

    {
        auto metrics_request = requestFor("/metrics");
        assert(authorizeRequest(metrics_request, config, nullptr, true).status ==
               AccessStatus::Unauthorized);
        metrics_request.headers["x-api-key"] =
            "0123456789abcdef0123456789abcdef";
        assert(authorizeRequest(metrics_request, config, nullptr, true).status ==
               AccessStatus::Allowed);

        AuthenticationConfig disabled;
        assert(authorizeRequest(
                   requestFor("/metrics"),
                   disabled,
                   nullptr,
                   true
               ).status == AccessStatus::Unauthorized);
    }

    std::cout << "API key authentication tests passed.\n";
    return 0;
}
