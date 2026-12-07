#include "network/tcp_server.hpp"

#include "observability/logger.hpp"

#include <charconv>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <string>
#include <string_view>
#include <stdexcept>
#include <utility>
#include <vector>

namespace {

bool parsePort(std::string_view value, std::uint16_t& port) {
    unsigned int parsed = 0;
    const auto result = std::from_chars(
        value.data(),
        value.data() + value.size(),
        parsed
    );

    if (result.ec != std::errc{} ||
        result.ptr != value.data() + value.size() ||
        parsed > 65535) {
        return false;
    }

    port = static_cast<std::uint16_t>(parsed);
    return true;
}

bool parseBufferSize(std::string_view value, int& size) {
    unsigned int parsed = 0;
    const auto result = std::from_chars(
        value.data(),
        value.data() + value.size(),
        parsed
    );

    if (result.ec != std::errc{} ||
        result.ptr != value.data() + value.size() ||
        parsed > static_cast<unsigned int>(std::numeric_limits<int>::max())) {
        return false;
    }

    size = static_cast<int>(parsed);
    return true;
}

bool parseSize(std::string_view value, std::size_t& size) {
    unsigned long long parsed = 0;
    const auto result = std::from_chars(
        value.data(),
        value.data() + value.size(),
        parsed
    );

    if (result.ec != std::errc{} ||
        result.ptr != value.data() + value.size() ||
        parsed > std::numeric_limits<std::size_t>::max()) {
        return false;
    }

    size = static_cast<std::size_t>(parsed);
    return true;
}

bool parseMilliseconds(
    std::string_view value,
    std::chrono::milliseconds& duration
) {
    std::size_t parsed = 0;
    if (!parseSize(value, parsed) ||
        parsed > static_cast<std::size_t>(
                     std::numeric_limits<std::chrono::milliseconds::rep>::max()
                 )) {
        return false;
    }

    duration = std::chrono::milliseconds(parsed);
    return true;
}

bool parseRate(std::string_view value, double& rate) {
    std::string owned(value);
    char* end = nullptr;
    const double parsed = std::strtod(owned.c_str(), &end);
    if (end != owned.c_str() + owned.size() ||
        !std::isfinite(parsed) || parsed < 0.0) {
        return false;
    }
    rate = parsed;
    return true;
}

std::vector<std::string> parseAddressList(std::string_view value) {
    std::vector<std::string> addresses;
    std::size_t position = 0;
    while (position <= value.size()) {
        const std::size_t separator = value.find(',', position);
        const std::size_t end =
            separator == std::string_view::npos ? value.size() : separator;
        if (end == position) {
            addresses.emplace_back();
        } else {
            addresses.emplace_back(value.substr(position, end - position));
        }
        if (separator == std::string_view::npos) {
            break;
        }
        position = separator + 1;
    }
    return addresses;
}

bool parseRouteRoles(
    std::string_view value,
    std::vector<cloudshield::security::RouteRoleRequirement>& roles
) {
    std::size_t position = 0;
    while (position <= value.size()) {
        const std::size_t separator = value.find(',', position);
        const std::size_t end =
            separator == std::string_view::npos ? value.size() : separator;
        const std::string_view entry = value.substr(position, end - position);
        const std::size_t equals = entry.find('=');
        if (equals == std::string_view::npos || equals == 0 ||
            equals + 1 == entry.size() ||
            entry.find('=', equals + 1) != std::string_view::npos) {
            return false;
        }
        roles.push_back({
            std::string(entry.substr(0, equals)),
            std::string(entry.substr(equals + 1))
        });
        if (separator == std::string_view::npos) {
            break;
        }
        position = separator + 1;
    }
    return !roles.empty();
}

bool parseRoleList(
    std::string_view value,
    std::vector<std::string>& roles
) {
    std::size_t position = 0;
    while (position <= value.size()) {
        const std::size_t separator = value.find('|', position);
        const std::size_t end =
            separator == std::string_view::npos ? value.size() : separator;
        if (end == position) {
            return false;
        }
        roles.emplace_back(value.substr(position, end - position));
        if (separator == std::string_view::npos) {
            break;
        }
        position = separator + 1;
    }
    return !roles.empty();
}

bool parseMethodRouteRoles(
    std::string_view value,
    std::vector<cloudshield::security::MethodRouteRoleRequirement>& roles
) {
    std::size_t position = 0;
    while (position <= value.size()) {
        const std::size_t separator = value.find(',', position);
        const std::size_t end =
            separator == std::string_view::npos ? value.size() : separator;
        const std::string_view entry = value.substr(position, end - position);
        const std::size_t colon = entry.find(':');
        const std::size_t equals = entry.find('=');
        if (colon == std::string_view::npos || colon == 0 ||
            equals == std::string_view::npos || equals <= colon + 1 ||
            equals + 1 == entry.size() ||
            entry.find('=', equals + 1) != std::string_view::npos) {
            return false;
        }

        cloudshield::security::MethodRouteRoleRequirement requirement;
        requirement.method = entry.substr(0, colon);
        requirement.path_prefix =
            entry.substr(colon + 1, equals - colon - 1);
        if (!parseRoleList(entry.substr(equals + 1), requirement.roles)) {
            return false;
        }
        roles.push_back(std::move(requirement));
        if (separator == std::string_view::npos) {
            break;
        }
        position = separator + 1;
    }
    return !roles.empty();
}

bool parseJwtKeys(
    std::string_view value,
    std::vector<cloudshield::security::JwtVerificationKey>& keys
) {
    std::size_t position = 0;
    while (position <= value.size()) {
        const std::size_t separator = value.find(',', position);
        const std::size_t end =
            separator == std::string_view::npos ? value.size() : separator;
        const std::string_view entry = value.substr(position, end - position);
        const std::size_t equals = entry.find('=');
        if (equals == std::string_view::npos || equals == 0 ||
            equals + 1 == entry.size()) {
            return false;
        }
        keys.push_back({
            std::string(entry.substr(0, equals)),
            std::string(entry.substr(equals + 1))
        });
        if (separator == std::string_view::npos) {
            break;
        }
        position = separator + 1;
    }
    return !keys.empty();
}

bool parseRevokedJwtEntries(
    std::string_view value,
    std::vector<cloudshield::security::RevokedJwt>& entries
) {
    std::size_t position = 0;
    while (position <= value.size()) {
        const std::size_t separator = value.find(',', position);
        const std::size_t end =
            separator == std::string_view::npos ? value.size() : separator;
        const std::string_view entry = value.substr(position, end - position);
        const std::size_t colon = entry.find(':');
        if (colon == std::string_view::npos || colon == 0 ||
            colon + 1 == entry.size() ||
            entry.find(':', colon + 1) != std::string_view::npos) {
            return false;
        }

        const std::string_view expiration_text = entry.substr(colon + 1);
        const std::string expiration_value(expiration_text);
        char* parsed_end = nullptr;
        errno = 0;
        const long double expiration =
            std::strtold(expiration_value.c_str(), &parsed_end);
        if (errno == ERANGE ||
            parsed_end != expiration_value.c_str() + expiration_value.size() ||
            !std::isfinite(expiration)) {
            return false;
        }
        entries.push_back({
            std::string(entry.substr(0, colon)),
            expiration
        });
        if (separator == std::string_view::npos) {
            break;
        }
        position = separator + 1;
    }
    return !entries.empty();
}

}  // namespace

int main(int argc, char* argv[]) {
    TcpServerConfig config;

    for (int i = 1; i < argc; ++i) {
        const std::string_view option(argv[i]);

        if (option == "--help") {
            std::cout
                << "Usage: cloudshield [--listen-address IPv4] "
                   "[--listen-port 0-65535] "
                   "[--backend-address IPv4] "
                   "[--backend-port 1-65535] "
                   "[--client-send-buffer-bytes N] "
                   "[--max-clients N] [--max-backends N] "
                   "[--max-request-bytes N] [--max-header-bytes N] "
                   "[--max-output-bytes N] "
                   "[--client-idle-ms N] [--backend-connect-ms N] "
                   "[--backend-response-ms N] [--request-timeout-ms N] "
                   "[--rate-per-second N] [--rate-burst N] "
                   "[--rate-max-entries N] [--rate-entry-ttl-ms N] "
                   "[--ip-filter-mode off|allow|block] "
                   "[--ip-filter-addresses IPv4[,IPv4...]] "
                   "[--auth-mode off|api-key|jwt|either] "
                   "[--auth-protected-routes /api/[,/path/]] "
                   "[--auth-public-routes /health[,/path]] "
                   "[--route-role /admin=admin,/dev=developer] "
                   "[--route-method-role GET:/api/items=viewer|developer,"
                   "DELETE:/api/items=admin] "
                   "[--jwt-issuer ISSUER] [--jwt-audience AUDIENCE] "
                   "[--jwt-clock-skew-seconds N] [--jwt-max-token-bytes N]\n"
                   "[--jwt-revocation-capacity N] "
                   "[--metrics-path /metrics|off] "
                   "[--log-level debug|info|warn|error] "
                   "[--log-output stdout|stderr]\n"
                   "Secrets are read from CLOUDSHIELD_API_KEY, "
                   "CLOUDSHIELD_{ADMIN,DEVELOPER,VIEWER}_API_KEY, and "
                   "CLOUDSHIELD_JWT_SECRET or CLOUDSHIELD_JWT_KEYS "
                   "(minimum 32 bytes per key).\n";
            return 0;
        }

        if (i + 1 >= argc) {
            std::cerr << "Missing value for " << option << '\n';
            return 2;
        }

        const std::string_view value(argv[++i]);

        if (option == "--listen-address") {
            config.listen_address = value;
        } else if (option == "--listen-port") {
            if (!parsePort(value, config.listen_port)) {
                std::cerr << "Invalid listen port: " << value << '\n';
                return 2;
            }
        } else if (option == "--backend-address") {
            config.backend_address = value;
        } else if (option == "--backend-port") {
            if (!parsePort(value, config.backend_port) ||
                config.backend_port == 0) {
                std::cerr << "Invalid backend port: " << value << '\n';
                return 2;
            }
        } else if (option == "--client-send-buffer-bytes") {
            if (!parseBufferSize(value, config.client_send_buffer_bytes)) {
                std::cerr << "Invalid client send buffer size: "
                          << value << '\n';
                return 2;
            }
        } else if (option == "--max-clients") {
            if (!parseSize(value, config.max_clients)) {
                std::cerr << "Invalid maximum client count\n";
                return 2;
            }
        } else if (option == "--max-backends") {
            if (!parseSize(value, config.max_backend_connections)) {
                std::cerr << "Invalid maximum backend count\n";
                return 2;
            }
        } else if (option == "--max-request-bytes") {
            if (!parseSize(value, config.max_request_bytes)) {
                std::cerr << "Invalid maximum request size\n";
                return 2;
            }
        } else if (option == "--max-header-bytes") {
            if (!parseSize(value, config.max_header_bytes)) {
                std::cerr << "Invalid maximum header size\n";
                return 2;
            }
        } else if (option == "--max-output-bytes") {
            if (!parseSize(value, config.max_output_bytes)) {
                std::cerr << "Invalid maximum output size\n";
                return 2;
            }
        } else if (option == "--client-idle-ms") {
            if (!parseMilliseconds(value, config.client_idle_timeout)) {
                std::cerr << "Invalid client idle timeout\n";
                return 2;
            }
        } else if (option == "--backend-connect-ms") {
            if (!parseMilliseconds(value, config.backend_connect_timeout)) {
                std::cerr << "Invalid backend connect timeout\n";
                return 2;
            }
        } else if (option == "--backend-response-ms") {
            if (!parseMilliseconds(value, config.backend_response_timeout)) {
                std::cerr << "Invalid backend response timeout\n";
                return 2;
            }
        } else if (option == "--request-timeout-ms") {
            if (!parseMilliseconds(value, config.request_timeout)) {
                std::cerr << "Invalid request timeout\n";
                return 2;
            }
        } else if (option == "--rate-per-second") {
            if (!parseRate(value, config.rate_limit_per_second)) {
                std::cerr << "Invalid rate limit\n";
                return 2;
            }
        } else if (option == "--rate-burst") {
            if (!parseSize(value, config.rate_limit_burst)) {
                std::cerr << "Invalid rate burst\n";
                return 2;
            }
        } else if (option == "--rate-max-entries") {
            if (!parseSize(value, config.rate_limit_max_entries)) {
                std::cerr << "Invalid rate entry limit\n";
                return 2;
            }
        } else if (option == "--rate-entry-ttl-ms") {
            if (!parseMilliseconds(value, config.rate_limit_entry_ttl)) {
                std::cerr << "Invalid rate entry expiration\n";
                return 2;
            }
        } else if (option == "--ip-filter-mode") {
            config.ip_filter_mode = value;
        } else if (option == "--ip-filter-addresses") {
            config.ip_filter_addresses = parseAddressList(value);
        } else if (option == "--auth-mode") {
            try {
                config.authentication.mode =
                    cloudshield::security::parseAuthenticationMode(value);
            } catch (const std::invalid_argument& error) {
                std::cerr << error.what() << '\n';
                return 2;
            }
        } else if (option == "--auth-protected-routes") {
            config.authentication.protected_routes =
                parseAddressList(value);
        } else if (option == "--auth-public-routes") {
            config.authentication.public_routes =
                parseAddressList(value);
        } else if (option == "--route-role") {
            std::vector<cloudshield::security::RouteRoleRequirement> roles;
            if (!parseRouteRoles(value, roles)) {
                std::cerr << "Invalid route role mapping\n";
                return 2;
            }
            config.authentication.route_roles.insert(
                config.authentication.route_roles.end(),
                roles.begin(),
                roles.end()
            );
        } else if (option == "--route-method-role") {
            std::vector<
                cloudshield::security::MethodRouteRoleRequirement
            > roles;
            if (!parseMethodRouteRoles(value, roles)) {
                std::cerr << "Invalid method-specific route role mapping\n";
                return 2;
            }
            config.authentication.method_route_roles.insert(
                config.authentication.method_route_roles.end(),
                roles.begin(),
                roles.end()
            );
        } else if (option == "--jwt-issuer") {
            config.authentication.jwt.issuer = value;
        } else if (option == "--jwt-audience") {
            config.authentication.jwt.audience = value;
        } else if (option == "--jwt-clock-skew-seconds") {
            std::size_t parsed = 0;
            if (!parseSize(value, parsed) ||
                parsed > static_cast<std::size_t>(
                             std::numeric_limits<std::chrono::seconds::rep>::max()
                         )) {
                std::cerr << "Invalid JWT clock-skew duration\n";
                return 2;
            }
            config.authentication.jwt.clock_skew =
                std::chrono::seconds(parsed);
        } else if (option == "--jwt-max-token-bytes") {
            if (!parseSize(value, config.authentication.jwt.max_token_bytes)) {
                std::cerr << "Invalid JWT token size limit\n";
                return 2;
            }
        } else if (option == "--jwt-revocation-capacity") {
            if (!parseSize(
                    value,
                    config.authentication.jwt.revocation_capacity
                )) {
                std::cerr << "Invalid JWT revocation capacity\n";
                return 2;
            }
        } else if (option == "--metrics-path") {
            config.metrics_path = value == "off" ? "" : std::string(value);
        } else if (option == "--log-level") {
            if (!cloudshield::observability::parseLogLevel(
                    value,
                    config.log_level
                )) {
                std::cerr << "Invalid log level\n";
                return 2;
            }
        } else if (option == "--log-output") {
            if (value != "stdout" && value != "stderr") {
                std::cerr << "Invalid log output; expected stdout or stderr\n";
                return 2;
            }
            config.log_output = value;
        } else {
            std::cerr << "Unknown option: " << option << '\n';
            return 2;
        }
    }

    const auto auth_mode = config.authentication.mode;
    if (auth_mode == cloudshield::security::AuthenticationMode::ApiKey ||
        auth_mode ==
            cloudshield::security::AuthenticationMode::ApiKeyOrJwt) {
        if (const char* api_key = std::getenv("CLOUDSHIELD_API_KEY");
            api_key != nullptr && *api_key != '\0') {
            config.authentication.api_keys.push_back({api_key, {}});
        }
        for (const auto& [environment_name, role] :
             std::vector<std::pair<const char*, const char*>>{
                 {"CLOUDSHIELD_ADMIN_API_KEY", "admin"},
                 {"CLOUDSHIELD_DEVELOPER_API_KEY", "developer"},
                 {"CLOUDSHIELD_VIEWER_API_KEY", "viewer"}}) {
            if (const char* api_key = std::getenv(environment_name);
                api_key != nullptr && *api_key != '\0') {
                config.authentication.api_keys.push_back({
                    api_key,
                    {role}
                });
            }
        }
    }
    if (auth_mode == cloudshield::security::AuthenticationMode::Jwt ||
        auth_mode ==
            cloudshield::security::AuthenticationMode::ApiKeyOrJwt) {
        const char* jwt_secret = std::getenv("CLOUDSHIELD_JWT_SECRET");
        const char* jwt_keys = std::getenv("CLOUDSHIELD_JWT_KEYS");
        const bool has_secret = jwt_secret != nullptr && *jwt_secret != '\0';
        const bool has_keys = jwt_keys != nullptr && *jwt_keys != '\0';
        if (has_secret && has_keys) {
            std::cerr << "Configure either CLOUDSHIELD_JWT_SECRET or "
                         "CLOUDSHIELD_JWT_KEYS, not both\n";
            return 2;
        }
        if (has_keys) {
            if (!parseJwtKeys(jwt_keys, config.authentication.jwt.keys)) {
                std::cerr << "Invalid CLOUDSHIELD_JWT_KEYS configuration\n";
                return 2;
            }
        } else if (has_secret) {
            config.authentication.jwt.secret = jwt_secret;
        }

        if (const char* revoked = std::getenv("CLOUDSHIELD_JWT_REVOKED");
            revoked != nullptr && *revoked != '\0' &&
            !parseRevokedJwtEntries(
                revoked,
                config.authentication.jwt.revoked_tokens
            )) {
            std::cerr << "Invalid CLOUDSHIELD_JWT_REVOKED configuration\n";
            return 2;
        }
    }

    return runTcpServer(config);
}
