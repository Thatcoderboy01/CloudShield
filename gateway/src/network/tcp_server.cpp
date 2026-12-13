#include "http/http_response.hpp"
#include "http/http_request.hpp"
#include "network/tcp_server.hpp"
#include "observability/metrics.hpp"
#include "observability/request_id.hpp"
#include "proxy/backend_response.hpp"
#include "proxy/reverse_proxy.hpp"
#include "router/http_router.hpp"
#include "security/ipv4_access_control.hpp"
#include "security/authentication.hpp"
#include "security/token_bucket.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <cctype>
#include <signal.h>
#include <netinet/in.h>
#include <sys/epoll.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;
using TimePoint = Clock::time_point;
using cloudshield::observability::LogLevel;
using cloudshield::observability::Metrics;
using cloudshield::observability::StructuredLogger;

void logSecurityEvent(
    const StructuredLogger& logger,
    std::string_view event,
    std::string_view client_ip,
    std::string_view reason,
    std::string_view request_id = {},
    std::string_view method = {},
    std::uint64_t connection_id = 0
) {
    logger.log({
        LogLevel::Warn,
        event,
        request_id,
        method,
        client_ip,
        reason,
        -1,
        -1,
        connection_id
    });
}

constexpr int BACKLOG = 10;
constexpr int MAX_EVENTS = 64;
constexpr std::size_t MAX_CONFIGURED_CLIENTS = 65'536;
constexpr std::size_t MAX_CONFIGURED_BACKENDS = 65'536;
constexpr std::size_t MAX_CONFIGURED_REQUEST_BYTES = 16 * 1024 * 1024;
constexpr std::size_t MAX_CONFIGURED_HEADER_BYTES = 1024 * 1024;
constexpr std::size_t MAX_CONFIGURED_OUTPUT_BYTES = 64 * 1024 * 1024;
constexpr std::size_t MAX_RATE_ENTRIES = 1'000'000;
constexpr std::uint64_t LISTENER_TOKEN = 1;
constexpr std::uint64_t SIGNAL_TOKEN = 2;

bool validMetricsPath(std::string_view path) {
    if (path.empty()) {
        return true;
    }
    if (path.size() > 128 || path.front() != '/' || path == "/health") {
        return false;
    }
    return std::all_of(
        path.begin(),
        path.end(),
        [](unsigned char character) {
            return character >= 33 && character <= 126 &&
                character != '?' && character != '#';
        }
    );
}

bool isMetricsRequestTarget(
    std::string_view target,
    std::string_view metrics_path
) {
    const std::size_t suffix = target.find_first_of("?#");
    return target.substr(0, suffix) == metrics_path;
}

enum class EventKind {
    Client,
    Backend
};

struct EventRegistration {
    int fd = -1;
    EventKind kind = EventKind::Client;
};

struct ClientState {
    std::string input;
    std::string output;
    std::string request_id;
    std::string request_method;

    std::size_t sent = 0;
    bool read_closed = false;
    bool response_ready = false;
    bool transport_error = false;
    bool request_metrics_recorded = false;
    int response_status = -1;

    int backend_fd = -1;
    std::uint64_t event_token = 0;
    std::string peer_ip;
    TimePoint last_activity;
    std::optional<TimePoint> request_started;
    std::optional<TimePoint> request_started_at;
};

struct BackendState {
    int client_fd = -1;

    std::string request;
    std::size_t sent = 0;

    std::string response;

    bool connecting = false;
    bool request_sent = false;
    bool response_complete = false;
    std::uint64_t event_token = 0;
    std::optional<TimePoint> response_started_at;
    std::optional<TimePoint> connect_deadline;
    std::optional<TimePoint> response_deadline;
};

bool allocateEventToken(
    std::uint64_t& next_token,
    std::uint64_t& token
) {
    if (next_token == 0) {
        return false;
    }

    token = next_token++;
    return true;
}

int epollControl(
    int epoll_fd,
    int operation,
    int fd,
    epoll_event* event
) {
    int result;
    do {
        result = epoll_ctl(epoll_fd, operation, fd, event);
    } while (result == -1 && errno == EINTR);
    return result;
}

bool closeDescriptor(int fd) {
    if (close(fd) == 0) {
        return true;
    }

    const int error = errno;
    if (error == EINTR) {
        // Linux releases the descriptor on EINTR; retrying could close a reused fd.
        return true;
    }

    std::cerr << "close(" << fd << ") failed: "
              << std::strerror(error) << '\n';
    return false;
}

bool restoreSignalMask(const sigset_t& mask) {
    if (sigprocmask(SIG_SETMASK, &mask, nullptr) == -1) {
        std::cerr << "Failed to restore signal mask: "
                  << std::strerror(errno) << '\n';
        return false;
    }
    return true;
}

bool removeEpollRegistration(int epoll_fd, int fd) {
    if (epollControl(epoll_fd, EPOLL_CTL_DEL, fd, nullptr) == -1 &&
        errno != ENOENT) {
        std::cerr << "epoll_ctl(DEL) failed: "
                  << std::strerror(errno) << '\n';
        return false;
    }
    return true;
}

void setResponseHeader(
    cloudshield::http::HttpResponse& response,
    std::string_view header_name,
    std::string value
) {
    for (auto it = response.headers.begin(); it != response.headers.end();) {
        std::string lower_name = it->first;
        std::transform(
            lower_name.begin(),
            lower_name.end(),
            lower_name.begin(),
            [](unsigned char character) {
                return static_cast<char>(std::tolower(character));
            }
        );
        if (lower_name == header_name) {
            it = response.headers.erase(it);
        } else {
            ++it;
        }
    }
    response.headers[std::string(header_name)] = std::move(value);
}

void setClientResponse(
    ClientState& client,
    cloudshield::http::HttpResponse response
) {
    setResponseHeader(response, "X-Request-ID", client.request_id);
    const int status = response.status_code;
    std::string serialized =
        cloudshield::http::serializeHttpResponse(response);
    client.response_status = status;
    client.output = std::move(serialized);
    client.sent = 0;
    client.response_ready = true;
    client.request_started.reset();
    client.last_activity = Clock::now();
}

void prepareResponse(
    ClientState& client,
    int status,
    std::string_view reason,
    std::string_view body
) {
    cloudshield::http::HttpResponse response;

    response.status_code = status;
    response.reason_phrase = std::string(reason);
    response.body = std::string(body);
    setClientResponse(client, std::move(response));
}

void rejectAcceptedClient(
    int client_fd,
    int status,
    std::string_view reason,
    std::string_view request_id
) {
    cloudshield::http::HttpResponse response;
    response.status_code = status;
    response.reason_phrase = std::string(reason);
    response.body = "CloudShield: " + std::string(reason) + ".\n";
    setResponseHeader(response, "X-Request-ID", std::string(request_id));
    const std::string output =
        cloudshield::http::serializeHttpResponse(response);

    std::size_t sent_total = 0;
    while (sent_total < output.size()) {
        const ssize_t sent = send(
            client_fd,
            output.data() + sent_total,
            output.size() - sent_total,
            MSG_NOSIGNAL
        );
        if (sent > 0) {
            sent_total += static_cast<std::size_t>(sent);
            continue;
        }
        if (sent == -1 && errno == EINTR) {
            continue;
        }
        break;
    }
    closeDescriptor(client_fd);
}

bool isValidBackendAddress(std::string_view address) {
    if (cloudshield::security::isValidIpv4(address)) {
        return true;
    }
    if (address.empty() || address.size() > 253) {
        return false;
    }

    std::size_t label_start = 0;
    while (label_start < address.size()) {
        const std::size_t dot = address.find('.', label_start);
        const std::size_t label_end =
            dot == std::string_view::npos ? address.size() : dot;
        const std::size_t label_length = label_end - label_start;
        if (label_length == 0 || label_length > 63) {
            return false;
        }
        for (std::size_t i = label_start; i < label_end; ++i) {
            const unsigned char character =
                static_cast<unsigned char>(address[i]);
            if (!(std::isalnum(character) ||
                  (character == '-' &&
                   i > label_start &&
                   i + 1 < label_end))) {
                return false;
            }
        }
        if (label_end == address.size()) break;
        label_start = label_end + 1;
    }
    return true;
}

bool validResourceConfig(const TcpServerConfig& config) {
    constexpr auto MAX_TIMEOUT = std::chrono::hours(24);
    return (config.ip_filter_mode == "off" ||
            config.ip_filter_mode == "allow" ||
            config.ip_filter_mode == "block") &&
           cloudshield::security::isValidIpv4(config.listen_address) &&
           isValidBackendAddress(config.backend_address) &&
           config.backend_port != 0 &&
           config.client_send_buffer_bytes >= 0 &&
           std::all_of(
               config.ip_filter_addresses.begin(),
               config.ip_filter_addresses.end(),
               [](const std::string& address) {
                   return cloudshield::security::isValidIpv4(address);
               }
           ) &&
           config.max_request_bytes > 0 &&
           config.max_request_bytes <= MAX_CONFIGURED_REQUEST_BYTES &&
           config.max_header_bytes >= 16 &&
           config.max_header_bytes <= MAX_CONFIGURED_HEADER_BYTES &&
           config.max_header_bytes <= config.max_request_bytes &&
           config.max_output_bytes >= 256 &&
           config.max_output_bytes <= MAX_CONFIGURED_OUTPUT_BYTES &&
           config.max_clients > 0 &&
           config.max_clients <= MAX_CONFIGURED_CLIENTS &&
           config.max_backend_connections > 0 &&
           config.max_backend_connections <= MAX_CONFIGURED_BACKENDS &&
           config.rate_limit_burst > 0 &&
           config.rate_limit_burst <= 1'000'000 &&
           config.rate_limit_max_entries > 0 &&
           config.rate_limit_max_entries <= MAX_RATE_ENTRIES &&
           std::isfinite(config.rate_limit_per_second) &&
           config.rate_limit_per_second >= 0.0 &&
           config.rate_limit_per_second <= 1'000'000.0 &&
           config.rate_limit_entry_ttl.count() > 0 &&
           config.rate_limit_entry_ttl <= MAX_TIMEOUT &&
           cloudshield::security::isValidAuthenticationConfig(
               config.authentication
           ) &&
           (config.authentication.mode ==
                cloudshield::security::AuthenticationMode::Disabled
                ? config.listen_address != "0.0.0.0"
                : true) &&
           validMetricsPath(config.metrics_path) &&
           (config.metrics_path.empty() ||
            config.authentication.mode !=
                cloudshield::security::AuthenticationMode::Disabled) &&
           (config.log_output == "stdout" ||
            config.log_output == "stderr") &&
           config.client_idle_timeout.count() > 0 &&
           config.client_idle_timeout <= MAX_TIMEOUT &&
           config.backend_connect_timeout.count() > 0 &&
           config.backend_connect_timeout <= MAX_TIMEOUT &&
           config.backend_response_timeout.count() > 0 &&
           config.backend_response_timeout <= MAX_TIMEOUT &&
           config.request_timeout.count() > 0 &&
           config.request_timeout <= MAX_TIMEOUT;
}

bool closeBackend(
    int epoll_fd,
    int backend_fd,
    std::unordered_map<int, BackendState>& backends,
    std::unordered_map<std::uint64_t, EventRegistration>& registrations,
    Metrics& metrics
);

bool removeClient(
    int epoll_fd,
    int client_fd,
    std::unordered_map<int, ClientState>& clients,
    std::unordered_map<int, BackendState>& backends,
    std::unordered_map<std::uint64_t, EventRegistration>& registrations,
    Metrics& metrics,
    const StructuredLogger& logger
) {
    const auto client_it = clients.find(client_fd);

    if (client_it == clients.end()) {
        return true;
    }

    bool cleanup_ok = true;
    if (client_it->second.backend_fd != -1) {
        cleanup_ok = closeBackend(
            epoll_fd,
            client_it->second.backend_fd,
            backends,
            registrations,
            metrics
        );
    }

    ClientState& client = client_it->second;
    if (client.transport_error) {
        metrics.incrementClientDisconnects();
    }
    if (client.request_started_at && !client.request_metrics_recorded) {
        const auto duration = std::chrono::duration_cast<
            std::chrono::nanoseconds
        >(Clock::now() - *client.request_started_at);
        const int status =
            client.response_status >= 0 ? client.response_status : 499;
        const std::string_view method = client.request_method.empty()
            ? std::string_view("OTHER")
            : std::string_view(client.request_method);
        metrics.recordHttpRequest(method, status, duration);
        logger.log({
            status >= 500 ? LogLevel::Error : LogLevel::Info,
            "http_request",
            client.request_id,
            method,
            client.peer_ip,
            {},
            status,
            std::chrono::duration_cast<std::chrono::milliseconds>(
                duration
            ).count(),
            client.event_token
        });
        client.request_metrics_recorded = true;
    }

    cleanup_ok =
        removeEpollRegistration(epoll_fd, client_fd) && cleanup_ok;
    registrations.erase(client_it->second.event_token);
    const bool close_ok = closeDescriptor(client_fd);
    clients.erase(client_it);
    metrics.setActiveClientConnections(clients.size());
    return cleanup_ok && close_ok;
}

bool updateInterest(
    int epoll_fd,
    int client_fd,
    const ClientState& client
) {
    epoll_event event{};

    event.events = 0;

    if (!client.read_closed) {
        event.events |= EPOLLRDHUP;
        if (!client.response_ready) {
            event.events |= EPOLLIN;
        }
    }

    if (client.sent < client.output.size()) {
        event.events |= EPOLLOUT;
    }

    event.data.u64 = client.event_token;

    return epollControl(
        epoll_fd,
        EPOLL_CTL_MOD,
        client_fd,
        &event
    ) != -1;
}


bool closeBackend(
    int epoll_fd,
    int backend_fd,
    std::unordered_map<int, BackendState>& backends,
    std::unordered_map<std::uint64_t, EventRegistration>& registrations,
    Metrics& metrics
) {
    auto it = backends.find(backend_fd);

    if (it == backends.end()) {
        return true;
    }

    const bool cleanup_ok =
        removeEpollRegistration(epoll_fd, backend_fd);
    registrations.erase(it->second.event_token);
    const bool close_ok = closeDescriptor(backend_fd);
    backends.erase(it);
    metrics.setActiveBackendConnections(backends.size());
    return cleanup_ok && close_ok;
}

bool startProxy(
    int epoll_fd,
    int client_fd,
    ClientState& client,
    const cloudshield::http::HttpRequest& request,
    std::unordered_map<int, BackendState>& backends,
    std::unordered_map<std::uint64_t, EventRegistration>& registrations,
    std::uint64_t& next_token,
    const TcpServerConfig& config,
    Metrics& metrics,
    const StructuredLogger& logger
) {
    if (backends.size() >= config.max_backend_connections) {
        logSecurityEvent(
            logger,
            "backend-connection-limit",
            client.peer_ip,
            "maximum backend connections reached",
            client.request_id,
            client.request_method,
            client.event_token
        );
        prepareResponse(
            client,
            503,
            "Service Unavailable",
            "CloudShield: backend connection limit reached.\n"
        );
        return false;
    }

    const auto connection =
        cloudshield::proxy::startBackendConnection(
            config.backend_address.c_str(),
            config.backend_port
        );

    if (connection.status ==
        cloudshield::proxy::ConnectStatus::Failed) {
        metrics.incrementBackendConnectionFailures();
        prepareResponse(
            client,
            502,
            "Bad Gateway",
            "CloudShield: backend connection failed.\n"
        );
        return false;
    }

    BackendState backend;
    backend.client_fd = client_fd;
    backend.request =
        cloudshield::proxy::buildBackendRequest(request);
    backend.connecting =
        connection.status ==
        cloudshield::proxy::ConnectStatus::InProgress;
    if (backend.connecting) {
        backend.connect_deadline =
            Clock::now() + config.backend_connect_timeout;
    }

    if (!allocateEventToken(next_token, backend.event_token)) {
        metrics.incrementBackendConnectionFailures();
        closeDescriptor(connection.fd);
        prepareResponse(
            client,
            503,
            "Service Unavailable",
            "CloudShield: connection capacity exhausted.\n"
        );
        return false;
    }

    epoll_event event{};
    event.events = EPOLLOUT | EPOLLRDHUP;
    event.data.u64 = backend.event_token;

    if (epollControl(
            epoll_fd,
            EPOLL_CTL_ADD,
            connection.fd,
            &event
        ) == -1) {
        metrics.incrementBackendConnectionFailures();
        closeDescriptor(connection.fd);

        prepareResponse(
            client,
            502,
            "Bad Gateway",
            "CloudShield: backend registration failed.\n"
        );
        return false;
    }

    client.backend_fd = connection.fd;

    registrations.emplace(
        backend.event_token,
        EventRegistration{connection.fd, EventKind::Backend}
    );
    backends.emplace(connection.fd, std::move(backend));
    metrics.setActiveBackendConnections(backends.size());
    return true;
}


bool finishBackend(
    int epoll_fd,
    int backend_fd,
    std::unordered_map<int, ClientState>& clients,
    std::unordered_map<int, BackendState>& backends,
    std::unordered_map<std::uint64_t, EventRegistration>& registrations,
    const TcpServerConfig& config,
    Metrics& metrics
) {
    auto backend_it = backends.find(backend_fd);

    if (backend_it == backends.end()) {
        return false;
    }

    const int client_fd = backend_it->second.client_fd;
    auto client_it = clients.find(client_fd);

    if (client_it == clients.end()) {
        closeBackend(epoll_fd, backend_fd, backends, registrations, metrics);
        return false;
    }

    const auto parsed =
        cloudshield::proxy::parseBackendResponse(
            backend_it->second.response
        );
    if (backend_it->second.response_started_at) {
        metrics.recordBackendResponse(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                Clock::now() -
                *backend_it->second.response_started_at
            )
        );
    }

    if (parsed.status ==
        cloudshield::proxy::BackendParseStatus::Complete) {
        cloudshield::http::HttpResponse response = parsed.response;
        setResponseHeader(response, "X-Request-ID", client_it->second.request_id);
        std::string serialized =
            cloudshield::http::serializeHttpResponse(response);
        if (serialized.size() > config.max_output_bytes) {
            metrics.incrementOutputBufferLimitRejections();
            prepareResponse(
                client_it->second,
                502,
                "Bad Gateway",
                "CloudShield: backend response exceeds configured limit.\n"
            );
        } else {
            client_it->second.response_status = response.status_code;
            client_it->second.output = std::move(serialized);
            client_it->second.sent = 0;
            client_it->second.response_ready = true;
            client_it->second.request_started.reset();
            client_it->second.last_activity = Clock::now();
        }
    } else {
        prepareResponse(
            client_it->second,
            502,
            "Bad Gateway",
            "CloudShield: invalid backend response.\n"
        );
    }

    client_it->second.backend_fd = -1;

    closeBackend(epoll_fd, backend_fd, backends, registrations, metrics);

    return updateInterest(
        epoll_fd,
        client_fd,
        client_it->second
    );
}


void processHttpRequest(
    int epoll_fd,
    int client_fd,
    ClientState& client,
    std::unordered_map<int, ClientState>& clients,
    std::unordered_map<int, BackendState>& backends,
    std::unordered_map<std::uint64_t, EventRegistration>& registrations,
    std::uint64_t& next_token,
    cloudshield::security::TokenBucketLimiter& rate_limiter,
    cloudshield::security::JwtRevocationStore& jwt_revocations,
    const TcpServerConfig& config,
    Metrics& metrics,
    const StructuredLogger& logger
) {
    if (!client.request_started) {
        client.request_started = Clock::now();
        if (!client.request_started_at) {
            client.request_started_at = client.request_started;
        }
    }

    const auto result =
        cloudshield::http::parseHttpRequest(
            client.input,
            {
                config.max_request_bytes,
                config.max_header_bytes
            }
        );

    using cloudshield::http::ParseStatus;

    if (result.status == ParseStatus::BadRequest) {
        logSecurityEvent(
            logger,
            "malformed-request",
            client.peer_ip,
            "HTTP request parser rejected input",
            client.request_id,
            client.request_method,
            client.event_token
        );
        prepareResponse(
            client,
            400,
            "Bad Request",
            "CloudShield: malformed HTTP request.\n"
        );
        return;
    }

    if (result.status == ParseStatus::HeaderTooLarge) {
        logSecurityEvent(
            logger,
            "malformed-request",
            client.peer_ip,
            "HTTP header size limit exceeded",
            client.request_id,
            client.request_method,
            client.event_token
        );
        prepareResponse(
            client,
            431,
            "Request Header Fields Too Large",
            "CloudShield: request headers too large.\n"
        );
        return;
    }

    if (result.status == ParseStatus::RequestTooLarge) {
        logSecurityEvent(
            logger,
            "malformed-request",
            client.peer_ip,
            "HTTP request size limit exceeded",
            client.request_id,
            client.request_method,
            client.event_token
        );
        prepareResponse(
            client,
            413,
            "Content Too Large",
            "CloudShield: request too large.\n"
        );
        return;
    }

    if (result.status == ParseStatus::Incomplete) {
        if (client.read_closed) {
            logSecurityEvent(
                logger,
                "malformed-request",
                client.peer_ip,
                "client closed before completing the request",
                client.request_id,
                client.request_method,
                client.event_token
            );
            prepareResponse(
                client,
                400,
                "Bad Request",
                "CloudShield: incomplete HTTP request.\n"
            );
        }
        return;
    }

    if (result.status == ParseStatus::Complete) {
        client.request_method = result.request.method;
        const auto request_id_header =
            result.request.headers.find("x-request-id");
        if (result.request.duplicate_headers.contains("x-request-id") ||
            (request_id_header != result.request.headers.end() &&
             !cloudshield::observability::isValidRequestId(
                 request_id_header->second
             ))) {
            logger.log({
                LogLevel::Warn,
                "invalid_request_id",
                client.request_id,
                client.request_method,
                client.peer_ip,
                result.request.duplicate_headers.contains("x-request-id")
                    ? "duplicate request ID headers ignored"
                    : "invalid request ID ignored",
                -1,
                -1,
                client.event_token
            });
        }
        client.request_id =
            cloudshield::observability::selectRequestId(
                result.request,
                client.request_id
            );
        const bool metrics_request =
            !config.metrics_path.empty() &&
            isMetricsRequestTarget(
                result.request.target,
                config.metrics_path
            );

        const auto decision =
            rate_limiter.consume(client.peer_ip, Clock::now());
        if (!decision.allowed) {
            metrics.incrementRateLimitRejections();
            logSecurityEvent(
                logger,
                "rate-limit-violation",
                client.peer_ip,
                "token bucket depleted",
                client.request_id,
                client.request_method,
                client.event_token
            );
            const auto retry_seconds =
                std::chrono::ceil<std::chrono::seconds>(
                    decision.retry_after
                ).count();
            cloudshield::http::HttpResponse response;
            response.status_code = 429;
            response.reason_phrase = "Too Many Requests";
            response.body = "CloudShield: request rate exceeded.\n";
            response.headers["Retry-After"] =
                std::to_string(std::max<std::int64_t>(retry_seconds, 1));
            setClientResponse(client, std::move(response));
            return;
        }

        const auto access =
            cloudshield::security::authorizeRequest(
                result.request,
                config.authentication,
                &jwt_revocations,
                metrics_request
            );
        if (access.status !=
            cloudshield::security::AccessStatus::Allowed) {
            const bool forbidden =
                access.status ==
                cloudshield::security::AccessStatus::Forbidden;
            if (forbidden) {
                metrics.incrementAuthorizationFailures();
            } else {
                metrics.incrementAuthenticationFailures();
                if (access.reason == "invalid bearer token") {
                    metrics.incrementJwtVerificationFailures();
                } else if (access.reason == "revoked bearer token") {
                    metrics.incrementRevokedJwtRejections();
                }
            }
            logSecurityEvent(
                logger,
                forbidden ? "authorization-failure" : "authentication-failure",
                client.peer_ip,
                access.reason,
                client.request_id,
                client.request_method,
                client.event_token
            );
            cloudshield::http::HttpResponse response =
                cloudshield::http::makeErrorResponse(
                    forbidden ? 403 : 401,
                    forbidden
                        ? "CloudShield: access forbidden.\n"
                        : "CloudShield: authentication required.\n"
                );
            response.headers["Cache-Control"] = "no-store";
            if (config.authentication.mode ==
                    cloudshield::security::AuthenticationMode::Jwt ||
                config.authentication.mode ==
                    cloudshield::security::AuthenticationMode::ApiKeyOrJwt) {
                response.headers["WWW-Authenticate"] = "Bearer";
            }
            setClientResponse(client, std::move(response));
            return;
        }

        if (metrics_request) {
            cloudshield::http::HttpResponse response;
            if (result.request.method != "GET") {
                response = cloudshield::http::makeErrorResponse(
                    405,
                    "CloudShield: metrics endpoint only supports GET.\n"
                );
                response.headers["Allow"] = "GET";
            } else {
                std::size_t input_buffer_bytes = 0;
                std::size_t output_buffer_bytes = 0;
                std::size_t maximum_client_output = 0;
                for (const auto& [fd, active_client] : clients) {
                    (void)fd;
                    input_buffer_bytes += active_client.input.size();
                    const std::size_t pending_output =
                        active_client.output.size() -
                        active_client.sent;
                    output_buffer_bytes += pending_output;
                    maximum_client_output = std::max(
                        maximum_client_output,
                        pending_output
                    );
                }
                for (const auto& [fd, backend] : backends) {
                    (void)fd;
                    input_buffer_bytes += backend.response.size();
                    output_buffer_bytes +=
                        backend.request.size() - backend.sent;
                }
                metrics.setConnectionDiagnostics(
                    clients.size(),
                    backends.size(),
                    input_buffer_bytes,
                    output_buffer_bytes,
                    maximum_client_output
                );
                response.content_type =
                    "text/plain; version=0.0.4; charset=utf-8";
                response.body = metrics.renderPrometheus();
            }
            setClientResponse(client, std::move(response));
            if (client.output.size() > config.max_output_bytes) {
                metrics.incrementOutputBufferLimitRejections();
                prepareResponse(
                    client,
                    500,
                    "Internal Server Error",
                    "CloudShield: metrics output exceeds configured limit.\n"
                );
            }
            return;
        }

        // Forward API requests to the Node.js backend.
        auto backend_request = result.request;
        backend_request.headers["x-request-id"] = client.request_id;
        backend_request.duplicate_headers.erase("x-request-id");
        if (backend_request.target.starts_with("/api/")) {
            startProxy(
                epoll_fd,
                client_fd,
                client,
                backend_request,
                backends,
                registrations,
                next_token,
                config,
                metrics,
                logger
            );
            return;
        }

        // Handle non-API requests using the local router.
        const auto response =
            cloudshield::router::routeRequest(backend_request);
        setClientResponse(client, response);
    }
}

void handleBackendEvent(
    int epoll_fd,
    int backend_fd,
    std::uint32_t flags,
    std::unordered_map<int, ClientState>& clients,
    std::unordered_map<int, BackendState>& backends,
    std::unordered_map<std::uint64_t, EventRegistration>& registrations,
    const TcpServerConfig& config,
    Metrics& metrics,
    const StructuredLogger& logger
) {
    auto backend_it = backends.find(backend_fd);
    if (backend_it == backends.end()) {
        return;
    }

    BackendState& backend = backend_it->second;
    const int client_fd = backend.client_fd;
    auto client_it = clients.find(client_fd);

    if (client_it == clients.end()) {
        closeBackend(
            epoll_fd,
            backend_fd,
            backends,
            registrations,
            metrics
        );
        return;
    }

    bool failed = false;
    const bool socket_error_event =
        (flags & (EPOLLERR | EPOLLHUP)) != 0;

    if (backend.connecting &&
        (flags & (EPOLLOUT | EPOLLERR | EPOLLHUP))) {
        int socket_error = 0;
        socklen_t error_length = sizeof(socket_error);
        int result;

        do {
            result = getsockopt(
                backend_fd,
                SOL_SOCKET,
                SO_ERROR,
                &socket_error,
                &error_length
            );
        } while (result == -1 && errno == EINTR);

        if (result == -1 || socket_error != 0 || socket_error_event) {
            failed = true;
        } else {
            backend.connecting = false;
        }
    }

    if (!failed && !backend.connecting && (flags & EPOLLOUT)) {
        while (backend.sent < backend.request.size()) {
            const ssize_t sent = send(
                backend_fd,
                backend.request.data() + backend.sent,
                backend.request.size() - backend.sent,
                MSG_NOSIGNAL
            );

            if (sent > 0) {
                backend.sent += static_cast<std::size_t>(sent);
                continue;
            }

            if (sent == -1 && errno == EINTR) {
                continue;
            }

            if (sent == -1 &&
                (errno == EAGAIN || errno == EWOULDBLOCK)) {
                metrics.incrementOutputBackpressureEvents();
                break;
            }

            failed = true;
            break;
        }

        if (!failed && backend.sent == backend.request.size() &&
            !backend.request_sent) {
            backend.request_sent = true;
            backend.response_started_at = Clock::now();
            backend.response_deadline =
                Clock::now() + config.backend_response_timeout;
            epoll_event backend_event{};
            backend_event.events = EPOLLIN | EPOLLRDHUP;
            backend_event.data.u64 = backend.event_token;

            if (epollControl(
                    epoll_fd,
                    EPOLL_CTL_MOD,
                    backend_fd,
                    &backend_event
                ) == -1) {
                failed = true;
            }
        }
    }

    if (!failed && !backend.connecting &&
        backend.sent == backend.request.size() &&
        (flags & (EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR))) {
        char buffer[4096];

        while (true) {
            const ssize_t received =
                recv(backend_fd, buffer, sizeof(buffer), 0);

            if (received > 0) {
                const std::size_t chunk_size =
                    static_cast<std::size_t>(received);
                if (backend.response.size() > config.max_output_bytes ||
                    chunk_size >
                        config.max_output_bytes - backend.response.size()) {
                    metrics.incrementOutputBufferLimitRejections();
                    failed = true;
                    break;
                }

                backend.response.append(
                    buffer,
                    chunk_size
                );

                const auto parsed =
                    cloudshield::proxy::parseBackendResponse(
                        backend.response
                    );

                if (parsed.status ==
                    cloudshield::proxy::BackendParseStatus::Complete) {
                    backend.response_complete = true;
                    break;
                }

                if (parsed.status ==
                    cloudshield::proxy::BackendParseStatus::BadResponse) {
                    failed = true;
                    break;
                }

                continue;
            }

            if (received == 0) {
                failed = true;
                break;
            }

            if (errno == EINTR) {
                continue;
            }

            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }

            failed = true;
            break;
        }
    }

    if (socket_error_event && !backend.response_complete) {
        failed = true;
    }

    if (failed) {
        metrics.incrementBackendConnectionFailures();
        client_it->second.backend_fd = -1;
        logSecurityEvent(
            logger,
            "backend-communication-failure",
            client_it->second.peer_ip,
            "backend socket failed while connecting or exchanging data",
            client_it->second.request_id,
            client_it->second.request_method,
            client_it->second.event_token
        );
        prepareResponse(
            client_it->second,
            502,
            "Bad Gateway",
            "CloudShield: backend communication failed.\n"
        );
        closeBackend(
            epoll_fd,
            backend_fd,
            backends,
            registrations,
            metrics
        );

        if (!updateInterest(epoll_fd, client_fd, client_it->second)) {
            removeClient(
                epoll_fd,
                client_fd,
                clients,
                backends,
                registrations,
                metrics,
                logger
            );
        }
        return;
    }

    if (backend.response_complete &&
        !finishBackend(
            epoll_fd,
            backend_fd,
            clients,
            backends,
            registrations,
            config,
            metrics
        )) {
        removeClient(
            epoll_fd,
            client_fd,
            clients,
            backends,
            registrations,
            metrics,
            logger
        );
    }
}

int timeoutUntilNextDeadline(
    const std::unordered_map<int, ClientState>& clients,
    const std::unordered_map<int, BackendState>& backends,
    const TcpServerConfig& config,
    TimePoint maintenance_deadline,
    TimePoint now
) {
    std::optional<TimePoint> nearest;
    const auto consider = [&nearest](TimePoint deadline) {
        if (!nearest || deadline < *nearest) {
            nearest = deadline;
        }
    };
    consider(maintenance_deadline);

    for (const auto& [fd, client] : clients) {
        (void)fd;
        consider(client.last_activity + config.client_idle_timeout);
        if (client.request_started) {
            consider(*client.request_started + config.request_timeout);
        }
    }

    for (const auto& [fd, backend] : backends) {
        (void)fd;
        if (backend.connect_deadline) {
            consider(*backend.connect_deadline);
        }
        if (backend.response_deadline) {
            consider(*backend.response_deadline);
        }
    }

    if (!nearest) {
        return -1;
    }
    if (*nearest <= now) {
        return 0;
    }

    const auto remaining =
        std::chrono::ceil<std::chrono::milliseconds>(*nearest - now);
    return static_cast<int>(std::min<std::int64_t>(
        remaining.count(),
        std::numeric_limits<int>::max()
    ));
}

void expireConnections(
    int epoll_fd,
    std::unordered_map<int, ClientState>& clients,
    std::unordered_map<int, BackendState>& backends,
    std::unordered_map<std::uint64_t, EventRegistration>& registrations,
    const TcpServerConfig& config,
    TimePoint now,
    Metrics& metrics,
    const StructuredLogger& logger
) {
    std::vector<int> expired_backends;
    expired_backends.reserve(backends.size());

    for (const auto& [fd, backend] : backends) {
        const auto client_it = clients.find(backend.client_fd);
        const bool request_expired =
            client_it != clients.end() &&
            client_it->second.request_started &&
            now >=
                *client_it->second.request_started + config.request_timeout;
        const bool connect_expired =
            backend.connect_deadline && now >= *backend.connect_deadline;
        const bool response_expired =
            backend.response_deadline && now >= *backend.response_deadline;
        if (request_expired || connect_expired || response_expired) {
            expired_backends.push_back(fd);
        }
    }

    for (const int backend_fd : expired_backends) {
        const auto backend_it = backends.find(backend_fd);
        if (backend_it == backends.end()) {
            continue;
        }

        const int client_fd = backend_it->second.client_fd;
        auto client_it = clients.find(client_fd);
        if (client_it == clients.end()) {
            closeBackend(
                epoll_fd,
                backend_fd,
                backends,
                registrations,
                metrics
            );
            continue;
        }

        client_it->second.backend_fd = -1;
        client_it->second.last_activity = now;
        metrics.incrementTimeout("backend");
        logSecurityEvent(
            logger,
            "backend-timeout",
            client_it->second.peer_ip,
            "backend connect, response, or request deadline exceeded",
            client_it->second.request_id,
            client_it->second.request_method,
            client_it->second.event_token
        );
        prepareResponse(
            client_it->second,
            504,
            "Gateway Timeout",
            "CloudShield: backend request timed out.\n"
        );
        closeBackend(
            epoll_fd,
            backend_fd,
            backends,
            registrations,
            metrics
        );
        if (!updateInterest(epoll_fd, client_fd, client_it->second)) {
            removeClient(
                epoll_fd,
                client_fd,
                clients,
                backends,
                registrations,
                metrics,
                logger
            );
        }
    }

    std::vector<int> expired_clients;
    expired_clients.reserve(clients.size());
    for (auto& [fd, client] : clients) {
        const bool idle_expired =
            now >= client.last_activity + config.client_idle_timeout;
        const bool request_expired =
            client.request_started &&
            now >= *client.request_started + config.request_timeout;
        if (!idle_expired && !request_expired) {
            continue;
        }

        if (client.backend_fd != -1) {
            continue;
        }

        if (client.request_started && !client.response_ready) {
            metrics.incrementTimeout(request_expired ? "request" : "client");
            client.last_activity = now;
            prepareResponse(
                client,
                408,
                "Request Timeout",
                "CloudShield: client request timed out.\n"
            );
            if (!updateInterest(epoll_fd, fd, client)) {
                expired_clients.push_back(fd);
            }
        } else {
            metrics.incrementTimeout(request_expired ? "request" : "client");
            expired_clients.push_back(fd);
        }
    }

    for (const int client_fd : expired_clients) {
        removeClient(
            epoll_fd,
            client_fd,
            clients,
            backends,
            registrations,
            metrics,
            logger
        );
    }
}


}  // namespace

int runTcpServer(const TcpServerConfig& config) {
    if (!validResourceConfig(config)) {
        std::cerr << "Invalid gateway configuration\n";
        return 2;
    }

    const int log_fd =
        config.log_output == "stdout" ? STDOUT_FILENO : STDERR_FILENO;
    const StructuredLogger logger(config.log_level, log_fd);
    Metrics metrics;

    const auto filter_mode =
        cloudshield::security::parseIpFilterMode(config.ip_filter_mode);
    const cloudshield::security::Ipv4AccessControl ip_filter(
        filter_mode,
        config.ip_filter_addresses
    );
    cloudshield::security::TokenBucketLimiter rate_limiter(
        config.rate_limit_per_second,
        config.rate_limit_burst,
        config.rate_limit_max_entries,
        config.rate_limit_entry_ttl
    );
    cloudshield::security::JwtRevocationStore jwt_revocations(
        config.authentication.jwt.revocation_capacity
    );
    const long double now_unix_seconds =
        std::chrono::duration<long double>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count();
    for (const cloudshield::security::RevokedJwt& token :
         config.authentication.jwt.revoked_tokens) {
        const auto status = jwt_revocations.revoke(
            token.jti,
            token.expires_at_unix_seconds +
                static_cast<long double>(
                    config.authentication.jwt.clock_skew.count()
                ),
            now_unix_seconds
        );
        if (status !=
                cloudshield::security::JwtRevocationStatus::Added &&
            status !=
                cloudshield::security::JwtRevocationStatus::Expired) {
            std::cerr << "Invalid JWT revocation configuration\n";
            return 2;
        }
    }

    int server_fd = socket(
        AF_INET,
        SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
        0
    );

    if (server_fd == -1) {
        std::cerr << "socket() failed: "
                  << std::strerror(errno) << '\n';
        return 1;
    }

    int reuse = 1;

    if (setsockopt(
            server_fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            &reuse,
            sizeof(reuse)
        ) == -1) {
        std::cerr << "setsockopt() failed: "
                  << std::strerror(errno) << '\n';
        closeDescriptor(server_fd);
        return 1;
    }

    sockaddr_in server_addr{};
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(config.listen_port);

    if (inet_pton(
            AF_INET,
            config.listen_address.c_str(),
            &server_addr.sin_addr
        ) != 1) {
        std::cerr << "Invalid listen IPv4 address: "
                  << config.listen_address << '\n';
        closeDescriptor(server_fd);
        return 1;
    }

    if (bind(
            server_fd,
            reinterpret_cast<sockaddr*>(&server_addr),
            sizeof(server_addr)
        ) == -1) {
        std::cerr << "bind() failed: "
                  << std::strerror(errno) << '\n';
        closeDescriptor(server_fd);
        return 1;
    }

    if (listen(server_fd, BACKLOG) == -1) {
        std::cerr << "listen() failed: "
                  << std::strerror(errno) << '\n';
        closeDescriptor(server_fd);
        return 1;
    }

    socklen_t address_length = sizeof(server_addr);
    if (getsockname(
            server_fd,
            reinterpret_cast<sockaddr*>(&server_addr),
            &address_length
        ) == -1) {
        std::cerr << "getsockname() failed: "
                  << std::strerror(errno) << '\n';
        closeDescriptor(server_fd);
        return 1;
    }

    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);

    if (epoll_fd == -1) {
        std::cerr << "epoll_create1() failed: "
                  << std::strerror(errno) << '\n';
        closeDescriptor(server_fd);
        return 1;
    }

    sigset_t signal_mask;
    sigset_t previous_signal_mask;
    sigemptyset(&signal_mask);
    sigaddset(&signal_mask, SIGINT);
    sigaddset(&signal_mask, SIGTERM);

    if (sigprocmask(SIG_BLOCK, &signal_mask, &previous_signal_mask) == -1) {
        std::cerr << "sigprocmask() failed: "
                  << std::strerror(errno) << '\n';
        closeDescriptor(epoll_fd);
        closeDescriptor(server_fd);
        return 1;
    }

    const int signal_fd = signalfd(
        -1,
        &signal_mask,
        SFD_NONBLOCK | SFD_CLOEXEC
    );

    if (signal_fd == -1) {
        std::cerr << "signalfd() failed: "
                  << std::strerror(errno) << '\n';
        restoreSignalMask(previous_signal_mask);
        closeDescriptor(epoll_fd);
        closeDescriptor(server_fd);
        return 1;
    }

    epoll_event server_event{};
    server_event.events = EPOLLIN;
    server_event.data.u64 = LISTENER_TOKEN;

    if (epollControl(
            epoll_fd,
            EPOLL_CTL_ADD,
            server_fd,
            &server_event
        ) == -1) {
        std::cerr << "epoll_ctl() failed: "
                  << std::strerror(errno) << '\n';
        closeDescriptor(signal_fd);
        restoreSignalMask(previous_signal_mask);
        closeDescriptor(epoll_fd);
        closeDescriptor(server_fd);
        return 1;
    }

    epoll_event signal_event{};
    signal_event.events = EPOLLIN;
    signal_event.data.u64 = SIGNAL_TOKEN;

    if (epollControl(
            epoll_fd,
            EPOLL_CTL_ADD,
            signal_fd,
            &signal_event
        ) == -1) {
        std::cerr << "Signal registration failed: "
                  << std::strerror(errno) << '\n';
        removeEpollRegistration(epoll_fd, server_fd);
        closeDescriptor(signal_fd);
        restoreSignalMask(previous_signal_mask);
        closeDescriptor(epoll_fd);
        closeDescriptor(server_fd);
        return 1;
    }

    std::unordered_map<int, ClientState> clients;
    std::unordered_map<int, BackendState> backends;
    std::unordered_map<std::uint64_t, EventRegistration> registrations;
    std::uint64_t next_token = SIGNAL_TOKEN + 1;
    metrics.setActiveClientConnections(0);
    metrics.setActiveBackendConnections(0);

    std::cout << "LISTENING_PORT="
              << ntohs(server_addr.sin_port) << std::endl;
    std::cout << "CloudShield HTTP server listening on "
              << config.listen_address << ':'
              << ntohs(server_addr.sin_port) << '\n';
    std::cout << "Readiness monitoring: epoll\n";
    std::cout << "Request limit: "
              << config.max_request_bytes << " bytes; header limit: "
              << config.max_header_bytes << " bytes\n";
    std::cout << "HTTP parser integration: enabled\n";
    std::cout << "Non-blocking I/O: enabled\n";
    std::cout << "Press Ctrl+C to stop.\n";

    epoll_event events[MAX_EVENTS];

    bool running = true;
    int exit_code = 0;
    TimePoint next_rate_limit_expiration =
        Clock::now() + config.rate_limit_entry_ttl;

    while (running) {
        const TimePoint now = Clock::now();
        if (now >= next_rate_limit_expiration) {
            rate_limiter.expire(now);
            next_rate_limit_expiration =
                now + config.rate_limit_entry_ttl;
        }
        expireConnections(
            epoll_fd,
            clients,
            backends,
            registrations,
            config,
            now,
            metrics,
            logger
        );

        const TimePoint epoll_wait_started = Clock::now();
        int count = epoll_wait(
            epoll_fd,
            events,
            MAX_EVENTS,
            timeoutUntilNextDeadline(
                clients,
                backends,
                config,
                next_rate_limit_expiration,
                Clock::now()
            )
        );
        metrics.recordEpollWait(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                Clock::now() - epoll_wait_started
            ),
            count > 0 ? static_cast<std::size_t>(count) : 0
        );

        if (count == -1) {
            if (errno == EINTR) {
                continue;
            }

            logger.log({
                LogLevel::Error,
                "epoll_wait_failed",
                {},
                {},
                {},
                std::strerror(errno)
            });
            exit_code = 1;
            break;
        }

        for (int i = 0; i < count; ++i) {
            const std::uint64_t token = events[i].data.u64;
            const std::uint32_t flags = events[i].events;

            if (token == SIGNAL_TOKEN) {
                signalfd_siginfo signal_info{};
                ssize_t received;
                do {
                    received = read(
                        signal_fd,
                        &signal_info,
                        sizeof(signal_info)
                    );
                } while (received == -1 && errno == EINTR);

                if (received == sizeof(signal_info)) {
                    running = false;
                    break;
                }

                if (received == -1 &&
                    (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    continue;
                }

                logger.log({
                    LogLevel::Error,
                    "shutdown_signal_read_failed"
                });
                exit_code = 1;
                running = false;
                break;
            }

            if (token == LISTENER_TOKEN) {
                if (flags & (EPOLLERR | EPOLLHUP)) {
                    logger.log({
                        LogLevel::Error,
                        "listener_socket_error"
                    });
                    exit_code = 1;
                    running = false;
                    break;
                }

                if (!(flags & EPOLLIN)) {
                    continue;
                }

                while (true) {
                    sockaddr_in client_addr{};
                    socklen_t client_len = sizeof(client_addr);

                    int client_fd = accept4(
                        server_fd,
                        reinterpret_cast<sockaddr*>(&client_addr),
                        &client_len,
                        SOCK_NONBLOCK | SOCK_CLOEXEC
                    );

                    if (client_fd == -1) {
                        if (errno == EINTR) {
                            continue;
                        }

                        if (errno == EAGAIN ||
                            errno == EWOULDBLOCK) {
                            break;
                        }

                        if (errno == ECONNABORTED) {
                            continue;
                        }

                        metrics.incrementConnectionFailures();
                        logger.log({
                            LogLevel::Error,
                            "accept_failed",
                            {},
                            {},
                            {},
                            std::strerror(errno)
                        });
                        break;
                    }

                    metrics.incrementAcceptedConnections();
                    ClientState client;
                    char ip[INET_ADDRSTRLEN]{};
                    if (inet_ntop(
                            AF_INET,
                            &client_addr.sin_addr,
                            ip,
                            sizeof(ip)
                        ) == nullptr) {
                        metrics.incrementConnectionFailures();
                        closeDescriptor(client_fd);
                        continue;
                    }
                    client.peer_ip = ip;
                    const auto request_id =
                        cloudshield::observability::generateRequestId();
                    if (!request_id) {
                        metrics.incrementConnectionFailures();
                        logger.log({
                            LogLevel::Error,
                            "request_id_generation_failed"
                        });
                        rejectAcceptedClient(
                            client_fd,
                            500,
                            "Internal Server Error",
                            {}
                        );
                        continue;
                    }
                    client.request_id = *request_id;
                    if (!allocateEventToken(next_token, client.event_token)) {
                        metrics.incrementConnectionFailures();
                        closeDescriptor(client_fd);
                        logger.log({
                            LogLevel::Error,
                            "connection_id_exhausted",
                            client.request_id,
                            {},
                            client.peer_ip
                        });
                        continue;
                    }

                    if (!ip_filter.allows(client.peer_ip)) {
                        metrics.incrementBlockedIpRequests();
                        logSecurityEvent(
                            logger,
                            "blocked-ip",
                            client.peer_ip,
                            "peer denied by configured IPv4 policy",
                            client.request_id,
                            {},
                            client.event_token
                        );
                        rejectAcceptedClient(
                            client_fd,
                            403,
                            "Forbidden",
                            client.request_id
                        );
                        continue;
                    }

                    if (clients.size() >= config.max_clients) {
                        metrics.incrementConnectionFailures();
                        logSecurityEvent(
                            logger,
                            "client-connection-limit",
                            client.peer_ip,
                            "maximum client connections reached",
                            client.request_id,
                            {},
                            client.event_token
                        );
                        rejectAcceptedClient(
                            client_fd,
                            503,
                            "Service Unavailable",
                            client.request_id
                        );
                        continue;
                    }

                    if (config.client_send_buffer_bytes > 0 &&
                        setsockopt(
                            client_fd,
                            SOL_SOCKET,
                            SO_SNDBUF,
                            &config.client_send_buffer_bytes,
                            sizeof(config.client_send_buffer_bytes)
                        ) == -1) {
                        metrics.incrementConnectionFailures();
                        logger.log({
                            LogLevel::Error,
                            "client_socket_configuration_failed",
                            client.request_id,
                            {},
                            client.peer_ip,
                            std::strerror(errno),
                            -1,
                            -1,
                            client.event_token
                        });
                        closeDescriptor(client_fd);
                        continue;
                    }

                    client.last_activity = Clock::now();

                    epoll_event client_event{};
                    client_event.events = EPOLLIN | EPOLLRDHUP;
                    client_event.data.u64 = client.event_token;

                    if (epollControl(
                            epoll_fd,
                            EPOLL_CTL_ADD,
                            client_fd,
                            &client_event
                        ) == -1) {
                        metrics.incrementConnectionFailures();
                        logger.log({
                            LogLevel::Error,
                            "client_registration_failed",
                            client.request_id,
                            {},
                            client.peer_ip,
                            std::strerror(errno),
                            -1,
                            -1,
                            client.event_token
                        });
                        closeDescriptor(client_fd);
                        continue;
                    }

                    registrations.emplace(
                        client.event_token,
                        EventRegistration{client_fd, EventKind::Client}
                    );
                    logger.log({
                        LogLevel::Debug,
                        "client_accepted",
                        client.request_id,
                        {},
                        client.peer_ip,
                        {},
                        -1,
                        -1,
                        client.event_token
                    });
                    clients.emplace(client_fd, std::move(client));
                    metrics.setActiveClientConnections(clients.size());
                }

                continue;
            }

            const auto registration_it = registrations.find(token);
            if (registration_it == registrations.end()) {
                continue;
            }

            const int fd = registration_it->second.fd;
            if (registration_it->second.kind == EventKind::Backend) {
                handleBackendEvent(
                    epoll_fd,
                    fd,
                    flags,
                    clients,
                    backends,
                    registrations,
                    config,
                    metrics,
                    logger
                );
                continue;
            }

            auto it = clients.find(fd);

            if (it == clients.end()) {
                continue;
            }

            ClientState& client = it->second;

            bool close_connection =
                (flags & (EPOLLERR | EPOLLHUP)) != 0;
            client.transport_error = close_connection;

            // Read until EAGAIN, EOF, or an error.
            // Also drain pending data on a half-close event.
            if (!close_connection &&
                !client.response_ready &&
                (flags & (EPOLLIN | EPOLLRDHUP))) {

                char buffer[1024];

                while (true) {
                    const ssize_t received = recv(
                        fd,
                        buffer,
                        sizeof(buffer),
                        0
                    );

                    if (received > 0) {
                        client.last_activity = Clock::now();
                        const auto chunk_size =
                            static_cast<std::size_t>(received);

                        client.input.append(
                            buffer,
                            chunk_size
                        );

                        // Parse after every received chunk.
                        processHttpRequest(
                            epoll_fd,
                            fd,
                            client,
                            clients,
                            backends,
                            registrations,
                            next_token,
                            rate_limiter,
                            jwt_revocations,
                            config,
                            metrics,
                            logger
                        );

                        if (client.input.size() > config.max_request_bytes &&
                            !client.response_ready) {
                            prepareResponse(
                                client,
                                413,
                                "Content Too Large",
                                "CloudShield: request too large.\n"
                            );
                        }

                        if (client.response_ready) {
                            break;
                        }

                        continue;
                    }

                    if (received == 0) {
                        client.read_closed = true;
                        if (client.input.empty()) {
                            client.transport_error = true;
                        }
                        break;
                    }

                    if (errno == EINTR) {
                        continue;
                    }

                    if (errno == EAGAIN ||
                        errno == EWOULDBLOCK) {
                        break;
                    }

                    client.transport_error = true;
                    logger.log({
                        LogLevel::Warn,
                        "client_receive_failed",
                        client.request_id,
                        client.request_method,
                        client.peer_ip,
                        std::strerror(errno),
                        -1,
                        -1,
                        client.event_token
                    });

                    close_connection = true;
                    break;
                }

                // Re-evaluate an incomplete request after EOF.
                if (!close_connection &&
                    client.read_closed &&
                    !client.response_ready &&
                    client.backend_fd == -1) {

                    if (client.input.empty()) {
                        close_connection = true;
                    } else {
                        processHttpRequest(
                            epoll_fd,
                            fd,
                            client,
                            clients,
                            backends,
                            registrations,
                            next_token,
                            rate_limiter,
                            jwt_revocations,
                            config,
                            metrics,
                            logger
                        );
                    }
                }
            }

            // Support partial writes on non-blocking sockets.
            if (!close_connection &&
                client.sent < client.output.size()) {

                while (client.sent < client.output.size()) {
                    const ssize_t sent = send(
                        fd,
                        client.output.data() + client.sent,
                        client.output.size() - client.sent,
                        MSG_NOSIGNAL
                    );

                    if (sent > 0) {
                        client.last_activity = Clock::now();
                        client.sent +=
                            static_cast<std::size_t>(sent);
                        continue;
                    }

                    if (sent == -1 && errno == EINTR) {
                        continue;
                    }

                    if (sent == -1 &&
                        (errno == EAGAIN ||
                         errno == EWOULDBLOCK)) {
                        metrics.incrementOutputBackpressureEvents();
                        break;
                    }

                    client.transport_error = true;
                    logger.log({
                        LogLevel::Warn,
                        "client_send_failed",
                        client.request_id,
                        client.request_method,
                        client.peer_ip,
                        std::strerror(errno),
                        -1,
                        -1,
                        client.event_token
                    });

                    close_connection = true;
                    break;
                }
            }

            // Every generated response uses Connection: close.
            if (!close_connection &&
                client.response_ready &&
                client.sent == client.output.size()) {
                close_connection = true;
            }

            if (!close_connection &&
                !updateInterest(epoll_fd, fd, client)) {
                metrics.incrementConnectionFailures();
                logger.log({
                    LogLevel::Error,
                    "client_epoll_update_failed",
                    client.request_id,
                    client.request_method,
                    client.peer_ip,
                    std::strerror(errno),
                    -1,
                    -1,
                    client.event_token
                });
                close_connection = true;
            }

            if (close_connection) {
                removeClient(
                    epoll_fd,
                    fd,
                    clients,
                    backends,
                    registrations,
                    metrics,
                    logger
                );
            }
        }
    }

    bool cleanup_ok = true;
    while (!clients.empty()) {
        cleanup_ok = removeClient(
            epoll_fd,
            clients.begin()->first,
            clients,
            backends,
            registrations,
            metrics,
            logger
        ) && cleanup_ok;
    }

    while (!backends.empty()) {
        cleanup_ok = closeBackend(
            epoll_fd,
            backends.begin()->first,
            backends,
            registrations,
            metrics
        ) && cleanup_ok;
    }

    if (!registrations.empty() || !clients.empty() || !backends.empty()) {
        logger.log({
            LogLevel::Error,
            "connection_cleanup_incomplete"
        });
        cleanup_ok = false;
    }

    cleanup_ok =
        removeEpollRegistration(epoll_fd, signal_fd) && cleanup_ok;
    cleanup_ok =
        removeEpollRegistration(epoll_fd, server_fd) && cleanup_ok;

    if (cleanup_ok) {
        std::cout << "CONNECTION_CLEANUP_OK\n";
        std::cout << "EPOLL_CLEANUP_OK\n";
    } else {
        exit_code = 1;
    }

    bool descriptors_closed = closeDescriptor(signal_fd);
    descriptors_closed = closeDescriptor(epoll_fd) && descriptors_closed;
    descriptors_closed = closeDescriptor(server_fd) && descriptors_closed;
    if (!descriptors_closed) {
        exit_code = 1;
    }

    if (!restoreSignalMask(previous_signal_mask)) {
        exit_code = 1;
    }

    return exit_code;
}
