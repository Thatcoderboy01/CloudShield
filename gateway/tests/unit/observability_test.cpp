#include "observability/logger.hpp"
#include "observability/metrics.hpp"
#include "observability/request_id.hpp"

#include <cassert>
#include <chrono>
#include <fcntl.h>
#include <iostream>
#include <string>
#include <unistd.h>

#include <nlohmann/json.hpp>

namespace {

std::string readAvailable(int fd) {
    char buffer[4096];
    std::string result;
    while (true) {
        const ssize_t count = read(fd, buffer, sizeof(buffer));
        if (count > 0) {
            result.append(buffer, static_cast<std::size_t>(count));
            continue;
        }
        break;
    }
    return result;
}

}  // namespace

int main() {
    using namespace std::chrono_literals;
    using cloudshield::observability::Metrics;

    Metrics metrics;
    const auto now = std::chrono::steady_clock::now();
    metrics.recordHttpRequest("GET", 200, 5ms, now);
    metrics.recordHttpRequest("BREW", 401, 15ms, now);
    metrics.recordBackendResponse(25ms);
    metrics.incrementAcceptedConnections();
    metrics.incrementAuthenticationFailures();
    metrics.incrementAuthorizationFailures();
    metrics.incrementRateLimitRejections();
    metrics.incrementBlockedIpRequests();
    metrics.incrementJwtVerificationFailures();
    metrics.incrementRevokedJwtRejections();
    metrics.incrementTimeout("backend");
    metrics.incrementOutputBackpressureEvents();
    metrics.recordEpollWait(1ms, 2);
    metrics.setConnectionDiagnostics(3, 2, 64, 128, 96);

    const std::string exposition = metrics.renderPrometheus();
    assert(exposition.find("# TYPE cloudshield_http_requests_total counter\n") !=
           std::string::npos);
    assert(exposition.find("cloudshield_http_requests_total 2\n") !=
           std::string::npos);
    assert(exposition.find(
               "cloudshield_http_requests_by_method_total{method=\"OTHER\"} 1\n"
           ) != std::string::npos);
    assert(exposition.find(
               "cloudshield_http_responses_by_status_total{status=\"401\"} 1\n"
           ) != std::string::npos);
    assert(exposition.find(
               "cloudshield_http_request_duration_seconds_bucket{le=\"0.025\"} 2\n"
           ) != std::string::npos);
    assert(exposition.find(
               "cloudshield_http_request_latency_quantile_seconds{quantile=\"0.5\"} 0.005\n"
           ) != std::string::npos);
    assert(exposition.find("cloudshield_active_connections 3\n") !=
           std::string::npos);
    assert(exposition.find("cloudshield_backend_connections 2\n") !=
           std::string::npos);
    assert(exposition.find("cloudshield_output_buffer_bytes 128\n") !=
           std::string::npos);
    assert(exposition.find("cloudshield_input_buffer_bytes 64\n") !=
           std::string::npos);
    assert(exposition.find("cloudshield_auth_failures_total 1\n") !=
           std::string::npos);
    assert(exposition.find("cloudshield_revoked_jwt_rejections_total 1\n") !=
           std::string::npos);
    assert(exposition.find("client_ip") == std::string::npos);

    for (int i = 0; i < 10'000; ++i) {
        metrics.recordHttpRequest(
            "CUSTOM-METHOD-" + std::to_string(i),
            418,
            20ms,
            now
        );
    }
    const std::string bounded_exposition = metrics.renderPrometheus();
    assert(bounded_exposition.size() < 30'000);
    assert(bounded_exposition.find("CUSTOM-METHOD-") == std::string::npos);
    assert(bounded_exposition.find("cloudshield_http_requests_total 10002\n") !=
           std::string::npos);

    int descriptors[2]{};
    assert(pipe2(descriptors, O_NONBLOCK | O_CLOEXEC) == 0);
    cloudshield::observability::StructuredLogger logger(
        cloudshield::observability::LogLevel::Warn,
        descriptors[1]
    );
    logger.log({
        cloudshield::observability::LogLevel::Info,
        "filtered",
    });
    assert(readAvailable(descriptors[0]).empty());

    const std::string injected_value = "safe\"\n{\"level\":\"ERROR";
    logger.log({
        cloudshield::observability::LogLevel::Warn,
        "request_event",
        injected_value,
        "GET",
        "127.0.0.1",
        "malformed\ninput",
        400,
        12,
        42
    });
    const std::string log_line = readAvailable(descriptors[0]);
    assert(!log_line.empty());
    assert(log_line.back() == '\n');
    const auto parsed_log = nlohmann::json::parse(log_line);
    assert(parsed_log["level"] == "WARN");
    assert(parsed_log["request_id"] == injected_value);
    assert(parsed_log["method"] == "GET");
    assert(parsed_log["status"] == 400);
    assert(parsed_log["duration_ms"] == 12);
    assert(parsed_log["connection_id"] == 42);
    assert(parsed_log["reason"] == "malformed\ninput");
    assert(!parsed_log.contains("authorization"));
    assert(!parsed_log.contains("api_key"));

    close(descriptors[0]);
    close(descriptors[1]);

    cloudshield::observability::LogLevel level{};
    assert(cloudshield::observability::parseLogLevel("debug", level));
    assert(level == cloudshield::observability::LogLevel::Debug);
    assert(!cloudshield::observability::parseLogLevel("trace", level));

    const auto generated =
        cloudshield::observability::generateRequestId();
    const auto another =
        cloudshield::observability::generateRequestId();
    assert(generated.has_value());
    assert(another.has_value());
    assert(generated->size() == 32);
    assert(*generated != *another);
    assert(cloudshield::observability::isValidRequestId(*generated));
    assert(cloudshield::observability::isValidRequestId("client-id_123.x"));
    assert(!cloudshield::observability::isValidRequestId(""));
    assert(!cloudshield::observability::isValidRequestId("bad id"));
    assert(!cloudshield::observability::isValidRequestId("bad\nid"));
    assert(!cloudshield::observability::isValidRequestId(std::string(65, 'x')));

    cloudshield::http::HttpRequest request;
    request.headers["x-request-id"] = "valid-client-id";
    assert(cloudshield::observability::selectRequestId(
               request,
               *generated
           ) == "valid-client-id");
    request.headers["x-request-id"] = "invalid id";
    assert(cloudshield::observability::selectRequestId(
               request,
               *generated
           ) == *generated);
    request.headers["x-request-id"] = "first, second";
    request.duplicate_headers.insert("x-request-id");
    assert(cloudshield::observability::selectRequestId(
               request,
               *generated
           ) == *generated);

    std::cout << "Observability tests passed.\n";
    return 0;
}
