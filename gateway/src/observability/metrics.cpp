#include "observability/metrics.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <iomanip>
#include <limits>
#include <ostream>
#include <sstream>

namespace cloudshield::observability {
namespace {

constexpr std::array<double, 12> HistogramBounds{
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1,
    0.25, 0.5, 1.0, 2.5, 5.0, 10.0
};

constexpr std::array<std::string_view, 8> MethodNames{
    "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "OTHER"
};

double seconds(std::chrono::nanoseconds duration) {
    return std::max(
        0.0,
        std::chrono::duration<double>(duration).count()
    );
}

void writeHistogram(
    std::ostringstream& output,
    std::string_view name,
    std::string_view help,
    const std::array<std::uint64_t, 13>& buckets,
    std::uint64_t count,
    double sum
) {
    output << "# HELP " << name << ' ' << help << '\n'
           << "# TYPE " << name << " histogram\n";

    std::uint64_t cumulative = 0;
    for (std::size_t i = 0; i < HistogramBounds.size(); ++i) {
        cumulative += buckets[i];
        output << name << "_bucket{le=\"" << HistogramBounds[i]
               << "\"} " << cumulative << '\n';
    }
    cumulative += buckets.back();
    output << name << "_bucket{le=\"+Inf\"} " << cumulative << '\n'
           << name << "_sum " << sum << '\n'
           << name << "_count " << count << '\n';
}

double percentile(
    const std::array<std::uint64_t, 13>& buckets,
    std::uint64_t count,
    double quantile,
    double maximum
) {
    if (count == 0) {
        return 0.0;
    }

    const auto rank = static_cast<std::uint64_t>(
        std::ceil(quantile * static_cast<double>(count))
    );
    std::uint64_t cumulative = 0;
    for (std::size_t i = 0; i < buckets.size(); ++i) {
        cumulative += buckets[i];
        if (cumulative >= rank) {
            return i < HistogramBounds.size()
                ? HistogramBounds[i]
                : maximum;
        }
    }
    return maximum;
}

}  // namespace

void Metrics::incrementCounter(std::uint64_t& counter, std::uint64_t amount) {
    if (amount > std::numeric_limits<std::uint64_t>::max() - counter) {
        counter = std::numeric_limits<std::uint64_t>::max();
    } else {
        counter += amount;
    }
}

std::size_t Metrics::methodIndex(std::string_view method) {
    for (std::size_t i = 0; i + 1 < MethodNames.size(); ++i) {
        if (method == MethodNames[i]) {
            return i;
        }
    }
    return MethodNames.size() - 1;
}

void Metrics::observeHistogram(
    std::array<std::uint64_t, HistogramBucketCount>& buckets,
    std::uint64_t& count,
    double& sum_seconds,
    double& minimum_seconds,
    double& maximum_seconds,
    std::chrono::nanoseconds duration
) {
    const double observed = seconds(duration);
    std::size_t bucket = HistogramBounds.size();
    for (std::size_t i = 0; i < HistogramBounds.size(); ++i) {
        if (observed <= HistogramBounds[i]) {
            bucket = i;
            break;
        }
    }

    if (buckets[bucket] != std::numeric_limits<std::uint64_t>::max()) {
        ++buckets[bucket];
    }
    if (count == 0) {
        minimum_seconds = observed;
        maximum_seconds = observed;
    } else {
        minimum_seconds = std::min(minimum_seconds, observed);
        maximum_seconds = std::max(maximum_seconds, observed);
    }
    if (count != std::numeric_limits<std::uint64_t>::max()) {
        ++count;
    }
    sum_seconds += observed;
}

void Metrics::recordHttpRequest(
    std::string_view method,
    int status,
    std::chrono::nanoseconds duration,
    std::chrono::steady_clock::time_point now
) {
    incrementCounter(http_requests_total_);
    const std::size_t method_slot = methodIndex(method);
    incrementCounter(requests_by_method_[method_slot]);
    if (status >= 200 && status < 400) {
        incrementCounter(http_requests_success_);
        incrementCounter(successful_by_method_[method_slot]);
    } else {
        incrementCounter(http_requests_failed_);
        incrementCounter(failed_by_method_[method_slot]);
    }

    const std::size_t status_slot =
        status >= 100 && status < static_cast<int>(StatusCount)
            ? static_cast<std::size_t>(status)
            : 500;
    incrementCounter(responses_by_status_[status_slot]);
    observeHistogram(
        request_latency_buckets_,
        request_latency_count_,
        request_latency_sum_seconds_,
        request_latency_min_seconds_,
        request_latency_max_seconds_,
        duration
    );

    const auto current_second =
        std::chrono::duration_cast<std::chrono::seconds>(
            now.time_since_epoch()
        ).count();
    const std::size_t bucket_index =
        static_cast<std::size_t>(current_second) % RateWindowSeconds;
    RateBucket& bucket = request_rate_buckets_[bucket_index];
    if (bucket.second != current_second) {
        bucket.second = current_second;
        bucket.count = 0;
    }
    incrementCounter(bucket.count);
}

void Metrics::recordBackendResponse(std::chrono::nanoseconds duration) {
    observeHistogram(
        backend_latency_buckets_,
        backend_latency_count_,
        backend_latency_sum_seconds_,
        backend_latency_min_seconds_,
        backend_latency_max_seconds_,
        duration
    );
}

void Metrics::incrementAcceptedConnections() {
    incrementCounter(accepted_connections_total_);
}

void Metrics::incrementConnectionFailures() {
    incrementCounter(connection_failures_total_);
}

void Metrics::incrementBackendConnectionFailures() {
    incrementCounter(backend_connection_failures_total_);
}

void Metrics::incrementClientDisconnects() {
    incrementCounter(client_disconnects_total_);
}

void Metrics::incrementAuthenticationFailures() {
    incrementCounter(authentication_failures_total_);
}

void Metrics::incrementAuthorizationFailures() {
    incrementCounter(authorization_failures_total_);
}

void Metrics::incrementRateLimitRejections() {
    incrementCounter(rate_limit_rejections_total_);
}

void Metrics::incrementBlockedIpRequests() {
    incrementCounter(blocked_ip_requests_total_);
}

void Metrics::incrementJwtVerificationFailures() {
    incrementCounter(jwt_verification_failures_total_);
}

void Metrics::incrementRevokedJwtRejections() {
    incrementCounter(revoked_jwt_rejections_total_);
}

void Metrics::incrementTimeout(std::string_view kind) {
    if (kind == "backend") {
        incrementCounter(backend_timeouts_total_);
    } else if (kind == "client") {
        incrementCounter(client_timeouts_total_);
    } else if (kind == "request") {
        incrementCounter(request_timeouts_total_);
    }
}

void Metrics::incrementOutputBufferLimitRejections() {
    incrementCounter(output_buffer_limit_rejections_total_);
}

void Metrics::incrementOutputBackpressureEvents() {
    incrementCounter(output_backpressure_events_total_);
}

void Metrics::recordEpollWait(
    std::chrono::nanoseconds duration,
    std::size_t ready_events
) {
    incrementCounter(epoll_wait_calls_total_);
    incrementCounter(epoll_ready_events_total_, ready_events);
    epoll_wait_duration_seconds_total_ += seconds(duration);
}

void Metrics::setConnectionDiagnostics(
    std::size_t active_clients,
    std::size_t active_backends,
    std::size_t input_buffer_bytes,
    std::size_t output_buffer_bytes,
    std::size_t maximum_client_output_bytes
) {
    active_client_connections_ = active_clients;
    active_backend_connections_ = active_backends;
    input_buffer_bytes_ = input_buffer_bytes;
    output_buffer_bytes_ = output_buffer_bytes;
    maximum_client_output_bytes_ = maximum_client_output_bytes;
}

void Metrics::setActiveClientConnections(std::size_t active_clients) {
    active_client_connections_ = active_clients;
}

void Metrics::setActiveBackendConnections(std::size_t active_backends) {
    active_backend_connections_ = active_backends;
}

std::string Metrics::renderPrometheus() const {
    std::ostringstream output;
    output << std::setprecision(9);

    output << "# HELP cloudshield_http_requests_total Total completed HTTP requests.\n"
           << "# TYPE cloudshield_http_requests_total counter\n"
           << "cloudshield_http_requests_total " << http_requests_total_ << '\n'
           << "# HELP cloudshield_http_requests_success_total HTTP requests with 2xx or 3xx responses.\n"
           << "# TYPE cloudshield_http_requests_success_total counter\n"
           << "cloudshield_http_requests_success_total "
           << http_requests_success_ << '\n'
           << "# HELP cloudshield_http_requests_failed_total HTTP requests with non-2xx/3xx responses.\n"
           << "# TYPE cloudshield_http_requests_failed_total counter\n"
           << "cloudshield_http_requests_failed_total "
           << http_requests_failed_ << '\n'
           << "# HELP cloudshield_http_requests_by_method_total HTTP requests grouped by a bounded method set.\n"
           << "# TYPE cloudshield_http_requests_by_method_total counter\n";
    for (std::size_t i = 0; i < MethodNames.size(); ++i) {
        output << "cloudshield_http_requests_by_method_total{method=\""
               << MethodNames[i] << "\"} " << requests_by_method_[i] << '\n';
    }

    output << "# HELP cloudshield_http_requests_success_by_method_total Successful HTTP requests grouped by method.\n"
           << "# TYPE cloudshield_http_requests_success_by_method_total counter\n";
    for (std::size_t i = 0; i < MethodNames.size(); ++i) {
        output << "cloudshield_http_requests_success_by_method_total{method=\""
               << MethodNames[i] << "\"} " << successful_by_method_[i] << '\n';
    }

    output << "# HELP cloudshield_http_requests_failed_by_method_total Failed HTTP requests grouped by method.\n"
           << "# TYPE cloudshield_http_requests_failed_by_method_total counter\n";
    for (std::size_t i = 0; i < MethodNames.size(); ++i) {
        output << "cloudshield_http_requests_failed_by_method_total{method=\""
               << MethodNames[i] << "\"} " << failed_by_method_[i] << '\n';
    }

    output << "# HELP cloudshield_http_responses_by_status_total HTTP responses grouped by status code.\n"
           << "# TYPE cloudshield_http_responses_by_status_total counter\n";
    for (std::size_t status = 100; status < StatusCount; ++status) {
        if (responses_by_status_[status] != 0) {
            output << "cloudshield_http_responses_by_status_total{status=\""
                   << status << "\"} " << responses_by_status_[status] << '\n';
        }
    }

    writeHistogram(
        output,
        "cloudshield_http_request_duration_seconds",
        "Completed request latency in seconds, measured with a monotonic clock.",
        request_latency_buckets_,
        request_latency_count_,
        request_latency_sum_seconds_
    );
    output << "# HELP cloudshield_http_request_latency_min_seconds Minimum completed request latency in seconds.\n"
           << "# TYPE cloudshield_http_request_latency_min_seconds gauge\n"
           << "cloudshield_http_request_latency_min_seconds "
           << request_latency_min_seconds_ << '\n'
           << "# HELP cloudshield_http_request_latency_max_seconds Maximum completed request latency in seconds.\n"
           << "# TYPE cloudshield_http_request_latency_max_seconds gauge\n"
           << "cloudshield_http_request_latency_max_seconds "
           << request_latency_max_seconds_ << '\n'
           << "# HELP cloudshield_http_request_latency_average_seconds Average completed request latency in seconds.\n"
           << "# TYPE cloudshield_http_request_latency_average_seconds gauge\n"
           << "cloudshield_http_request_latency_average_seconds "
           << (request_latency_count_ == 0
                   ? 0.0
                   : request_latency_sum_seconds_ /
                         static_cast<double>(request_latency_count_))
           << '\n'
           << "# HELP cloudshield_http_request_latency_quantile_seconds Approximate latency quantiles from fixed histogram buckets.\n"
           << "# TYPE cloudshield_http_request_latency_quantile_seconds gauge\n";
    for (const auto& [quantile, label] :
         std::array<std::pair<double, std::string_view>, 4>{
             std::pair{0.50, "0.5"},
             std::pair{0.90, "0.9"},
             std::pair{0.95, "0.95"},
             std::pair{0.99, "0.99"}}) {
        output << "cloudshield_http_request_latency_quantile_seconds{quantile=\""
               << label << "\"} "
               << percentile(
                      request_latency_buckets_,
                      request_latency_count_,
                      quantile,
                      request_latency_max_seconds_
                  )
               << '\n';
    }

    output << "# HELP cloudshield_http_requests_per_second Mean requests per second over the trailing 60 seconds.\n"
           << "# TYPE cloudshield_http_requests_per_second gauge\n";
    const auto now_second =
        std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch()
        ).count();
    std::uint64_t recent_requests = 0;
    for (const RateBucket& bucket : request_rate_buckets_) {
        if (bucket.second >= now_second -
                static_cast<std::int64_t>(RateWindowSeconds - 1) &&
            bucket.second <= now_second) {
            recent_requests += bucket.count;
        }
    }
    output << "cloudshield_http_requests_per_second "
           << static_cast<double>(recent_requests) /
                  static_cast<double>(RateWindowSeconds)
           << '\n';

    output << "# HELP cloudshield_active_connections Current accepted client connections.\n"
           << "# TYPE cloudshield_active_connections gauge\n"
           << "cloudshield_active_connections "
           << active_client_connections_ << '\n'
           << "# HELP cloudshield_backend_connections Current backend connections.\n"
           << "# TYPE cloudshield_backend_connections gauge\n"
           << "cloudshield_backend_connections "
           << active_backend_connections_ << '\n'
           << "# HELP cloudshield_total_accepted_connections_total Total accepted TCP connections.\n"
           << "# TYPE cloudshield_total_accepted_connections_total counter\n"
           << "cloudshield_total_accepted_connections_total "
           << accepted_connections_total_ << '\n'
           << "# HELP cloudshield_connection_failures_total TCP connection setup and accept failures.\n"
           << "# TYPE cloudshield_connection_failures_total counter\n"
           << "cloudshield_connection_failures_total "
           << connection_failures_total_ << '\n'
           << "# HELP cloudshield_backend_connection_failures_total Backend connection failures.\n"
           << "# TYPE cloudshield_backend_connection_failures_total counter\n"
           << "cloudshield_backend_connection_failures_total "
           << backend_connection_failures_total_ << '\n'
           << "# HELP cloudshield_client_disconnects_total Client connections terminated by transport errors.\n"
           << "# TYPE cloudshield_client_disconnects_total counter\n"
           << "cloudshield_client_disconnects_total "
           << client_disconnects_total_ << '\n';

    output << "# HELP cloudshield_auth_failures_total Failed authentication attempts.\n"
           << "# TYPE cloudshield_auth_failures_total counter\n"
           << "cloudshield_auth_failures_total "
           << authentication_failures_total_ << '\n'
           << "# HELP cloudshield_authorization_failures_total Failed authorization checks.\n"
           << "# TYPE cloudshield_authorization_failures_total counter\n"
           << "cloudshield_authorization_failures_total "
           << authorization_failures_total_ << '\n'
           << "# HELP cloudshield_rate_limit_rejections_total Requests rejected by rate limiting.\n"
           << "# TYPE cloudshield_rate_limit_rejections_total counter\n"
           << "cloudshield_rate_limit_rejections_total "
           << rate_limit_rejections_total_ << '\n'
           << "# HELP cloudshield_blocked_ip_requests_total Connections rejected by the IP filter.\n"
           << "# TYPE cloudshield_blocked_ip_requests_total counter\n"
           << "cloudshield_blocked_ip_requests_total "
           << blocked_ip_requests_total_ << '\n'
           << "# HELP cloudshield_jwt_verification_failures_total JWT signature or claim verification failures.\n"
           << "# TYPE cloudshield_jwt_verification_failures_total counter\n"
           << "cloudshield_jwt_verification_failures_total "
           << jwt_verification_failures_total_ << '\n'
           << "# HELP cloudshield_revoked_jwt_rejections_total Rejections of revoked JWTs.\n"
           << "# TYPE cloudshield_revoked_jwt_rejections_total counter\n"
           << "cloudshield_revoked_jwt_rejections_total "
           << revoked_jwt_rejections_total_ << '\n'
           << "# HELP cloudshield_timeouts_total Gateway timeouts grouped by fixed timeout type.\n"
           << "# TYPE cloudshield_timeouts_total counter\n"
           << "cloudshield_timeouts_total{type=\"backend\"} "
           << backend_timeouts_total_ << '\n'
           << "cloudshield_timeouts_total{type=\"client\"} "
           << client_timeouts_total_ << '\n'
           << "cloudshield_timeouts_total{type=\"request\"} "
           << request_timeouts_total_ << '\n'
           << "# HELP cloudshield_output_buffer_limit_rejections_total Responses rejected for exceeding the configured output limit.\n"
           << "# TYPE cloudshield_output_buffer_limit_rejections_total counter\n"
           << "cloudshield_output_buffer_limit_rejections_total "
           << output_buffer_limit_rejections_total_ << '\n'
           << "# HELP cloudshield_output_backpressure_events_total Non-blocking output writes that reached EAGAIN.\n"
           << "# TYPE cloudshield_output_backpressure_events_total counter\n"
           << "cloudshield_output_backpressure_events_total "
           << output_backpressure_events_total_ << '\n';

    writeHistogram(
        output,
        "cloudshield_backend_response_duration_seconds",
        "Backend response latency in seconds, measured with a monotonic clock.",
        backend_latency_buckets_,
        backend_latency_count_,
        backend_latency_sum_seconds_
    );
    output << "# HELP cloudshield_backend_response_latency_min_seconds Minimum backend response latency in seconds.\n"
           << "# TYPE cloudshield_backend_response_latency_min_seconds gauge\n"
           << "cloudshield_backend_response_latency_min_seconds "
           << backend_latency_min_seconds_ << '\n'
           << "# HELP cloudshield_backend_response_latency_max_seconds Maximum backend response latency in seconds.\n"
           << "# TYPE cloudshield_backend_response_latency_max_seconds gauge\n"
           << "cloudshield_backend_response_latency_max_seconds "
           << backend_latency_max_seconds_ << '\n'
           << "# HELP cloudshield_open_file_descriptors Tracked gateway-owned file descriptors, excluding standard streams.\n"
           << "# TYPE cloudshield_open_file_descriptors gauge\n"
           << "cloudshield_open_file_descriptors "
           << 3 + active_client_connections_ + active_backend_connections_ << '\n'
           << "# HELP cloudshield_output_buffer_bytes Current bytes buffered for active client and backend output.\n"
           << "# TYPE cloudshield_output_buffer_bytes gauge\n"
           << "cloudshield_output_buffer_bytes " << output_buffer_bytes_ << '\n'
           << "# HELP cloudshield_max_client_output_buffer_bytes Largest active client response buffer.\n"
           << "# TYPE cloudshield_max_client_output_buffer_bytes gauge\n"
           << "cloudshield_max_client_output_buffer_bytes "
           << maximum_client_output_bytes_ << '\n'
           << "# HELP cloudshield_input_buffer_bytes Current bytes buffered from clients and backends.\n"
           << "# TYPE cloudshield_input_buffer_bytes gauge\n"
           << "cloudshield_input_buffer_bytes " << input_buffer_bytes_ << '\n'
           << "# HELP cloudshield_epoll_wait_calls_total Number of epoll_wait calls.\n"
           << "# TYPE cloudshield_epoll_wait_calls_total counter\n"
           << "cloudshield_epoll_wait_calls_total "
           << epoll_wait_calls_total_ << '\n'
           << "# HELP cloudshield_epoll_ready_events_total Number of events returned by epoll_wait.\n"
           << "# TYPE cloudshield_epoll_ready_events_total counter\n"
           << "cloudshield_epoll_ready_events_total "
           << epoll_ready_events_total_ << '\n'
           << "# HELP cloudshield_epoll_wait_duration_seconds_total Time spent in epoll_wait in seconds.\n"
           << "# TYPE cloudshield_epoll_wait_duration_seconds_total counter\n"
           << "cloudshield_epoll_wait_duration_seconds_total "
           << epoll_wait_duration_seconds_total_ << '\n';

    return output.str();
}

}  // namespace cloudshield::observability
