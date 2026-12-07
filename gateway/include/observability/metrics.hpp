#pragma once

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace cloudshield::observability {

class Metrics {
public:
    // Metrics are owned and updated by the single-threaded gateway event loop.
    void recordHttpRequest(
        std::string_view method,
        int status,
        std::chrono::nanoseconds duration,
        std::chrono::steady_clock::time_point now =
            std::chrono::steady_clock::now()
    );
    void recordBackendResponse(std::chrono::nanoseconds duration);

    void incrementAcceptedConnections();
    void incrementConnectionFailures();
    void incrementBackendConnectionFailures();
    void incrementClientDisconnects();
    void incrementAuthenticationFailures();
    void incrementAuthorizationFailures();
    void incrementRateLimitRejections();
    void incrementBlockedIpRequests();
    void incrementJwtVerificationFailures();
    void incrementRevokedJwtRejections();
    void incrementTimeout(std::string_view kind);
    void incrementOutputBufferLimitRejections();
    void incrementOutputBackpressureEvents();
    void recordEpollWait(
        std::chrono::nanoseconds duration,
        std::size_t ready_events
    );

    void setConnectionDiagnostics(
        std::size_t active_clients,
        std::size_t active_backends,
        std::size_t input_buffer_bytes,
        std::size_t output_buffer_bytes,
        std::size_t maximum_client_output_bytes
    );
    void setActiveClientConnections(std::size_t active_clients);
    void setActiveBackendConnections(std::size_t active_backends);

    std::string renderPrometheus() const;

private:
    static constexpr std::size_t MethodCount = 8;
    static constexpr std::size_t StatusCount = 600;
    static constexpr std::size_t HistogramBucketCount = 13;
    static constexpr std::size_t RateWindowSeconds = 60;

    struct RateBucket {
        std::int64_t second = -1;
        std::uint64_t count = 0;
    };

    void incrementCounter(
        std::uint64_t& counter,
        std::uint64_t amount = 1
    );
    static std::size_t methodIndex(std::string_view method);
    static void observeHistogram(
        std::array<std::uint64_t, HistogramBucketCount>& buckets,
        std::uint64_t& count,
        double& sum_seconds,
        double& minimum_seconds,
        double& maximum_seconds,
        std::chrono::nanoseconds duration
    );

    std::uint64_t http_requests_total_ = 0;
    std::uint64_t http_requests_success_ = 0;
    std::uint64_t http_requests_failed_ = 0;
    std::array<std::uint64_t, MethodCount> requests_by_method_{};
    std::array<std::uint64_t, MethodCount> successful_by_method_{};
    std::array<std::uint64_t, MethodCount> failed_by_method_{};
    std::array<std::uint64_t, StatusCount> responses_by_status_{};
    std::array<std::uint64_t, HistogramBucketCount> request_latency_buckets_{};
    std::uint64_t request_latency_count_ = 0;
    double request_latency_sum_seconds_ = 0.0;
    double request_latency_min_seconds_ = 0.0;
    double request_latency_max_seconds_ = 0.0;
    std::array<std::uint64_t, HistogramBucketCount> backend_latency_buckets_{};
    std::uint64_t backend_latency_count_ = 0;
    double backend_latency_sum_seconds_ = 0.0;
    double backend_latency_min_seconds_ = 0.0;
    double backend_latency_max_seconds_ = 0.0;

    std::array<RateBucket, RateWindowSeconds> request_rate_buckets_{};

    std::uint64_t accepted_connections_total_ = 0;
    std::uint64_t connection_failures_total_ = 0;
    std::uint64_t backend_connection_failures_total_ = 0;
    std::uint64_t client_disconnects_total_ = 0;
    std::uint64_t authentication_failures_total_ = 0;
    std::uint64_t authorization_failures_total_ = 0;
    std::uint64_t rate_limit_rejections_total_ = 0;
    std::uint64_t blocked_ip_requests_total_ = 0;
    std::uint64_t jwt_verification_failures_total_ = 0;
    std::uint64_t revoked_jwt_rejections_total_ = 0;
    std::uint64_t backend_timeouts_total_ = 0;
    std::uint64_t client_timeouts_total_ = 0;
    std::uint64_t request_timeouts_total_ = 0;
    std::uint64_t output_buffer_limit_rejections_total_ = 0;
    std::uint64_t output_backpressure_events_total_ = 0;
    std::uint64_t epoll_wait_calls_total_ = 0;
    std::uint64_t epoll_ready_events_total_ = 0;
    double epoll_wait_duration_seconds_total_ = 0.0;

    std::size_t active_client_connections_ = 0;
    std::size_t active_backend_connections_ = 0;
    std::size_t input_buffer_bytes_ = 0;
    std::size_t output_buffer_bytes_ = 0;
    std::size_t maximum_client_output_bytes_ = 0;
};

}  // namespace cloudshield::observability
