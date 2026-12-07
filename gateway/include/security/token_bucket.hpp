#pragma once

#include <chrono>
#include <cstddef>
#include <string>
#include <unordered_map>

namespace cloudshield::security {

struct RateLimitDecision {
    bool allowed = false;
    std::chrono::milliseconds retry_after{0};
};

class TokenBucketLimiter {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;

    TokenBucketLimiter(
        double tokens_per_second,
        std::size_t burst_capacity,
        std::size_t max_entries,
        std::chrono::milliseconds entry_ttl
    );

    RateLimitDecision consume(const std::string& key, TimePoint now);
    void expire(TimePoint now);
    std::size_t entryCount() const noexcept;

private:
    struct Bucket {
        double tokens = 0.0;
        TimePoint last_refill;
        TimePoint last_seen;
    };

    double tokens_per_second_;
    double burst_capacity_;
    std::size_t max_entries_;
    std::chrono::milliseconds entry_ttl_;
    std::unordered_map<std::string, Bucket> buckets_;
};

}  // namespace cloudshield::security
