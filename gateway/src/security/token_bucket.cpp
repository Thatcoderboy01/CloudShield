#include "security/token_bucket.hpp"

#include <algorithm>
#include <cmath>
#include <stdexcept>

namespace cloudshield::security {

TokenBucketLimiter::TokenBucketLimiter(
    double tokens_per_second,
    std::size_t burst_capacity,
    std::size_t max_entries,
    std::chrono::milliseconds entry_ttl
)
    : tokens_per_second_(tokens_per_second),
      burst_capacity_(static_cast<double>(burst_capacity)),
      max_entries_(max_entries),
      entry_ttl_(entry_ttl) {
    if (!std::isfinite(tokens_per_second_) ||
        tokens_per_second_ < 0.0 ||
        burst_capacity == 0 ||
        max_entries_ == 0 ||
        entry_ttl_.count() <= 0) {
        throw std::invalid_argument("Invalid token bucket configuration");
    }
}

RateLimitDecision TokenBucketLimiter::consume(
    const std::string& key,
    TimePoint now
) {
    if (tokens_per_second_ == 0.0) {
        return {true, std::chrono::milliseconds{0}};
    }

    auto it = buckets_.find(key);
    if (it == buckets_.end()) {
        if (buckets_.size() >= max_entries_) {
            expire(now);
        }
        if (buckets_.size() >= max_entries_) {
            return {false, entry_ttl_};
        }
        it = buckets_.emplace(
            key,
            Bucket{burst_capacity_, now, now}
        ).first;
    }

    Bucket& bucket = it->second;
    if (now > bucket.last_refill) {
        const std::chrono::duration<double> elapsed =
            now - bucket.last_refill;
        bucket.tokens = std::min(
            burst_capacity_,
            bucket.tokens + elapsed.count() * tokens_per_second_
        );
        bucket.last_refill = now;
    }
    bucket.last_seen = now;

    if (bucket.tokens >= 1.0) {
        bucket.tokens -= 1.0;
        return {true, std::chrono::milliseconds{0}};
    }

    const double seconds_until_token =
        (1.0 - bucket.tokens) / tokens_per_second_;
    const double retry_milliseconds = seconds_until_token * 1000.0;
    if (!std::isfinite(retry_milliseconds) ||
        retry_milliseconds >= static_cast<double>(
                                  std::chrono::milliseconds::max().count()
                              )) {
        return {false, std::chrono::milliseconds::max()};
    }

    const auto retry_after = std::chrono::ceil<std::chrono::milliseconds>(
        std::chrono::duration<double, std::milli>(retry_milliseconds)
    );
    return {false, std::max(retry_after, std::chrono::milliseconds{1})};
}

void TokenBucketLimiter::expire(TimePoint now) {
    for (auto it = buckets_.begin(); it != buckets_.end();) {
        if (now >= it->second.last_seen &&
            now - it->second.last_seen >= entry_ttl_) {
            it = buckets_.erase(it);
        } else {
            ++it;
        }
    }
}

std::size_t TokenBucketLimiter::entryCount() const noexcept {
    return buckets_.size();
}

}  // namespace cloudshield::security
