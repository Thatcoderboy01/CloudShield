#include "security/token_bucket.hpp"

#include <cassert>
#include <chrono>
#include <iostream>

int main() {
    using namespace std::chrono_literals;
    using cloudshield::security::TokenBucketLimiter;

    const TokenBucketLimiter::TimePoint start{};
    TokenBucketLimiter limiter(2.0, 2, 2, 10s);

    assert(limiter.consume("client-a", start).allowed);
    assert(limiter.consume("client-a", start).allowed);

    const auto rejected = limiter.consume("client-a", start);
    assert(!rejected.allowed);
    assert(rejected.retry_after == 500ms);

    assert(limiter.consume("client-a", start + 500ms).allowed);
    assert(!limiter.consume("client-a", start + 500ms).allowed);

    assert(limiter.consume("client-b", start).allowed);
    assert(limiter.consume("client-b", start).allowed);
    const auto full_map_rejection = limiter.consume("client-c", start);
    assert(!full_map_rejection.allowed);
    assert(limiter.entryCount() == 2);

    limiter.expire(start + 11s);
    assert(limiter.entryCount() == 0);
    assert(limiter.consume("client-c", start + 11s).allowed);

    TokenBucketLimiter disabled(0.0, 1, 1, 1s);
    assert(disabled.consume("client", start).allowed);
    assert(disabled.entryCount() == 0);

    TokenBucketLimiter very_slow(1e-320, 1, 1, 1s);
    assert(very_slow.consume("client", start).allowed);
    const auto long_retry = very_slow.consume("client", start);
    assert(!long_retry.allowed);
    assert(long_retry.retry_after == std::chrono::milliseconds::max());

    std::cout << "Token bucket tests passed\n";
    return 0;
}
