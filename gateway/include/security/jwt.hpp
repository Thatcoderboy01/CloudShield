#pragma once

#include <chrono>
#include <cstddef>
#include <queue>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace cloudshield::security {

inline constexpr std::size_t MAX_JWT_REVOCATION_ENTRIES = 100'000;

struct JwtVerificationKey {
    std::string kid;
    std::string secret;
};

struct RevokedJwt {
    std::string jti;
    long double expires_at_unix_seconds = 0;
};

struct JwtConfig {
    std::string secret;
    std::string issuer;
    std::string audience;
    std::chrono::seconds clock_skew{30};
    std::size_t max_token_bytes = 8192;
    std::vector<JwtVerificationKey> keys;
    std::size_t revocation_capacity = 0;
    std::vector<RevokedJwt> revoked_tokens;
};

struct JwtVerification {
    bool valid = false;
    std::vector<std::string> roles;
    std::string jti;
    long double expiration_unix_seconds = 0;
    long double revocation_expiration_unix_seconds = 0;
};

enum class JwtRevocationStatus {
    Added,
    AlreadyRevoked,
    Expired,
    InvalidIdentifier,
    CapacityReached
};

class JwtRevocationStore {
public:
    explicit JwtRevocationStore(std::size_t capacity);

    JwtRevocationStatus revoke(
        std::string_view jti,
        long double expires_at_unix_seconds,
        long double now_unix_seconds
    );
    bool isRevoked(std::string_view jti, long double now_unix_seconds);
    void expire(long double now_unix_seconds);
    std::size_t size() const;

private:
    struct ExpiryEntry {
        long double timestamp;
        std::string jti;
    };

    struct LaterExpiry {
        bool operator()(const ExpiryEntry& left, const ExpiryEntry& right) const;
    };

    std::size_t capacity_;
    std::unordered_map<std::string, long double> entries_;
    std::priority_queue<
        ExpiryEntry,
        std::vector<ExpiryEntry>,
        LaterExpiry
    > expirations_;
};

bool isValidJwtId(std::string_view jti);
bool isValidJwtConfiguration(
    const JwtConfig& config,
    bool require_verification_key
);

JwtVerification verifyJwt(
    std::string_view token,
    const JwtConfig& config,
    std::chrono::system_clock::time_point now =
        std::chrono::system_clock::now()
);

}  // namespace cloudshield::security
