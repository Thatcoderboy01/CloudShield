#include "security/jwt.hpp"

#include <cassert>
#include <iostream>

int main() {
    using cloudshield::security::JwtRevocationStatus;
    using cloudshield::security::JwtRevocationStore;

    JwtRevocationStore store(2);
    assert(store.revoke("token-a", 200, 100) ==
           JwtRevocationStatus::Added);
    assert(store.revoke("token-a", 250, 100) ==
           JwtRevocationStatus::AlreadyRevoked);
    assert(store.revoke("token-b", 150, 100) ==
           JwtRevocationStatus::Added);
    assert(store.revoke("token-c", 300, 100) ==
           JwtRevocationStatus::CapacityReached);
    assert(store.isRevoked("token-a", 100));
    assert(store.isRevoked("token-b", 100));
    assert(!store.isRevoked("token-c", 100));

    assert(!store.isRevoked("token-b", 150));
    assert(store.size() == 1);
    assert(store.revoke("token-c", 300, 150) ==
           JwtRevocationStatus::Added);
    store.expire(200);
    assert(store.size() == 1);
    assert(store.isRevoked("token-c", 200));
    assert(!store.isRevoked("token-c", 300));
    assert(store.size() == 0);

    assert(store.revoke("bad:id", 400, 300) ==
           JwtRevocationStatus::InvalidIdentifier);
    assert(store.revoke("expired", 299, 300) ==
           JwtRevocationStatus::Expired);

    JwtRevocationStore disabled(0);
    assert(disabled.revoke("token-a", 400, 300) ==
           JwtRevocationStatus::CapacityReached);

    std::cout << "JWT revocation store tests passed.\n";
    return 0;
}
