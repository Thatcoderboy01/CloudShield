#include "security/ipv4_access_control.hpp"

#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

int main() {
    using cloudshield::security::IpFilterMode;
    using cloudshield::security::Ipv4AccessControl;
    using cloudshield::security::isValidIpv4;

    assert(isValidIpv4("127.0.0.1"));
    assert(isValidIpv4("192.0.2.10"));
    assert(!isValidIpv4("256.0.0.1"));
    assert(!isValidIpv4("127.0.0"));
    assert(!isValidIpv4("127.0.0.1/32"));
    assert(!isValidIpv4("localhost"));

    const Ipv4AccessControl allowlist(
        IpFilterMode::Allowlist,
        {"127.0.0.1"}
    );
    assert(allowlist.allows("127.0.0.1"));
    assert(!allowlist.allows("192.0.2.10"));
    assert(!allowlist.allows("invalid"));

    const Ipv4AccessControl blocklist(
        IpFilterMode::Blocklist,
        {"192.0.2.10"}
    );
    assert(!blocklist.allows("192.0.2.10"));
    assert(blocklist.allows("127.0.0.1"));

    bool invalid_config_rejected = false;
    try {
        const Ipv4AccessControl invalid(
            IpFilterMode::Allowlist,
            {"127.0.0.1/8"}
        );
        (void)invalid;
    } catch (const std::invalid_argument&) {
        invalid_config_rejected = true;
    }
    assert(invalid_config_rejected);

    std::cout << "IPv4 access-control tests passed\n";
    return 0;
}
