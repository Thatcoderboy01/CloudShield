#include "security/ipv4_access_control.hpp"

#include <arpa/inet.h>
#include <array>
#include <stdexcept>

namespace cloudshield::security {

bool isValidIpv4(std::string_view address) {
    std::array<unsigned char, 4> parsed{};
    const std::string owned(address);
    return inet_pton(AF_INET, owned.c_str(), parsed.data()) == 1;
}

IpFilterMode parseIpFilterMode(std::string_view mode) {
    if (mode == "off") {
        return IpFilterMode::Disabled;
    }
    if (mode == "allow") {
        return IpFilterMode::Allowlist;
    }
    if (mode == "block") {
        return IpFilterMode::Blocklist;
    }
    throw std::invalid_argument("IP filter mode must be off, allow, or block");
}

Ipv4AccessControl::Ipv4AccessControl(
    IpFilterMode mode,
    const std::vector<std::string>& addresses
)
    : mode_(mode) {
    for (const std::string& address : addresses) {
        if (!isValidIpv4(address)) {
            throw std::invalid_argument("Invalid IPv4 filter address");
        }
        addresses_.insert(address);
    }
}

bool Ipv4AccessControl::allows(std::string_view address) const {
    if (!isValidIpv4(address)) {
        return false;
    }

    const bool listed = addresses_.contains(std::string(address));
    switch (mode_) {
        case IpFilterMode::Disabled:
            return true;
        case IpFilterMode::Allowlist:
            return listed;
        case IpFilterMode::Blocklist:
            return !listed;
    }
    return false;
}

}  // namespace cloudshield::security
