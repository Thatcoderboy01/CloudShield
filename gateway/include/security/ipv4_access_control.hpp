#pragma once

#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace cloudshield::security {

enum class IpFilterMode {
    Disabled,
    Allowlist,
    Blocklist
};

bool isValidIpv4(std::string_view address);
IpFilterMode parseIpFilterMode(std::string_view mode);

class Ipv4AccessControl {
public:
    Ipv4AccessControl(
        IpFilterMode mode,
        const std::vector<std::string>& addresses
    );

    bool allows(std::string_view address) const;

private:
    IpFilterMode mode_;
    std::unordered_set<std::string> addresses_;
};

}  // namespace cloudshield::security
