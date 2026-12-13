#include "proxy/reverse_proxy.hpp"

#include <cerrno>
#include <cstring>

#include <fcntl.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>


#include <algorithm>
#include <cctype>
#include <string>
#include <unordered_set>


namespace cloudshield::proxy {

ConnectResult startBackendConnection(
    const char* address,
    std::uint16_t port
) {
    if (address == nullptr) {
        return {ConnectStatus::Failed, -1, EINVAL};
    }

    addrinfo hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* resolved = nullptr;
    const std::string service = std::to_string(port);
    const int resolve_result = getaddrinfo(address, service.c_str(), &hints, &resolved);
    if (resolve_result != 0) {
        return {ConnectStatus::Failed, -1, EINVAL};
    }

    int last_error = EINVAL;
    for (addrinfo* candidate = resolved;
         candidate != nullptr;
         candidate = candidate->ai_next) {
        int fd;
        do {
            fd = socket(
                candidate->ai_family,
                candidate->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                candidate->ai_protocol
            );
        } while (fd == -1 && errno == EINTR);

        if (fd == -1) {
            last_error = errno;
            continue;
        }

        if (connect(fd, candidate->ai_addr, candidate->ai_addrlen) == 0) {
            freeaddrinfo(resolved);
            return {ConnectStatus::Connected, fd, 0};
        }

        if (errno == EINPROGRESS || errno == EINTR) {
            freeaddrinfo(resolved);
            return {ConnectStatus::InProgress, fd, 0};
        }

        last_error = errno;
        close(fd);
    }

    freeaddrinfo(resolved);
    return {ConnectStatus::Failed, -1, last_error};
}


std::string buildBackendRequest(
    const cloudshield::http::HttpRequest& request
) {
    std::string output;

    output.reserve(
        request.method.size() +
        request.target.size() +
        request.body.size() + 256
    );

    output += request.method;
    output += " ";
    output += request.target;
    output += " HTTP/1.1\r\n";

    // Headers that must not be forwarded by a proxy.
    static const std::unordered_set<std::string> blocked = {
        "connection",
        "keep-alive",
        "authorization",
        "x-api-key",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "host",
        "content-length"
    };

    // Connection can nominate additional hop-by-hop headers.
    std::unordered_set<std::string> excluded = blocked;

    for (const auto& [name, value] : request.headers) {
        if (name == "connection") {
            std::string token;

            for (char ch : value) {
                if (ch == ',') {
                    if (!token.empty()) {
                        excluded.insert(token);
                        token.clear();
                    }
                } else if (!std::isspace(
                               static_cast<unsigned char>(ch))) {
                    token += static_cast<char>(
                        std::tolower(static_cast<unsigned char>(ch))
                    );
                }
            }

            if (!token.empty()) {
                excluded.insert(token);
            }
        }
    }

    for (const auto& [name, value] : request.headers) {
        if (excluded.contains(name)) {
            continue;
        }

        output += name;
        output += ": ";
        output += value;
        output += "\r\n";
    }

    output += "Host: 127.0.0.1\r\n";
    output += "Content-Length: ";
    output += std::to_string(request.body.size());
    output += "\r\n";
    output += "Connection: close\r\n";
    output += "\r\n";
    output += request.body;

    return output;
}


}  // namespace cloudshield::proxy