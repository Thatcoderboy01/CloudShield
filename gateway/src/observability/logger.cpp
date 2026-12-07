#include "observability/logger.hpp"

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstring>
#include <poll.h>
#include <string_view>
#include <unistd.h>

namespace cloudshield::observability {
namespace {

class JsonLine {
public:
    bool append(std::string_view value) {
        if (value.size() > buffer_.size() - size_) {
            return false;
        }
        std::memcpy(buffer_.data() + size_, value.data(), value.size());
        size_ += value.size();
        return true;
    }

    bool appendNumber(std::int64_t value) {
        char number[32];
        const auto result =
            std::to_chars(number, number + sizeof(number), value);
        return result.ec == std::errc{} &&
            append(std::string_view(
                number,
                static_cast<std::size_t>(result.ptr - number)
            ));
    }

    bool appendUnsigned(std::uint64_t value) {
        char number[32];
        const auto result =
            std::to_chars(number, number + sizeof(number), value);
        return result.ec == std::errc{} &&
            append(std::string_view(
                number,
                static_cast<std::size_t>(result.ptr - number)
            ));
    }

    bool appendEscaped(std::string_view value, std::size_t maximum) {
        static constexpr char hex[] = "0123456789abcdef";
        const std::size_t length = value.size() < maximum
            ? value.size()
            : maximum;
        if (!append("\"")) {
            return false;
        }
        for (std::size_t i = 0; i < length; ++i) {
            const unsigned char character =
                static_cast<unsigned char>(value[i]);
            if (character == '"' || character == '\\') {
                if (!append("\\") ||
                    !append(std::string_view(
                        reinterpret_cast<const char*>(&value[i]),
                        1
                    ))) {
                    return false;
                }
            } else if (character < 32 || character >= 127) {
                const char escape[] = {
                    '\\', 'u', '0', '0',
                    hex[(character >> 4) & 0x0f],
                    hex[character & 0x0f]
                };
                if (!append(std::string_view(escape, sizeof(escape)))) {
                    return false;
                }
            } else if (!append(std::string_view(
                           reinterpret_cast<const char*>(&value[i]),
                           1
                       ))) {
                return false;
            }
        }
        return append("\"");
    }

    const char* data() const {
        return buffer_.data();
    }

    std::size_t size() const {
        return size_;
    }

private:
    std::array<char, 2048> buffer_{};
    std::size_t size_ = 0;
};

bool serialize(const LogRecord& record, JsonLine& line) {
    const auto timestamp = std::chrono::duration_cast<
        std::chrono::milliseconds
    >(std::chrono::system_clock::now().time_since_epoch()).count();

    if (!line.append("{\"timestamp\":") ||
        !line.appendNumber(timestamp) ||
        !line.append(",\"level\":") ||
        !line.appendEscaped(logLevelName(record.level), 8) ||
        !line.append(",\"event\":") ||
        !line.appendEscaped(record.event, 64)) {
        return false;
    }
    if (!record.request_id.empty() &&
        (!line.append(",\"request_id\":") ||
         !line.appendEscaped(record.request_id, 64))) {
        return false;
    }
    if (!record.method.empty() &&
        (!line.append(",\"method\":") ||
         !line.appendEscaped(record.method, 16))) {
        return false;
    }
    if (record.status >= 0 &&
        (!line.append(",\"status\":") ||
         !line.appendNumber(record.status))) {
        return false;
    }
    if (record.duration_ms >= 0 &&
        (!line.append(",\"duration_ms\":") ||
         !line.appendNumber(record.duration_ms))) {
        return false;
    }
    if (record.connection_id != 0 &&
        (!line.append(",\"connection_id\":") ||
         !line.appendUnsigned(record.connection_id))) {
        return false;
    }
    if (!record.client_ip.empty() &&
        (!line.append(",\"client_ip\":") ||
         !line.appendEscaped(record.client_ip, 45))) {
        return false;
    }
    if (!record.reason.empty() &&
        (!line.append(",\"reason\":") ||
         !line.appendEscaped(record.reason, 160))) {
        return false;
    }
    return line.append("}\n");
}

}  // namespace

bool parseLogLevel(std::string_view value, LogLevel& level) {
    if (value == "debug") {
        level = LogLevel::Debug;
    } else if (value == "info") {
        level = LogLevel::Info;
    } else if (value == "warn") {
        level = LogLevel::Warn;
    } else if (value == "error") {
        level = LogLevel::Error;
    } else {
        return false;
    }
    return true;
}

std::string_view logLevelName(LogLevel level) {
    switch (level) {
        case LogLevel::Debug: return "DEBUG";
        case LogLevel::Info: return "INFO";
        case LogLevel::Warn: return "WARN";
        case LogLevel::Error: return "ERROR";
    }
    return "ERROR";
}

StructuredLogger::StructuredLogger(LogLevel minimum_level, int output_fd)
    : minimum_level_(minimum_level),
      output_fd_(output_fd) {}

bool StructuredLogger::enabled(LogLevel level) const {
    return static_cast<int>(level) >= static_cast<int>(minimum_level_);
}

void StructuredLogger::log(const LogRecord& record) const noexcept {
    if (!enabled(record.level) || output_fd_ < 0) {
        return;
    }

    JsonLine line;
    if (!serialize(record, line)) {
        return;
    }

    pollfd output{output_fd_, POLLOUT, 0};
    int ready;
    do {
        ready = poll(&output, 1, 0);
    } while (ready == -1 && errno == EINTR);
    if (ready <= 0 || !(output.revents & POLLOUT)) {
        return;
    }

    ssize_t written;
    do {
        written = write(output_fd_, line.data(), line.size());
    } while (written == -1 && errno == EINTR);
    (void)written;
}

}  // namespace cloudshield::observability
