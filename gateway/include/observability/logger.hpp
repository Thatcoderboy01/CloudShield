#pragma once

#include <cstdint>
#include <string_view>

namespace cloudshield::observability {

enum class LogLevel {
    Debug,
    Info,
    Warn,
    Error
};

struct LogRecord {
    LogLevel level = LogLevel::Info;
    std::string_view event;
    std::string_view request_id;
    std::string_view method;
    std::string_view client_ip;
    std::string_view reason;
    int status = -1;
    std::int64_t duration_ms = -1;
    std::uint64_t connection_id = 0;

    LogRecord() = default;
    LogRecord(
        LogLevel record_level,
        std::string_view record_event,
        std::string_view record_request_id = {},
        std::string_view record_method = {},
        std::string_view record_client_ip = {},
        std::string_view record_reason = {},
        int record_status = -1,
        std::int64_t record_duration_ms = -1,
        std::uint64_t record_connection_id = 0
    )
        : level(record_level),
          event(record_event),
          request_id(record_request_id),
          method(record_method),
          client_ip(record_client_ip),
          reason(record_reason),
          status(record_status),
          duration_ms(record_duration_ms),
          connection_id(record_connection_id) {}
};

bool parseLogLevel(std::string_view value, LogLevel& level);
std::string_view logLevelName(LogLevel level);

class StructuredLogger {
public:
    explicit StructuredLogger(
        LogLevel minimum_level = LogLevel::Info,
        int output_fd = 2
    );

    bool enabled(LogLevel level) const;
    void log(const LogRecord& record) const noexcept;

private:
    LogLevel minimum_level_;
    int output_fd_;
};

}  // namespace cloudshield::observability
