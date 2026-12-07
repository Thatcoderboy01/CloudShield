#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "observability/logger.hpp"
#include "security/authentication.hpp"

struct TcpServerConfig {
    std::string listen_address = "0.0.0.0";
    std::uint16_t listen_port = 8080;
    std::string backend_address = "127.0.0.1";
    std::uint16_t backend_port = 3000;
    int client_send_buffer_bytes = 0;
    std::size_t max_clients = 1024;
    std::size_t max_backend_connections = 256;
    std::size_t max_request_bytes = 64 * 1024;
    std::size_t max_header_bytes = 16 * 1024;
    std::size_t max_output_bytes = 1024 * 1024;
    std::chrono::milliseconds client_idle_timeout{60'000};
    std::chrono::milliseconds backend_connect_timeout{5'000};
    std::chrono::milliseconds backend_response_timeout{30'000};
    std::chrono::milliseconds request_timeout{60'000};
    double rate_limit_per_second = 10.0;
    std::size_t rate_limit_burst = 20;
    std::size_t rate_limit_max_entries = 10'000;
    std::chrono::milliseconds rate_limit_entry_ttl{300'000};
    std::string ip_filter_mode = "off";
    std::vector<std::string> ip_filter_addresses;
    std::string metrics_path;
    cloudshield::observability::LogLevel log_level =
        cloudshield::observability::LogLevel::Info;
    std::string log_output = "stderr";
    cloudshield::security::AuthenticationConfig authentication;
};

int runTcpServer(const TcpServerConfig& config = {});