#pragma once

#include "http/http_request.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace cloudshield::observability {

bool isValidRequestId(std::string_view value);
std::optional<std::string> generateRequestId();
std::string selectRequestId(
    const cloudshield::http::HttpRequest& request,
    std::string_view generated_id
);

}  // namespace cloudshield::observability
