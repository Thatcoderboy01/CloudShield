#!/usr/bin/env python3

import unittest
from urllib.parse import urlsplit

from benchmark_http import (
    distribute_sample_budget,
    format_authority,
    format_report_url,
    parse_environment_headers,
    request_target,
)


class BenchmarkHttpTests(unittest.TestCase):
    def test_environment_headers_reject_line_breaks(self):
        with self.assertRaisesRegex(ValueError, "line break"):
            parse_environment_headers(
                ["X-API-Key=BENCHMARK_KEY"],
                {"BENCHMARK_KEY": "test-key\r\nInjected: true"},
            )

    def test_environment_headers_accept_valid_secret_values(self):
        headers = parse_environment_headers(
            ["X-API-Key=BENCHMARK_KEY"],
            {"BENCHMARK_KEY": "test-key"},
        )
        self.assertEqual(headers, [("X-API-Key", "test-key")])

    def test_sample_budget_never_exceeds_configured_limit(self):
        sample_limits = distribute_sample_budget(2, 5)
        self.assertEqual(sample_limits, [1, 1, 0, 0, 0])
        self.assertEqual(sum(sample_limits), 2)

    def test_ipv6_authority_is_bracketed(self):
        parsed_url = urlsplit("http://[2001:db8::1]:8080/health")
        host = format_authority(parsed_url.hostname, parsed_url.port)
        self.assertEqual(host, "[2001:db8::1]:8080")

    def test_reported_url_preserves_query_string(self):
        parsed_url = urlsplit("http://localhost:8080/api/users?active=true")
        host = format_authority(parsed_url.hostname, parsed_url.port)
        target = request_target(parsed_url)
        self.assertEqual(
            format_report_url(host, target),
            "http://localhost:8080/api/users?active=true",
        )


if __name__ == "__main__":
    unittest.main()
