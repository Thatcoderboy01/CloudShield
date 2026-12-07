#!/usr/bin/env python3

import argparse
import json
import os
import random
import socket
import threading
import time
from urllib.parse import urlsplit


HEADER_NAME_CHARACTERS = frozenset(
    "!#$%&'*+-.^_`|~"
    "0123456789"
    "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    "abcdefghijklmnopqrstuvwxyz"
)


def process_sample(pid):
    try:
        with open(f"/proc/{pid}/stat", encoding="ascii") as stat_file:
            fields = stat_file.read().rsplit(")", 1)[1].split()
        ticks = os.sysconf("SC_CLK_TCK")
        cpu_seconds = (int(fields[11]) + int(fields[12])) / ticks
        with open(f"/proc/{pid}/status", encoding="ascii") as status_file:
            rss = next(
                (
                    int(line.split()[1]) * 1024
                    for line in status_file
                    if line.startswith("VmRSS:")
                ),
                0,
            )
        return cpu_seconds, rss
    except (OSError, ValueError, IndexError, StopIteration):
        return None


def validate_header(name, value):
    if not name or any(
        character not in HEADER_NAME_CHARACTERS for character in name
    ):
        raise ValueError("invalid request header name")
    if any(character in value for character in "\r\n"):
        raise ValueError("request header contains a line break")
    try:
        value.encode("latin-1")
    except UnicodeEncodeError as error:
        raise ValueError("request header value must be Latin-1") from error
    return name, value.strip()


def parse_headers(values):
    headers = []
    for value in values:
        name, separator, content = value.partition(":")
        if not separator:
            raise ValueError("invalid request header")
        headers.append(validate_header(name, content))
    return headers


def parse_environment_headers(assignments, environment):
    headers = []
    for assignment in assignments:
        name, separator, environment_name = assignment.partition("=")
        if (
            not separator
            or not name
            or not environment_name
            or environment_name not in environment
        ):
            raise ValueError("invalid or unset --header-env")
        headers.append(validate_header(name, environment[environment_name]))
    return headers


def distribute_sample_budget(total, worker_count):
    per_worker, remainder = divmod(total, worker_count)
    return [
        per_worker + int(worker_index < remainder)
        for worker_index in range(worker_count)
    ]


def request_target(parsed_url):
    target = parsed_url.path or "/"
    if parsed_url.query:
        target += "?" + parsed_url.query
    return target


def format_authority(hostname, port):
    authority = f"[{hostname}]" if ":" in hostname else hostname
    if port:
        authority += f":{port}"
    return authority


def format_report_url(host, target):
    return f"http://{host}{target}"


def request_once(address, port, path, host, headers, timeout):
    request = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}",
        "Connection: close",
    ]
    request.extend(f"{name}: {value}" for name, value in headers)
    payload = ("\r\n".join(request) + "\r\n\r\n").encode("latin-1")

    with socket.create_connection((address, port), timeout=timeout) as client:
        client.settimeout(timeout)
        client.sendall(payload)
        response = bytearray()
        while True:
            chunk = client.recv(65536)
            if not chunk:
                break
            response.extend(chunk)
            if len(response) > 64 * 1024 * 1024:
                raise ValueError("response exceeded the benchmark safety limit")
    first_line = bytes(response).partition(b"\r\n")[0].split()
    if len(first_line) < 2:
        raise ValueError("server returned a malformed response")
    return int(first_line[1])


def percentile(samples, value):
    if not samples:
        return 0.0
    samples.sort()
    index = min(len(samples) - 1, max(0, int((len(samples) - 1) * value)))
    return samples[index]


def main():
    parser = argparse.ArgumentParser(
        description="Bounded, dependency-free CloudShield HTTP benchmark client."
    )
    parser.add_argument("--url", required=True)
    parser.add_argument("--scenario", default="custom")
    parser.add_argument("--seconds", type=float, default=10.0)
    parser.add_argument("--concurrency", type=int, default=4)
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--max-latency-samples", type=int, default=100_000)
    parser.add_argument("--gateway-pid", type=int)
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        help="Request header NAME:VALUE (use only disposable test credentials).",
    )
    parser.add_argument(
        "--header-env",
        action="append",
        default=[],
        metavar="NAME=ENV",
        help="Set request header NAME from the named environment variable.",
    )
    arguments = parser.parse_args()
    if (
        arguments.seconds <= 0
        or arguments.concurrency <= 0
        or arguments.max_latency_samples <= 0
    ):
        parser.error("duration, concurrency and sample limit must be positive")

    parsed_url = urlsplit(arguments.url)
    if parsed_url.scheme != "http" or not parsed_url.hostname:
        parser.error("only an http:// URL is supported")
    try:
        port = parsed_url.port or 80
        headers = parse_headers(arguments.header)
        headers.extend(
            parse_environment_headers(arguments.header_env, os.environ)
        )
    except ValueError as error:
        parser.error(str(error))

    path = request_target(parsed_url)
    host = format_authority(parsed_url.hostname, parsed_url.port)

    start_event = threading.Event()
    stop_time = [None]
    sample_limits = distribute_sample_budget(
        arguments.max_latency_samples,
        arguments.concurrency,
    )
    results = [
        {
            "requests": 0,
            "errors": 0,
            "statuses": {},
            "latencies": [],
            "latency_sum": 0.0,
        }
        for _ in range(arguments.concurrency)
    ]

    def worker(worker_index):
        local = results[worker_index]
        sample_limit = sample_limits[worker_index]
        reservoir_random = random.Random(worker_index + time.time_ns())
        seen = 0
        start_event.wait()
        while time.monotonic() < stop_time[0]:
            started = time.monotonic()
            try:
                status = request_once(
                    parsed_url.hostname,
                    port,
                    path,
                    host,
                    headers,
                    arguments.timeout,
                )
                local["statuses"][status] = (
                    local["statuses"].get(status, 0) + 1
                )
                if status >= 400:
                    local["errors"] += 1
            except (OSError, ValueError, OverflowError):
                local["errors"] += 1
            elapsed = time.monotonic() - started
            local["requests"] += 1
            local["latency_sum"] += elapsed
            seen += 1
            if len(local["latencies"]) < sample_limit:
                local["latencies"].append(elapsed)
            elif sample_limit:
                selected = reservoir_random.randrange(seen)
                if selected < sample_limit:
                    local["latencies"][selected] = elapsed

    workers = [
        threading.Thread(target=worker, args=(index,), daemon=True)
        for index in range(arguments.concurrency)
    ]
    for thread in workers:
        thread.start()

    cpu_start = process_sample(arguments.gateway_pid) if arguments.gateway_pid else None
    started = time.monotonic()
    stop_time[0] = started + arguments.seconds
    start_event.set()
    peak_rss = cpu_start[1] if cpu_start else 0
    while time.monotonic() < stop_time[0]:
        if arguments.gateway_pid:
            sample = process_sample(arguments.gateway_pid)
            if sample:
                peak_rss = max(peak_rss, sample[1])
        time.sleep(0.1)
    for thread in workers:
        thread.join()
    finished = time.monotonic()
    cpu_end = process_sample(arguments.gateway_pid) if arguments.gateway_pid else None

    requests = sum(result["requests"] for result in results)
    errors = sum(result["errors"] for result in results)
    latency_sum = sum(result["latency_sum"] for result in results)
    statuses = {}
    samples = []
    for result in results:
        for status, count in result["statuses"].items():
            statuses[str(status)] = statuses.get(str(status), 0) + count
        samples.extend(result["latencies"])
    duration = finished - started
    cpu_percent = None
    if cpu_start and cpu_end:
        cpu_percent = round(
            max(0.0, cpu_end[0] - cpu_start[0]) / duration * 100.0,
            2,
        )

    report = {
        "scenario": arguments.scenario,
        "url": format_report_url(host, path),
        "duration_seconds": round(duration, 3),
        "concurrency": arguments.concurrency,
        "requests": requests,
        "requests_per_second": round(requests / duration, 2),
        "average_latency_ms": round(
            latency_sum / requests * 1000.0 if requests else 0.0,
            3,
        ),
        "p50_latency_ms": round(percentile(samples, 0.50) * 1000.0, 3),
        "p95_latency_ms": round(percentile(samples, 0.95) * 1000.0, 3),
        "p99_latency_ms": round(percentile(samples, 0.99) * 1000.0, 3),
        "error_count": errors,
        "error_rate": round(errors / requests if requests else 0.0, 6),
        "status_counts": statuses,
        "gateway_cpu_percent_of_one_core": cpu_percent,
        "gateway_peak_rss_bytes": peak_rss if arguments.gateway_pid else None,
        "latency_sample_count": len(samples),
        "latency_sample_limit": arguments.max_latency_samples,
    }
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
