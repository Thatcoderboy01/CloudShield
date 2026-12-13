#!/usr/bin/env python3

import os
import base64
import hashlib
import hmac
import json
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
import unittest


REQUEST = b"GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n"
AUTH_ENVIRONMENT_NAMES = (
    "CLOUDSHIELD_API_KEY",
    "CLOUDSHIELD_ADMIN_API_KEY",
    "CLOUDSHIELD_DEVELOPER_API_KEY",
    "CLOUDSHIELD_VIEWER_API_KEY",
    "CLOUDSHIELD_JWT_SECRET",
    "CLOUDSHIELD_JWT_KEYS",
    "CLOUDSHIELD_JWT_REVOKED",
)


def signed_jwt(secret, claims, algorithm="HS256", kid=None):
    encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=")
    header_value = {"alg": algorithm, "typ": "JWT"}
    if kid is not None:
        header_value["kid"] = kid
    header = encode(
        json.dumps(header_value, separators=(",", ":")).encode()
    )
    payload = encode(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = header + b"." + payload
    signature = hmac.new(
        secret.encode("ascii"),
        signing_input,
        hashlib.sha256,
    ).digest()
    return signing_input.decode("ascii") + "." + encode(signature).decode("ascii")


def read_request(connection):
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(4096)
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


class FakeBackend:
    def __init__(self, handler, expected_connections=1):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(expected_connections)
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.handler = handler
        self.expected_connections = expected_connections
        self.stop_event = threading.Event()
        self.condition = threading.Condition()
        self.accepted = 0
        self.closed = 0
        self.requests = []
        self.errors = []
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop_event.is_set():
            with self.condition:
                if self.accepted >= self.expected_connections:
                    return

            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return

            with connection:
                connection.settimeout(5)
                try:
                    request = read_request(connection)
                    if not request:
                        raise AssertionError("gateway sent no backend request")
                    with self.condition:
                        self.requests.append(request)
                        self.accepted += 1
                        self.condition.notify_all()
                    self.handler(connection)
                except Exception as error:
                    self.errors.append(error)
                finally:
                    with self.condition:
                        self.closed += 1
                        self.condition.notify_all()

    def wait_for(self, field, target, timeout=5):
        with self.condition:
            return self.condition.wait_for(
                lambda: getattr(self, field) >= target,
                timeout=timeout,
            )

    def stop(self):
        self.stop_event.set()
        self.listener.close()
        self.thread.join(timeout=2)
        if self.thread.is_alive():
            raise AssertionError("fake backend thread did not stop")
        if self.errors:
            raise AssertionError(f"fake backend failed: {self.errors[0]}")


class ConnectBacklogBlocker:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(0)
        self.port = self.listener.getsockname()[1]
        self.blocker = socket.create_connection(
            ("127.0.0.1", self.port),
            timeout=3,
        )

    def stop(self):
        self.blocker.close()
        self.listener.close()


class Gateway:
    def __init__(self, executable, backend_port, options=None, environment=None):
        options = options or {}
        if "--auth-mode" not in options:
            options = {"--auth-mode": "off", **options}
        process_environment = os.environ.copy()
        if environment:
            for name in AUTH_ENVIRONMENT_NAMES:
                process_environment.pop(name, None)
            process_environment.update(environment)
        self.process = subprocess.Popen(
            [
                executable,
                "--listen-address",
                "127.0.0.1",
                "--listen-port",
                "0",
                "--backend-address",
                "127.0.0.1",
                "--backend-port",
                str(backend_port),
                "--client-send-buffer-bytes",
                "4096",
                *[
                    argument
                    for option, value in options.items()
                    for argument in (option, str(value))
                ],
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env=process_environment,
        )

        self.output = ""
        self.return_code = None
        ready, _, _ = select.select([self.process.stdout], [], [], 5)
        if not ready:
            self.stop()
            raise AssertionError("gateway did not report its bound port")

        line = self.process.stdout.readline().strip()
        if not line.startswith("LISTENING_PORT="):
            self.stop()
            raise AssertionError(f"gateway failed to start: {line}\n{self.output}")

        self.output = line + "\n"
        self.port = int(line.partition("=")[2])
        self.baseline_fd_count = self.fd_count()
        self.baseline_epoll_count = self.epoll_registration_count()

    def fd_count(self):
        return len(os.listdir(f"/proc/{self.process.pid}/fd"))

    def epoll_registration_count(self):
        fd_dir = f"/proc/{self.process.pid}/fd"
        for descriptor in os.listdir(fd_dir):
            path = os.path.join(fd_dir, descriptor)
            try:
                if os.readlink(path) != "anon_inode:[eventpoll]":
                    continue
                with open(
                    f"/proc/{self.process.pid}/fdinfo/{descriptor}",
                    encoding="ascii",
                ) as info:
                    return sum(line.startswith("tfd:") for line in info)
            except FileNotFoundError:
                continue
        raise AssertionError("gateway epoll descriptor was not found")

    def wait_for_state(self, registrations, descriptors, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise AssertionError("gateway exited unexpectedly")
            try:
                if (
                    self.epoll_registration_count() == registrations
                    and self.fd_count() == descriptors
                ):
                    return
            except FileNotFoundError:
                pass
            time.sleep(0.01)
        raise AssertionError(
            "gateway resources did not settle: "
            f"epoll={self.epoll_registration_count()}, "
            f"fds={self.fd_count()}"
        )

    def stop(self):
        if self.return_code is not None:
            return self.return_code

        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
        try:
            self.return_code = self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            self.return_code = -1
        if self.process.stdout and not self.process.stdout.closed:
            self.output += self.process.stdout.read()
            self.process.stdout.close()
        return self.return_code


class NetworkLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.executable = os.path.abspath(sys.argv[1])

    def launch(self, backend, environment=None, **options):
        self.addCleanup(backend.stop)
        if "--auth-mode" not in options:
            options["--auth-mode"] = "off"
        gateway = Gateway(
            self.executable,
            backend.port,
            options,
            environment,
        )
        self.addCleanup(gateway.stop)
        self.assertEqual(gateway.baseline_epoll_count, 2)
        return gateway

    def connect_and_send(self, gateway):
        client = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        client.sendall(REQUEST)
        return client

    def connect_from(self, gateway, source_ip):
        client = socket.socket()
        client.settimeout(3)
        client.bind((source_ip, 0))
        client.connect(("127.0.0.1", gateway.port))
        return client

    def wait_for_backend_resources(self, gateway):
        gateway.wait_for_state(
            gateway.baseline_epoll_count + 2,
            gateway.baseline_fd_count + 2,
        )

    def wait_for_released_resources(self, gateway):
        gateway.wait_for_state(
            gateway.baseline_epoll_count,
            gateway.baseline_fd_count,
        )

    @staticmethod
    def read_response(client):
        response = bytearray()
        while True:
            chunk = client.recv(4096)
            if not chunk:
                return bytes(response)
            response.extend(chunk)

    @staticmethod
    def response_header(response, name):
        headers = response.partition(b"\r\n\r\n")[0].split(b"\r\n")[1:]
        expected = name.lower().encode("ascii") + b":"
        for header in headers:
            if header.lower().startswith(expected):
                return header.partition(b":")[2].strip().decode("ascii")
        return None

    def test_metrics_endpoint_is_disabled_by_default(self):
        backend = FakeBackend(lambda connection: None)
        gateway = self.launch(backend)
        client = socket.create_connection(("127.0.0.1", gateway.port), timeout=3)
        client.sendall(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        response = self.read_response(client)
        client.close()

        self.assertTrue(response.startswith(b"HTTP/1.1 404 Not Found\r\n"))
        self.assertIsNotNone(self.response_header(response, "X-Request-ID"))
        self.assertNotIn(b"cloudshield_http_requests_total", response)
        self.wait_for_released_resources(gateway)

    def test_metrics_configuration_requires_authentication_and_avoids_health(self):
        for metrics_path in ("/metrics", "/health"):
            result = subprocess.run(
                [
                    self.executable,
                    "--listen-address",
                    "127.0.0.1",
                    "--listen-port",
                    "0",
                    "--backend-address",
                    "127.0.0.1",
                    "--backend-port",
                    "3000",
                    "--metrics-path",
                    metrics_path,
                ],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("LISTENING_PORT=", result.stdout)

    def test_metrics_endpoint_requires_auth_and_reports_gateway_metrics(self):
        key = "metrics-api-key-0123456789abcdef0123456789"
        backend = FakeBackend(lambda connection: None)
        gateway = self.launch(
            backend,
            environment={"CLOUDSHIELD_API_KEY": key},
            **{
                "--auth-mode": "api-key",
                "--metrics-path": "/metrics",
            },
        )

        def send(path, api_key=None, request_id=None):
            headers = b""
            if api_key is not None:
                headers += b"X-API-Key: " + api_key.encode("ascii") + b"\r\n"
            if request_id is not None:
                headers += (
                    b"X-Request-ID: " + request_id.encode("ascii") + b"\r\n"
                )
            client = socket.create_connection(
                ("127.0.0.1", gateway.port),
                timeout=3,
            )
            client.sendall(
                b"GET " + path.encode("ascii")
                + b" HTTP/1.1\r\nHost: localhost\r\n"
                + headers + b"\r\n"
            )
            response = self.read_response(client)
            client.close()
            self.wait_for_released_resources(gateway)
            return response

        health = send("/health", request_id="phase5-health-check")
        self.assertTrue(health.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertEqual(
            self.response_header(health, "X-Request-ID"),
            "phase5-health-check",
        )

        denied = send("/metrics")
        self.assertTrue(denied.startswith(b"HTTP/1.1 401 Unauthorized\r\n"))
        self.assertIn(b"Cache-Control: no-store\r\n", denied)
        self.assertEqual(len(self.response_header(denied, "X-Request-ID")), 32)

        scraped = send("/metrics", api_key=key)
        self.assertTrue(scraped.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertIn(
            b"Content-Type: text/plain; version=0.0.4; charset=utf-8\r\n",
            scraped,
        )
        body = scraped.partition(b"\r\n\r\n")[2]
        self.assertIn(b"cloudshield_http_requests_total 2\n", body)
        self.assertIn(b"cloudshield_auth_failures_total 1\n", body)
        self.assertIn(b"cloudshield_active_connections 1\n", body)
        self.assertNotIn(key.encode("ascii"), body)
        self.assertEqual(len(self.response_header(scraped, "X-Request-ID")), 32)

        next_scrape = send("/metrics", api_key=key)
        next_body = next_scrape.partition(b"\r\n\r\n")[2]
        self.assertIn(b"cloudshield_http_requests_total 3\n", next_body)
        self.assertEqual(gateway.stop(), 0)
        self.assertNotIn(key, gateway.output)

    def test_request_ids_are_validated_returned_and_forwarded(self):
        def respond(connection):
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )

        backend = FakeBackend(respond, expected_connections=3)
        gateway = self.launch(backend)
        request_headers = (
            b"X-Request-ID: valid-client-id\r\n",
            b"X-Request-ID: invalid id\r\n",
            b"X-Request-ID: duplicate-one\r\n"
            b"X-Request-ID: duplicate-two\r\n",
        )
        expected_ids = ["valid-client-id", None, None]

        for index, (headers, expected_id) in enumerate(
            zip(request_headers, expected_ids),
            start=1,
        ):
            client = socket.create_connection(
                ("127.0.0.1", gateway.port),
                timeout=3,
            )
            client.sendall(
                b"GET /api/hello HTTP/1.1\r\nHost: localhost\r\n"
                + headers + b"\r\n"
            )
            self.assertTrue(backend.wait_for("accepted", index), backend.errors)
            response = self.read_response(client)
            client.close()
            returned_id = self.response_header(response, "X-Request-ID")
            self.assertTrue(response.startswith(b"HTTP/1.1 200 OK\r\n"))
            self.assertIsNotNone(returned_id)
            self.assertIn(
                b"x-request-id: " + returned_id.encode("ascii") + b"\r\n",
                backend.requests[index - 1].lower(),
            )
            if expected_id is None:
                self.assertEqual(len(returned_id), 32)
                self.assertNotIn(returned_id.encode("ascii"), headers)
            else:
                self.assertEqual(returned_id, expected_id)
            self.wait_for_released_resources(gateway)

        self.assertEqual(gateway.stop(), 0)
    def test_maximum_concurrent_clients_rejects_and_recovers(self):
        backend = FakeBackend(lambda connection: None)
        gateway = self.launch(backend, **{"--max-clients": 1})
        first = socket.create_connection(("127.0.0.1", gateway.port), timeout=3)
        gateway.wait_for_state(
            gateway.baseline_epoll_count + 1,
            gateway.baseline_fd_count + 1,
        )

        rejected = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        response = self.read_response(rejected)
        rejected.close()
        self.assertTrue(response.startswith(b"HTTP/1.1 503 Service Unavailable\r\n"))
        gateway.wait_for_state(
            gateway.baseline_epoll_count + 1,
            gateway.baseline_fd_count + 1,
        )

        first.close()
        self.wait_for_released_resources(gateway)
        recovered = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        recovered.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        response = self.read_response(recovered)
        recovered.close()
        self.assertTrue(response.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.wait_for_released_resources(gateway)
        self.assertEqual(gateway.stop(), 0)
        self.assertIn('"event":"client-connection-limit"', gateway.output)

    def test_maximum_backend_connections_rejects_and_recovers(self):
        backend_eof = threading.Event()

        def wait_for_gateway_close(connection):
            while connection.recv(4096):
                pass
            backend_eof.set()

        backend = FakeBackend(wait_for_gateway_close, expected_connections=1)
        gateway = self.launch(backend, **{"--max-backends": 1})
        first = self.connect_and_send(gateway)
        self.assertTrue(backend.wait_for("accepted", 1))
        self.wait_for_backend_resources(gateway)

        second = self.connect_and_send(gateway)
        response = self.read_response(second)
        second.close()
        self.assertTrue(response.startswith(b"HTTP/1.1 503 Service Unavailable\r\n"))
        gateway.wait_for_state(
            gateway.baseline_epoll_count + 2,
            gateway.baseline_fd_count + 2,
        )

        first.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_LINGER,
            struct.pack("ii", 1, 0),
        )
        first.close()
        self.assertTrue(backend_eof.wait(3))
        self.wait_for_released_resources(gateway)
        self.assertEqual(gateway.stop(), 0)
        self.assertIn('"event":"backend-connection-limit"', gateway.output)

    def test_oversized_request_and_headers_return_distinct_statuses(self):
        backend = FakeBackend(lambda connection: None)
        gateway = self.launch(
            backend,
            **{"--max-request-bytes": 256, "--max-header-bytes": 128},
        )

        body_client = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        body_client.sendall(
            b"POST /api/data HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Content-Length: 300\r\n\r\n"
        )
        response = self.read_response(body_client)
        body_client.close()
        self.assertTrue(response.startswith(b"HTTP/1.1 413 Content Too Large\r\n"))

        header_client = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        header_client.sendall(
            b"GET /health HTTP/1.1\r\nHost: localhost\r\n"
            b"X-Large: " + b"a" * 150
        )
        response = self.read_response(header_client)
        header_client.close()
        self.assertTrue(
            response.startswith(
                b"HTTP/1.1 431 Request Header Fields Too Large\r\n"
            )
        )
        self.wait_for_released_resources(gateway)

    def test_backend_connection_timeout_returns_504(self):
        backend = ConnectBacklogBlocker()
        gateway = self.launch(
            backend,
            **{
                "--backend-connect-ms": 150,
                "--backend-response-ms": 1500,
                "--request-timeout-ms": 1500,
                "--client-idle-ms": 3000,
            },
        )
        client = self.connect_and_send(gateway)
        response = self.read_response(client)
        client.close()
        self.assertTrue(response.startswith(b"HTTP/1.1 504 Gateway Timeout\r\n"))
        self.wait_for_released_resources(gateway)

    def test_backend_response_timeout_returns_504_and_recovers(self):
        requests_seen = 0

        def delayed_then_successful(connection):
            nonlocal requests_seen
            requests_seen += 1
            if requests_seen == 1:
                while connection.recv(4096):
                    pass
                return
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )

        backend = FakeBackend(
            delayed_then_successful,
            expected_connections=2,
        )
        gateway = self.launch(
            backend,
            **{
                "--backend-response-ms": 150,
                "--request-timeout-ms": 2000,
            },
        )
        first = self.connect_and_send(gateway)
        first_response = self.read_response(first)
        first.close()
        self.assertTrue(
            first_response.startswith(b"HTTP/1.1 504 Gateway Timeout\r\n")
        )
        self.wait_for_released_resources(gateway)
        self.assertEqual(gateway.stop(), 0)
        self.assertIn('"event":"backend-timeout"', gateway.output)

        second_gateway = Gateway(
            self.executable,
            backend.port,
            {"--backend-response-ms": 150, "--request-timeout-ms": 2000},
        )
        self.addCleanup(second_gateway.stop)
        second = self.connect_and_send(second_gateway)
        second_response = self.read_response(second)
        second.close()
        self.assertTrue(second_response.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.wait_for_released_resources(second_gateway)

    def test_client_idle_and_overall_request_timeouts(self):
        backend = FakeBackend(lambda connection: None)
        idle_gateway = self.launch(
            backend,
            **{"--client-idle-ms": 150, "--request-timeout-ms": 1000},
        )

        idle = socket.create_connection(
            ("127.0.0.1", idle_gateway.port),
            timeout=3,
        )
        self.assertEqual(self.read_response(idle), b"")
        idle.close()
        self.wait_for_released_resources(idle_gateway)
        self.assertEqual(idle_gateway.stop(), 0)

        request_backend = FakeBackend(lambda connection: None)
        request_gateway = self.launch(
            request_backend,
            **{
                "--client-idle-ms": 2000,
                "--request-timeout-ms": 150,
            },
        )
        partial = socket.create_connection(
            ("127.0.0.1", request_gateway.port),
            timeout=3,
        )
        partial.sendall(b"GET /health HTTP/1.1\r\nHost:")
        response = self.read_response(partial)
        partial.close()
        self.assertTrue(
            response.startswith(b"HTTP/1.1 408 Request Timeout\r\n")
        )
        self.wait_for_released_resources(request_gateway)

    def test_backend_output_buffer_limit_returns_502(self):
        def oversized_response(connection):
            body = b"x" * 512
            connection.sendall(
                b"HTTP/1.1 200 OK\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                + body
            )

        backend = FakeBackend(oversized_response)
        gateway = self.launch(
            backend,
            **{"--max-output-bytes": 256},
        )
        client = self.connect_and_send(gateway)
        response = self.read_response(client)
        client.close()
        self.assertTrue(response.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"))
        self.wait_for_released_resources(gateway)

    def test_rate_limit_returns_429_and_retry_after(self):
        backend = FakeBackend(lambda connection: None)
        gateway = self.launch(
            backend,
            **{"--rate-per-second": 1, "--rate-burst": 1},
        )

        first = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        first.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertTrue(self.read_response(first).startswith(b"HTTP/1.1 200 OK\r\n"))
        first.close()

        second = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        second.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        response = self.read_response(second)
        second.close()
        self.assertTrue(response.startswith(b"HTTP/1.1 429 Too Many Requests\r\n"))
        self.assertIn(b"Retry-After: 1\r\n", response)

        time.sleep(1.05)
        recovered = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        recovered.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertTrue(
            self.read_response(recovered).startswith(b"HTTP/1.1 200 OK\r\n")
        )
        recovered.close()
        self.wait_for_released_resources(gateway)
        self.assertEqual(gateway.stop(), 0)
        self.assertIn('"event":"rate-limit-violation"', gateway.output)

    def test_ipv4_allowlist_and_blocklist_filter_actual_peer(self):
        backend = FakeBackend(lambda connection: None)
        allowlisted = self.launch(
            backend,
            **{
                "--ip-filter-mode": "allow",
                "--ip-filter-addresses": "127.0.0.1",
            },
        )
        allowed_client = self.connect_from(allowlisted, "127.0.0.1")
        allowed_client.sendall(
            b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n"
        )
        self.assertTrue(
            self.read_response(allowed_client).startswith(b"HTTP/1.1 200 OK\r\n")
        )
        allowed_client.close()

        denied_client = self.connect_from(allowlisted, "127.0.0.2")
        denied_response = self.read_response(denied_client)
        denied_client.close()
        self.assertTrue(denied_response.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
        self.wait_for_released_resources(allowlisted)
        self.assertEqual(allowlisted.stop(), 0)
        self.assertIn('"event":"blocked-ip"', allowlisted.output)

        blocked = Gateway(
            self.executable,
            backend.port,
            {
                "--ip-filter-mode": "block",
                "--ip-filter-addresses": "127.0.0.1",
            },
        )
        self.addCleanup(blocked.stop)
        self.assertEqual(blocked.baseline_epoll_count, 2)
        blocked_client = self.connect_from(blocked, "127.0.0.1")
        blocked_response = self.read_response(blocked_client)
        blocked_client.close()
        self.assertTrue(
            blocked_response.startswith(b"HTTP/1.1 403 Forbidden\r\n")
        )
        self.assertEqual(blocked.stop(), 0)

    def test_invalid_ip_configuration_fails_before_listening(self):
        result = subprocess.run(
            [
                self.executable,
                "--listen-address",
                "127.0.0.1",
                "--listen-port",
                "0",
                "--ip-filter-mode",
                "allow",
                "--ip-filter-addresses",
                "127.0.0.1/8",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("Invalid gateway configuration", result.stderr)

    def test_authentication_modes_require_runtime_secrets(self):
        environment = os.environ.copy()
        for name in AUTH_ENVIRONMENT_NAMES:
            environment.pop(name, None)

        for mode in ("api-key", "jwt"):
            result = subprocess.run(
                [
                    self.executable,
                    "--listen-address",
                    "127.0.0.1",
                    "--listen-port",
                    "0",
                    "--auth-mode",
                    mode,
                ],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
                env=environment,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("Invalid gateway configuration", result.stderr)
            self.assertNotIn("LISTENING_PORT=", result.stdout)

    def test_jwt_runtime_key_configuration_is_validated(self):
        strong_secret = "startup-validation-secret-at-least-32-bytes"
        invalid_configurations = (
            {
                "CLOUDSHIELD_JWT_KEYS":
                    f"same={strong_secret},same={strong_secret}",
            },
            {
                "CLOUDSHIELD_JWT_KEYS": f"weak=short",
            },
            {
                "CLOUDSHIELD_JWT_SECRET": strong_secret,
                "CLOUDSHIELD_JWT_KEYS": f"key={strong_secret}",
            },
            {
                "CLOUDSHIELD_JWT_SECRET": strong_secret,
                "CLOUDSHIELD_JWT_REVOKED": "token-id:1900000000",
            },
        )
        for configured_values in invalid_configurations:
            environment = os.environ.copy()
            for name in AUTH_ENVIRONMENT_NAMES:
                environment.pop(name, None)
            environment.update(configured_values)
            result = subprocess.run(
                [
                    self.executable,
                    "--listen-address",
                    "127.0.0.1",
                    "--listen-port",
                    "0",
                    "--auth-mode",
                    "jwt",
                ],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
                env=environment,
            )
            self.assertEqual(result.returncode, 2)
            self.assertNotIn("LISTENING_PORT=", result.stdout)

    def test_rbac_policies_override_public_prefixes(self):
        viewer_key = "public-prefix-viewer-key-at-least-32-bytes"
        admin_key = "public-prefix-admin-key-at-least-32-bytes"

        def respond(connection):
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )

        backend = FakeBackend(respond, expected_connections=3)
        gateway = self.launch(
            backend,
            environment={
                "CLOUDSHIELD_VIEWER_API_KEY": viewer_key,
                "CLOUDSHIELD_ADMIN_API_KEY": admin_key,
            },
            **{
                "--auth-mode": "api-key",
                "--auth-protected-routes": "/",
                "--auth-public-routes": "/api/",
                "--route-role": "/api/secure=admin",
                "--route-method-role":
                    "DELETE:/api/users=admin",
            },
        )

        def send(method, path, key=None):
            authorization = (
                b""
                if key is None
                else b"X-API-Key: " + key.encode("ascii") + b"\r\n"
            )
            client = socket.create_connection(
                ("127.0.0.1", gateway.port),
                timeout=3,
            )
            client.sendall(
                f"{method} {path} HTTP/1.1\r\nHost: localhost\r\n".encode(
                    "ascii"
                )
                + authorization
                + b"\r\n"
            )
            response = self.read_response(client)
            client.close()
            self.wait_for_released_resources(gateway)
            return response

        public = send("GET", "/api/open")
        self.assertTrue(public.startswith(b"HTTP/1.1 200 OK\r\n"))

        self.assertTrue(
            send("DELETE", "/api/users").startswith(
                b"HTTP/1.1 401 Unauthorized\r\n"
            )
        )
        self.assertTrue(
            send("DELETE", "/api/users", viewer_key).startswith(
                b"HTTP/1.1 403 Forbidden\r\n"
            )
        )
        self.assertTrue(
            send("PUT", "/api/users", admin_key).startswith(
                b"HTTP/1.1 403 Forbidden\r\n"
            )
        )
        deleted = send("DELETE", "/api/users", admin_key)
        self.assertTrue(deleted.startswith(b"HTTP/1.1 200 OK\r\n"))

        self.assertTrue(
            send("GET", "/api/secure").startswith(
                b"HTTP/1.1 401 Unauthorized\r\n"
            )
        )
        self.assertTrue(
            send("GET", "/api/secure", viewer_key).startswith(
                b"HTTP/1.1 403 Forbidden\r\n"
            )
        )
        secured = send("GET", "/api/secure", admin_key)
        self.assertTrue(secured.startswith(b"HTTP/1.1 200 OK\r\n"))

        self.assertTrue(
            send("GET", "/private").startswith(
                b"HTTP/1.1 401 Unauthorized\r\n"
            )
        )
        health = send("GET", "/health")
        self.assertTrue(health.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertEqual(len(backend.requests), 3)
        self.assertEqual(gateway.stop(), 0)
        self.assertNotIn(viewer_key, gateway.output)
        self.assertNotIn(admin_key, gateway.output)

    def test_api_key_authentication_public_route_and_backend_header_stripping(self):
        key = "test-api-key-0123456789abcdef0123456789"
        admin_key = "test-admin-api-key-0123456789abcdef"

        def respond(connection):
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )

        backend = FakeBackend(respond, expected_connections=2)
        gateway = self.launch(
            backend,
            environment={
                "CLOUDSHIELD_API_KEY": key,
                "CLOUDSHIELD_ADMIN_API_KEY": admin_key,
            },
            **{
                "--auth-mode": "api-key",
                "--route-role": "/api/admin=admin",
            },
        )

        for headers in (
            b"",
            b"X-API-Key: invalid\r\n",
            b"X-API-Key: invalid key\r\n",
            b"X-API-Key: " + key.encode("ascii") + b"\r\n"
            b"x-api-key: " + key.encode("ascii") + b"\r\n",
        ):
            client = socket.create_connection(
                ("127.0.0.1", gateway.port),
                timeout=3,
            )
            client.sendall(
                b"GET /api/hello HTTP/1.1\r\nHost: localhost\r\n"
                + headers
                + b"\r\n"
            )
            response = self.read_response(client)
            client.close()
            self.assertTrue(response.startswith(b"HTTP/1.1 401 Unauthorized\r\n"))
            self.assertIn(b"Cache-Control: no-store\r\n", response)
            self.wait_for_released_resources(gateway)

        public = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        public.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        public_response = self.read_response(public)
        public.close()
        self.assertTrue(public_response.startswith(b"HTTP/1.1 200 OK\r\n"))

        authenticated = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        authenticated.sendall(
            b"GET /api/hello HTTP/1.1\r\nHost: localhost\r\n"
            b"X-API-Key: " + key.encode("ascii") + b"\r\n\r\n"
        )
        self.assertTrue(backend.wait_for("accepted", 1), backend.errors)
        authenticated_response = self.read_response(authenticated)
        authenticated.close()
        self.assertTrue(
            authenticated_response.startswith(b"HTTP/1.1 200 OK\r\n")
        )
        self.assertIn(b"X-Content-Type-Options: nosniff\r\n", authenticated_response)
        self.assertIn(b"Referrer-Policy: no-referrer\r\n", authenticated_response)
        self.assertEqual(len(backend.requests), 1)
        self.assertNotIn(b"X-API-Key:", backend.requests[0])
        self.wait_for_released_resources(gateway)

        roleless = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        roleless.sendall(
            b"GET /api/admin/users HTTP/1.1\r\nHost: localhost\r\n"
            b"X-API-Key: " + key.encode("ascii") + b"\r\n\r\n"
        )
        forbidden = self.read_response(roleless)
        roleless.close()
        self.assertTrue(forbidden.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
        self.wait_for_released_resources(gateway)

        administrator = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        administrator.sendall(
            b"GET /api/admin/users HTTP/1.1\r\nHost: localhost\r\n"
            b"X-API-Key: " + admin_key.encode("ascii") + b"\r\n\r\n"
        )
        self.assertTrue(backend.wait_for("accepted", 2), backend.errors)
        admin_response = self.read_response(administrator)
        administrator.close()
        self.assertTrue(admin_response.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertEqual(len(backend.requests), 2)
        self.assertNotIn(b"X-API-Key:", backend.requests[1])
        self.wait_for_released_resources(gateway)
        self.assertEqual(gateway.stop(), 0)
        self.assertNotIn(key, gateway.output)
        self.assertNotIn(admin_key, gateway.output)

    def test_gateway_strips_api_key_and_authorization_when_auth_is_disabled(self):

        def respond(connection):
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )

        backend = FakeBackend(respond)
        gateway = self.launch(backend)
        client = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        client.sendall(
            b"GET /api/health HTTP/1.1\r\nHost: localhost\r\n"
            b"X-API-Key: 0123456789abcdef0123456789abcdef\r\n"
            b"Authorization: Bearer sensitive-token\r\n\r\n"
        )
        self.assertTrue(backend.wait_for("accepted", 1), backend.errors)
        response = self.read_response(client)
        client.close()
        self.assertTrue(response.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertEqual(len(backend.requests), 1)
        self.assertNotIn(b"X-API-Key:", backend.requests[0])
        self.assertNotIn(b"Authorization:", backend.requests[0])
        self.wait_for_released_resources(gateway)

    def test_jwt_authentication_and_bearer_header_stripping(self):
        secret = "jwt-integration-secret-with-at-least-32-bytes"
        now = int(time.time())
        claims = {
            "iss": "cloudshield-integration",
            "aud": ["cloudshield-api"],
            "iat": now,
            "nbf": now - 1,
            "exp": now + 60,
            "roles": ["viewer"],
        }
        token = signed_jwt(secret, claims)
        token_prefix, signature = token.rsplit(".", 1)
        tampered_signature = ("B" if signature[0] == "A" else "A") + signature[1:]
        invalid_token = f"{token_prefix}.{tampered_signature}"

        def respond(connection):
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )

        backend = FakeBackend(respond)
        gateway = self.launch(
            backend,
            environment={"CLOUDSHIELD_JWT_SECRET": secret},
            **{
                "--auth-mode": "jwt",
                "--jwt-issuer": "cloudshield-integration",
                "--jwt-audience": "cloudshield-api",
                "--route-role": "/api/admin=admin,/api/hello=viewer",
            },
        )

        for authorization in (
            None,
            b"Bearer",
            b"Basic " + token.encode("ascii"),
            b"Bearer " + invalid_token.encode("ascii"),
        ):
            client = socket.create_connection(
                ("127.0.0.1", gateway.port),
                timeout=3,
            )
            header = (
                b""
                if authorization is None
                else b"Authorization: " + authorization + b"\r\n"
            )
            client.sendall(
                b"GET /api/hello HTTP/1.1\r\nHost: localhost\r\n"
                + header
                + b"\r\n"
            )
            response = self.read_response(client)
            client.close()
            self.assertTrue(response.startswith(b"HTTP/1.1 401 Unauthorized\r\n"))
            self.assertIn(b"WWW-Authenticate: Bearer\r\n", response)
            self.assertIn(b"Cache-Control: no-store\r\n", response)
            self.wait_for_released_resources(gateway)

        duplicate_auth = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        duplicate_auth.sendall(
            b"GET /api/hello HTTP/1.1\r\nHost: localhost\r\n"
            b"Authorization: Bearer " + token.encode("ascii") + b"\r\n"
            b"authorization: Bearer " + token.encode("ascii") + b"\r\n\r\n"
        )
        duplicate_response = self.read_response(duplicate_auth)
        duplicate_auth.close()
        self.assertTrue(
            duplicate_response.startswith(b"HTTP/1.1 401 Unauthorized\r\n")
        )
        self.wait_for_released_resources(gateway)

        public = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        public.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
        self.assertTrue(
            self.read_response(public).startswith(b"HTTP/1.1 200 OK\r\n")
        )
        public.close()

        insufficient_role = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        insufficient_role.sendall(
            b"GET /api/admin/users HTTP/1.1\r\nHost: localhost\r\n"
            b"Authorization: Bearer " + token.encode("ascii") + b"\r\n\r\n"
        )
        forbidden = self.read_response(insufficient_role)
        insufficient_role.close()
        self.assertTrue(forbidden.startswith(b"HTTP/1.1 403 Forbidden\r\n"))
        self.assertIn(b"Cache-Control: no-store\r\n", forbidden)

        authenticated = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        authenticated.sendall(
            b"GET /api/hello HTTP/1.1\r\nHost: localhost\r\n"
            b"Authorization: Bearer " + token.encode("ascii") + b"\r\n\r\n"
        )
        self.assertTrue(backend.wait_for("accepted", 1), backend.errors)
        response = self.read_response(authenticated)
        authenticated.close()
        self.assertTrue(response.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertEqual(len(backend.requests), 1)
        self.assertNotIn(b"Authorization:", backend.requests[0])
        self.wait_for_released_resources(gateway)
        self.assertEqual(gateway.stop(), 0)
        self.assertNotIn(token, gateway.output)

    def test_jwt_key_rotation_and_method_specific_rbac(self):
        old_secret = "jwt-rotation-old-secret-at-least-32-bytes"
        new_secret = "jwt-rotation-new-secret-at-least-32-bytes"
        now = int(time.time())

        def token(secret, role, kid=None):
            return signed_jwt(
                secret,
                {
                    "iat": now,
                    "exp": now + 60,
                    "roles": [role],
                },
                kid=kid,
            )

        old_viewer = token(old_secret, "viewer", "old")
        new_developer = token(new_secret, "developer", "new")
        new_admin = token(new_secret, "admin", "new")
        missing_kid = token(old_secret, "admin")
        unknown_kid = signed_jwt(
            old_secret,
            {"iat": now, "exp": now + 60, "roles": ["admin"]},
            kid="unknown",
        )

        def respond(connection):
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )

        backend = FakeBackend(respond, expected_connections=6)
        gateway = self.launch(
            backend,
            environment={
                "CLOUDSHIELD_JWT_KEYS":
                    f"old={old_secret},new={new_secret}",
            },
            **{
                "--auth-mode": "jwt",
                "--route-method-role":
                    "GET:/api/users=viewer|developer|admin,"
                    "POST:/api/users=developer|admin,"
                    "PUT:/api/users=developer|admin,"
                    "PATCH:/api/users=developer|admin,"
                    "DELETE:/api/users=admin",
            },
        )

        def send(method, jwt):
            client = socket.create_connection(
                ("127.0.0.1", gateway.port),
                timeout=3,
            )
            client.sendall(
                f"{method} /api/users HTTP/1.1\r\nHost: localhost\r\n"
                f"Authorization: Bearer {jwt}\r\n\r\n".encode("ascii")
            )
            response = self.read_response(client)
            client.close()
            return response

        for method, jwt in (
            ("GET", old_viewer),
            ("GET", new_developer),
            ("POST", new_developer),
            ("PUT", new_developer),
            ("PATCH", new_developer),
            ("DELETE", new_admin),
        ):
            response = send(method, jwt)
            self.assertTrue(response.startswith(b"HTTP/1.1 200 OK\r\n"))
            self.wait_for_released_resources(gateway)

        for method, jwt, status in (
            ("POST", old_viewer, b"403 Forbidden"),
            ("DELETE", new_developer, b"403 Forbidden"),
            ("GET", missing_kid, b"401 Unauthorized"),
            ("GET", unknown_kid, b"401 Unauthorized"),
        ):
            response = send(method, jwt)
            self.assertTrue(
                response.startswith(b"HTTP/1.1 " + status + b"\r\n"),
                response,
            )
            self.wait_for_released_resources(gateway)

        self.assertEqual(len(backend.requests), 6)
        self.assertEqual(gateway.stop(), 0)
        self.assertNotIn(old_secret, gateway.output)
        self.assertNotIn(new_secret, gateway.output)

    def test_jwt_revocation_is_bounded_and_enforced(self):
        secret = "jwt-revocation-secret-at-least-32-bytes"
        now = int(time.time())
        expiration = now + 60.5
        revoked = signed_jwt(
            secret,
            {
                "iat": now,
                "exp": expiration,
                "jti": "revoked-token",
                "roles": ["viewer"],
            },
        )
        active = signed_jwt(
            secret,
            {
                "iat": now,
                "exp": expiration,
                "jti": "active-token",
                "roles": ["viewer"],
            },
        )
        without_id = signed_jwt(
            secret,
            {"iat": now, "exp": expiration, "roles": ["viewer"]},
        )

        def respond(connection):
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )

        backend = FakeBackend(respond)
        gateway = self.launch(
            backend,
            environment={
                "CLOUDSHIELD_JWT_SECRET": secret,
                "CLOUDSHIELD_JWT_REVOKED":
                    f"revoked-token:{expiration}",
            },
            **{
                "--auth-mode": "jwt",
                "--jwt-revocation-capacity": 2,
            },
        )

        def send(jwt):
            client = socket.create_connection(
                ("127.0.0.1", gateway.port),
                timeout=3,
            )
            client.sendall(
                b"GET /api/hello HTTP/1.1\r\nHost: localhost\r\n"
                b"Authorization: Bearer " + jwt.encode("ascii") + b"\r\n\r\n"
            )
            response = self.read_response(client)
            client.close()
            return response

        for token in (revoked, without_id):
            response = send(token)
            self.assertTrue(
                response.startswith(b"HTTP/1.1 401 Unauthorized\r\n")
            )
            self.wait_for_released_resources(gateway)

        response = send(active)
        self.assertTrue(backend.wait_for("accepted", 1), backend.errors)
        self.assertTrue(response.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertEqual(len(backend.requests), 1)
        self.wait_for_released_resources(gateway)
        self.assertEqual(gateway.stop(), 0)
        self.assertNotIn(secret, gateway.output)

    def test_client_resets_release_pending_backend_repeatedly(self):
        def wait_for_eof(connection):
            while connection.recv(4096):
                pass

        backend = FakeBackend(wait_for_eof, expected_connections=8)
        gateway = self.launch(backend)

        for index in range(1, 9):
            client = self.connect_and_send(gateway)
            self.assertTrue(backend.wait_for("accepted", index))
            self.wait_for_backend_resources(gateway)

            client.setsockopt(
                socket.SOL_SOCKET,
                socket.SO_LINGER,
                struct.pack("ii", 1, 0),
            )
            client.close()

            self.assertTrue(backend.wait_for("closed", index))
            self.wait_for_released_resources(gateway)

        self.assertEqual(gateway.stop(), 0)
        self.assertIn("CONNECTION_CLEANUP_OK", gateway.output)
        self.assertIn("EPOLL_CLEANUP_OK", gateway.output)

    def test_client_half_close_does_not_duplicate_backend_request(self):
        def respond(connection):
            connection.sendall(
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
            )

        backend = FakeBackend(respond, expected_connections=1)
        gateway = self.launch(backend)
        client = self.connect_and_send(gateway)
        client.shutdown(socket.SHUT_WR)
        response = self.read_response(client)
        client.close()

        self.assertTrue(response.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertTrue(backend.wait_for("closed", 1), backend.errors)
        self.assertEqual(len(backend.requests), 1)
        self.wait_for_released_resources(gateway)

    def test_backend_disconnect_returns_502_and_releases_descriptors(self):
        def disconnect(connection):
            connection.shutdown(socket.SHUT_RDWR)

        backend = FakeBackend(disconnect)
        gateway = self.launch(backend)
        secret = "never-log-this-bearer-secret"
        request_id = "backend-failure-trace"
        client = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        client.sendall(
            b"GET /api/health HTTP/1.1\r\nHost: localhost\r\n"
            b"Authorization: Bearer " + secret.encode("ascii") + b"\r\n"
            b"X-API-Key: never-log-this-api-key\r\n"
            b"X-Request-ID: " + request_id.encode("ascii") + b"\r\n\r\n"
        )
        self.assertTrue(backend.wait_for("accepted", 1))

        response = bytearray()
        while True:
            chunk = client.recv(4096)
            if not chunk:
                break
            response.extend(chunk)
        client.close()

        self.assertTrue(response.startswith(b"HTTP/1.1 502 Bad Gateway\r\n"))
        self.wait_for_released_resources(gateway)
        self.assertEqual(gateway.stop(), 0)
        self.assertIn("CONNECTION_CLEANUP_OK", gateway.output)
        self.assertIn("EPOLL_CLEANUP_OK", gateway.output)
        records = [
            json.loads(line)
            for line in gateway.output.splitlines()
            if line.startswith("{")
        ]
        self.assertTrue(
            any(
                record["event"] == "backend-communication-failure"
                and record["request_id"] == request_id
                for record in records
            )
        )
        self.assertTrue(
            any(
                record["event"] == "http_request"
                and record["request_id"] == request_id
                and record["status"] == 502
                for record in records
            )
        )
        self.assertNotIn(secret, gateway.output)
        self.assertNotIn("never-log-this-api-key", gateway.output)

    def test_partial_io_and_backpressure_deliver_complete_response(self):
        body = b"z" * 800_000
        response = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/octet-stream\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\n\r\n"
        )
        response_sent = threading.Event()

        def fragmented_response(connection):
            connection.sendall(response)
            for offset in range(0, len(body), 32768):
                connection.sendall(body[offset : offset + 32768])
                time.sleep(0.002)
            response_sent.set()

        backend = FakeBackend(fragmented_response)
        gateway = self.launch(backend)
        client = socket.create_connection(
            ("127.0.0.1", gateway.port),
            timeout=3,
        )
        client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 32768)
        client.sendall(b"GET /api/health HTTP/1.1\r\n")
        time.sleep(0.02)
        client.sendall(b"Host: localhost\r\n")
        time.sleep(0.02)
        client.sendall(b"\r\n")

        self.assertTrue(response_sent.wait(5))
        time.sleep(0.1)

        received = bytearray()
        client.settimeout(8)
        while True:
            chunk = client.recv(16384)
            if not chunk:
                break
            received.extend(chunk)
        client.close()

        header, actual_body = bytes(received).split(b"\r\n\r\n", 1)
        self.assertTrue(header.startswith(b"HTTP/1.1 200 OK\r\n"))
        self.assertEqual(actual_body, body)
        self.wait_for_released_resources(gateway)
        self.assertEqual(gateway.stop(), 0)
        self.assertIn("CONNECTION_CLEANUP_OK", gateway.output)
        self.assertIn("EPOLL_CLEANUP_OK", gateway.output)

    def test_shutdown_closes_active_client_backend_and_epoll_registrations(self):
        backend_eof = threading.Event()

        def hold_until_gateway_closes(connection):
            while connection.recv(4096):
                pass
            backend_eof.set()

        backend = FakeBackend(hold_until_gateway_closes)
        gateway = self.launch(backend)
        client = self.connect_and_send(gateway)
        self.assertTrue(backend.wait_for("accepted", 1))
        self.wait_for_backend_resources(gateway)

        self.assertEqual(gateway.stop(), 0)
        self.assertIn("CONNECTION_CLEANUP_OK", gateway.output)
        self.assertIn("EPOLL_CLEANUP_OK", gateway.output)
        client.settimeout(3)
        self.assertEqual(client.recv(1), b"")
        client.close()
        self.assertTrue(backend_eof.wait(3))
        self.assertFalse(os.path.exists(f"/proc/{gateway.process.pid}"))


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
