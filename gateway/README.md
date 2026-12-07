# CloudShield Gateway

CloudShield is a Linux C++20 HTTP gateway using non-blocking sockets and an
`epoll` event loop. It handles `/health` locally and forwards `/api/*` to the
configured IPv4 backend. Connections use one HTTP request per connection and
are closed after the response; keep-alive and pipelining are not supported.

## Build and test

From the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

Python 3 is required for the CTest lifecycle/security integration suite.

## Configuration

Configuration is centralized in `TcpServerConfig` and can be overridden with
command-line options. The defaults are:

| Option | Default | Description |
| --- | ---: | --- |
| `--listen-address` | `0.0.0.0` | IPv4 address to bind |
| `--listen-port` | `8080` | Listener port; `0` chooses an available port |
| `--backend-address` | `127.0.0.1` | IPv4 backend address |
| `--backend-port` | `3000` | Backend port |
| `--max-clients` | `1024` | Maximum active clients; additional connections receive best-effort `503` |
| `--max-backends` | `256` | Maximum active backend sockets; excess proxy requests receive `503` |
| `--max-request-bytes` | `65536` | Maximum HTTP request bytes |
| `--max-header-bytes` | `16384` | Maximum request header bytes; excess receives `431` |
| `--max-output-bytes` | `1048576` | Maximum buffered backend response/output bytes |
| `--client-idle-ms` | `60000` | Client inactivity timeout |
| `--backend-connect-ms` | `5000` | Non-blocking backend connection deadline |
| `--backend-response-ms` | `30000` | Backend response deadline after request transmission |
| `--request-timeout-ms` | `60000` | Overall request processing deadline |
| `--rate-per-second` | `10` | Per-client-IP token refill rate; `0` disables rate limiting |
| `--rate-burst` | `20` | Initial token bucket capacity |
| `--rate-max-entries` | `10000` | Maximum tracked client IP buckets |
| `--rate-entry-ttl-ms` | `300000` | Inactive token bucket expiration |
| `--ip-filter-mode` | `off` | `off`, `allow`, or `block` |
| `--ip-filter-addresses` | empty | Comma-separated exact IPv4 addresses |

`--client-send-buffer-bytes` optionally sets `SO_SNDBUF` on accepted sockets;
zero leaves the OS default. Use `--help` to display available options. Timeout
values must be from 1 ms to 24 hours. Limits are validated and additionally
capped to prevent unsafe configuration sizes (up to 65,536 clients/backends,
16 MiB requests, 1 MiB request headers, 64 MiB pending output, and 1,000,000
rate-limit entries).

Example:

```sh
build/gateway/cloudshield \
  --listen-address 127.0.0.1 --listen-port 0 \
  --backend-address 127.0.0.1 --backend-port 3000 \
  --max-clients 256 --max-backends 64 \
  --rate-per-second 5 --rate-burst 10
```

The selected listener port is printed as `LISTENING_PORT=<port>`.

### Rate limiting

Each peer IPv4 address starts with `--rate-burst` tokens. Requests consume one
token and refill at `--rate-per-second`. When empty, the gateway returns
`429 Too Many Requests` with an integer `Retry-After` header. The tracking map
is bounded; when full, untracked peers are rejected until expired entries are
reaped. Inactive entries expire after the configured TTL. `--rate-per-second
0` disables this control.

### IPv4 access filtering

Allow only selected addresses:

```sh
build/gateway/cloudshield --ip-filter-mode allow \
  --ip-filter-addresses 127.0.0.1,192.0.2.10
```

Block selected addresses while allowing other valid IPv4 peers:

```sh
build/gateway/cloudshield --ip-filter-mode block \
  --ip-filter-addresses 192.0.2.10
```

Allowlist mode denies every address not listed. Blocklist mode denies listed
addresses only. Entries must be valid exact IPv4 addresses; CIDR and IPv6 are
not implemented. Filtering uses the socket peer address and ignores
forwarding headers.

## Reliability and limits

The event loop uses monotonic deadlines for client inactivity, backend connect
and response waits, and overall request processing. Backend deadline expiry
returns `504 Gateway Timeout` when the client is still writable. Incomplete
requests that time out receive `408`; idle connections without a request are
closed. `SIGINT` and `SIGTERM` initiate cleanup of active client/backend
sockets and epoll registrations.

Request/header and pending-output limits are enforced before continued buffer
growth. The backend HTTP parser currently has its own 1 MiB response and 16
KiB header ceilings, does not support chunked or close-delimited responses,
and does not handle interim responses or `HEAD` framing. A larger configured
output limit does not raise those parser ceilings.

Security events are emitted as concise JSON lines with a millisecond
timestamp, level, event, peer IP, and fixed reason. Request bodies, tokens,
authorization headers, and credentials are not logged. Rate limiting is
per-source-IP only and does not include per-route policies. IP filters support
exact IPv4 matching only. There is no trusted-proxy identity handling.

The CTest suite includes parser and policy unit tests and local integration
tests for connection limits, request-size limits, timeouts, rate limiting,
IPv4 filtering, backend failures, partial I/O, and cleanup. Integration tests
bind dynamically allocated ports and do not require external network access.
*** End Patch
