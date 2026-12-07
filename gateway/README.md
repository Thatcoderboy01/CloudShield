# CloudShield Gateway

CloudShield is a Linux C++20 HTTP gateway using non-blocking sockets and an
`epoll` event loop. It handles `/health` locally and forwards `/api/*` to the
configured IPv4 backend. Connections use one HTTP request per connection and
are closed after the response; keep-alive and pipelining are not supported.
OpenSSL Crypto is required for API-key comparisons and JWT verification.
nlohmann/json 3.11 or newer is required for bounded JWT JSON parsing. Normal
CMake configuration uses the installed package and does not download it.

## Build and test

On Ubuntu, install the build dependencies first:

```sh
sudo apt-get install cmake g++ libssl-dev nlohmann-json3-dev python3
```

From the repository root:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure
```

Python 3 is required for the CTest lifecycle/security integration suite.
For an isolated build without a system nlohmann/json package, CMake can fetch
the pinned 3.11.3 archive after explicit opt-in:

```sh
cmake -S . -B build -DCLOUDSHIELD_FETCH_NLOHMANN_JSON=ON
```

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
| `--metrics-path` | `off` | Exact metrics endpoint path; disabled unless configured and authenticated |
| `--log-level` | `info` | Minimum structured log level: `debug`, `info`, `warn`, or `error` |
| `--log-output` | `stderr` | Structured log destination: `stdout` or `stderr` |
| `--auth-mode` | `off` | `off`, `api-key`, `jwt`, or `either` |
| `--auth-protected-routes` | `/api/` | Comma-separated protected path prefixes |
| `--auth-public-routes` | `/health` | Comma-separated public path prefixes; RBAC always overrides public prefixes |
| `--route-role` | none | Comma-separated `path-prefix=role` rules |
| `--route-method-role` | none | Comma-separated `METHOD:path-prefix=role\|role` policies |
| `--jwt-issuer` | unset | Required `iss` claim when configured |
| `--jwt-audience` | unset | Required matching `aud` value when configured |
| `--jwt-clock-skew-seconds` | `30` | JWT time-claim tolerance, maximum 3600 seconds |
| `--jwt-max-token-bytes` | `8192` | Maximum compact JWT size, maximum 65,536 bytes |
| `--jwt-revocation-capacity` | `0` (disabled) | Maximum in-memory revocation entries; maximum 100,000 |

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

## Authentication and authorization

Authentication is disabled by default to preserve existing deployments. Enable
API-key authentication with a secret supplied at runtime (do not put keys in
source code or command-line arguments):

```sh
export CLOUDSHIELD_API_KEY="$(openssl rand -hex 32)"
build/gateway/cloudshield --auth-mode api-key
```

`CLOUDSHIELD_API_KEY` creates a roleless API key. For trusted server-side role
assignments, configure one or more of `CLOUDSHIELD_ADMIN_API_KEY`,
`CLOUDSHIELD_DEVELOPER_API_KEY`, and `CLOUDSHIELD_VIEWER_API_KEY`. Each value
must contain between 32 and 4096 bytes. A roleless key can access protected
routes with no role requirement, but receives `403 Forbidden` on routes
requiring a role. Duplicate configured keys and weak keys fail startup
validation.

JWT verification uses OpenSSL HMAC-SHA256 (`HS256`) and the maintained
nlohmann/json parser. Configure one legacy key with a 32-to-4096 byte secret
from `CLOUDSHIELD_JWT_SECRET`:

```sh
export CLOUDSHIELD_JWT_SECRET="$(openssl rand -hex 32)"
build/gateway/cloudshield \
  --auth-mode jwt \
  --jwt-issuer cloudshield \
  --jwt-audience cloudshield-api
```

The gateway does not issue tokens. A token must have exactly three canonical
base64url segments, an `alg` of exactly `HS256`, and a JSON object header with
only `alg`, optional `typ: JWT`, and optional `kid`. The payload must be a
valid JSON object with numeric `exp` and `iat`; `nbf` is optional. Header JSON
is limited to 4 KiB, claims JSON to 16 KiB, and nesting depth to 32. Time
checks use wall-clock time with the configured skew. Configured issuer and
audience values must match `iss` and `aud`. JWT roles can be a `role` string
or a `roles` array and are limited to `admin`, `developer`, and `viewer`.
Duplicate JSON members, incorrect claim types, unsupported JOSE header fields,
malformed encodings, oversized tokens, invalid signatures, and unsupported
algorithms are rejected. Claims are parsed only after signature verification.

### JWT key rotation

For rotation, configure `CLOUDSHIELD_JWT_KEYS` as comma-separated
`kid=secret` entries (each secret must contain 32 to 4096 bytes):

```sh
export CLOUDSHIELD_JWT_KEYS="key-2025=$(openssl rand -hex 32),key-2026=$(openssl rand -hex 32)"
build/gateway/cloudshield --auth-mode jwt
```

Tokens signed by one of several configured keys must include the matching
`kid`; missing and unknown IDs are rejected. With a single configured key,
`CLOUDSHIELD_JWT_KEYS` entry, `kid` is optional, but if supplied it must
match. The legacy `CLOUDSHIELD_JWT_SECRET` setting accepts tokens without a
`kid`. Do not configure both `CLOUDSHIELD_JWT_SECRET` and
`CLOUDSHIELD_JWT_KEYS`.

To migrate legacy tokens without a `kid`, first configure the old secret as a
single `CLOUDSHIELD_JWT_KEYS` entry, for example `legacy=<old-secret>`. This
continues accepting old tokens while the issuer begins adding `kid: "legacy"`.
Wait until all no-`kid` tokens have expired, then configure both the legacy
and new keys and switch the issuer to the new `kid`. Retain the old key until
tokens signed with it have expired; remove it from configuration only after
that transition window. Never put secrets in command-line arguments or logs.

### JWT revocation

Revocation is disabled by default. When enabled with a positive capacity, all
accepted JWTs must contain a 1-to-128 character URL-safe `jti` (letters,
digits, `.`, `_`, or `-`). Preload revoked token IDs through the runtime
environment as `jti:unix-expiration-seconds` entries:

```sh
export CLOUDSHIELD_JWT_SECRET="$(openssl rand -hex 32)"
export CLOUDSHIELD_JWT_REVOKED="stolen-token-id:1900000000"
build/gateway/cloudshield \
  --auth-mode jwt \
  --jwt-revocation-capacity 10000
```

Entries are bounded by the configured capacity (maximum 100,000) and remain
revoked through `exp` plus the configured clock-skew allowance, matching the
JWT validator's acceptance window. Put the JWT's `exp` value in the startup
list. Invalid or over-capacity startup configuration prevents the gateway
from listening. The store API reports capacity exhaustion instead of evicting
an unexpired revocation. `CLOUDSHIELD_JWT_REVOKED` seeds the store at startup;
there is no remote revocation-management endpoint.
Revocation state held in memory is not persistent across restarts, so reload
the configured entries after restart. Runtime callers embedding the store can
add revocations directly; the current gateway executable exposes no API for
doing so. The store is unsynchronized for the current single-threaded event
loop; embedders that access it concurrently must add synchronization.

`--auth-mode either` accepts either an API key or a JWT, but rejects a request
that supplies both. `/api/` is protected by default. `/health` is public by
default, including under a broader protected prefix, unless a matching RBAC
rule or an explicit protected `/health` prefix overrides it.

Authorization precedence is:

1. Any matching path-role or method-role rule requires authentication and
   authorization, even when a public prefix also matches.
2. Otherwise, the most-specific matching public or protected prefix decides.
   The longer prefix wins; a protected prefix wins an equal-length tie.
3. Exact public/protected prefix conflicts are rejected at startup, except
   `/health`, where an explicit protected prefix overrides its default public
   behavior.

This allows a specific public subroute under a protected prefix, for example
`--auth-protected-routes /api/ --auth-public-routes /api/open`, while RBAC
rules remain protected even under broad public prefixes. Path-prefix
route-role rules make their paths protected; when those rules overlap, the
most-specific matching prefix determines the required role:

```sh
build/gateway/cloudshield \
  --auth-mode jwt \
  --route-role /api/admin=admin,/api/dev=developer,/api=viewer
```

Method-specific policies support a set of allowed roles for each method and
path prefix:

```sh
build/gateway/cloudshield \
  --auth-mode jwt \
  --route-method-role \
  'GET:/api/users=viewer|developer|admin,POST:/api/users=developer|admin,DELETE:/api/users=admin'
```

For overlapping policies, the matching policy with the longest path prefix
wins. At the same prefix length, a method-specific policy takes precedence
over a path-only `--route-role`. If a method-policy prefix is the most specific
match but the request method has no rule there, the request receives `403`.
Within a method rule, the authenticated principal must have at least one of
the listed roles. Routes matched only by a public prefix bypass authentication
and role checks; any matching RBAC rule overrides that public prefix.
Authenticated requests without a required role receive `403`, while missing
or invalid credentials receive `401`.

API keys are verified by hashing candidate and configured values with
OpenSSL SHA-256 and comparing fixed-size digests with `CRYPTO_memcmp`.
Integration verifies match/mismatch behavior; timing measurements are not
used as a flaky unit-test assertion.
The gateway does not log credentials or forward `X-API-Key`, `Authorization`,
or proxy-authorization headers to the backend. Gateway responses include
`X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`;
authentication failures use `Cache-Control: no-store`. Bearer-authentication
modes also return a `WWW-Authenticate: Bearer` challenge.

Environment variables are runtime configuration, not an encrypted secret
store. Restrict process access and use the deployment platform's secret
injection facility. Authentication does not encrypt traffic: TLS termination
is out of scope, so do not expose credentials over an untrusted network without
a separately configured TLS-terminating trusted boundary.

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
timestamp, level, event, request ID, method, status, duration, and connection
identifier where available. Request bodies, tokens, authorization headers,
and credentials are not logged. Rate limiting is per-source-IP only and does
not include per-route policies. IP filters support exact IPv4 matching only.
There is no trusted-proxy identity handling.

## Observability and monitoring

The event loop updates a fixed-size metrics collector without a global lock or
per-request label maps. Method labels use a bounded set (`GET`, `POST`, `PUT`,
`PATCH`, `DELETE`, `HEAD`, `OPTIONS`, and `OTHER`); response status codes are
bounded to HTTP status values. No metric includes a raw IP, URL, request ID,
token, or API key. Histograms use fixed buckets. The exported p50/p90/p95/p99
values are approximate upper bounds derived from those buckets. The
requests-per-second gauge is a trailing 60-second mean.

Metrics are disabled by default. Configure a path to enable the endpoint:

```sh
export CLOUDSHIELD_JWT_SECRET="$(openssl rand -hex 32)"
build/gateway/cloudshield \
  --auth-mode jwt \
  --metrics-path /metrics \
  --log-level info \
  --log-output stderr
```

An enabled metrics endpoint is always protected, even if a public route prefix
matches it. The configured authentication mode must be enabled; requests
without valid credentials receive `401`, and role policies can further
restrict access with `--route-role` or `--route-method-role`. Use a scrape-only
credential. `/metrics` is an example path; `--metrics-path off` disables it.
The response uses Prometheus text exposition format version 0.0.4.

Example Prometheus scrape configuration for a gateway using JWT authentication
(the credentials file contains a valid bearer JWT without the `Bearer` prefix):

```yaml
scrape_configs:
  - job_name: cloudshield
    metrics_path: /metrics
    scrape_interval: 15s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/cloudshield-metrics.jwt
    static_configs:
      - targets: ["127.0.0.1:8080"]
```

Counters include requests, statuses, connection setup failures, security
rejections, timeouts, output backpressure, and epoll activity. Gauges include
active clients/backends, tracked gateway file descriptors, and buffered output
bytes. Backend latency is measured with `steady_clock`. The file-descriptor
gauge counts the gateway listener, epoll descriptor, signal descriptor, and
active sockets; it excludes standard streams and any unrelated process
descriptors. Counters and histograms reset on process restart.
Requests abandoned by the client before CloudShield can generate a response
are recorded with the synthetic status `499` so they remain visible in request
counts and latency metrics.

### Structured logs

`--log-level` accepts `debug`, `info`, `warn`, and `error`; `--log-output`
selects stdout or stderr. Each emitted record is one JSON line with an epoch
millisecond `timestamp`, `level`, and `event`; request-related records also
include validated `request_id`, bounded `method`, response `status`,
`duration_ms`, and `connection_id`. Security records may include the peer IPv4
address and a fixed reason. Query strings, headers, bodies, API keys, and JWTs
are deliberately omitted. JSON escaping prevents newline and quote injection.
Writes are best-effort and non-blocking with respect to a full output stream;
records can be dropped if the destination is not writable.

### Request IDs

For each accepted connection, the gateway creates a random 128-bit ID using
OpenSSL's secure random generator. A single incoming `X-Request-ID` is reused
only when it is 1–64 ASCII letters, digits, `.`, `_`, or `-`; invalid or
duplicate values are ignored and replaced with the generated ID. The selected
ID is returned in `X-Request-ID`, included in request logs, and forwarded to
the backend under that header. The gateway replaces any client-provided
backend value rather than trusting it.

### Benchmarking

`gateway/tests/benchmark/benchmark_http.py` is a standard-library-only client;
it is not a production dependency. It opens one connection per request to
match CloudShield's one-request-per-connection behavior. Example:

```sh
python3 gateway/tests/benchmark/benchmark_http.py \
  --url http://127.0.0.1:8080/health \
  --scenario local-health \
  --seconds 10 \
  --concurrency 4 \
  --gateway-pid "$GATEWAY_PID"
```

The JSON result contains requests/second, mean and sampled p50/p95/p99 latency
(the mean uses every completed request; quantiles use the bounded sample),
status counts, error count/rate, and (when `--gateway-pid` is supplied) sampled
gateway CPU percentage and peak resident memory from Linux `/proc`. Latency
sampling is bounded by `--max-latency-samples`. Record the host/CPU, OS,
compiler/build type, gateway/backend configuration, concurrency, duration, and
warm-up conditions alongside any result. Do not treat local runs as production
capacity claims.

Run the same command against `/api/hello` with the Node.js backend for reverse
proxy behavior. For API-key authentication, set a disposable test key in
`CLOUDSHIELD_API_KEY`, start with `--auth-mode api-key`, and add
`--header-env X-API-Key=CLOUDSHIELD_API_KEY`. For JWT, use
`--auth-mode jwt`, a test `CLOUDSHIELD_JWT_SECRET`, and
`--header-env Authorization=CLOUDSHIELD_BENCHMARK_AUTHORIZATION` where the
latter contains `Bearer ` followed by a valid test token. To measure
rate-limit rejection, restart with
`--rate-per-second 5 --rate-burst 10`; `429` responses are counted as errors.
Increase `--concurrency` for concurrent clients. To measure backend failures,
point the gateway at an unused local backend port and benchmark `/api/hello`.
Use separate, repeatable runs for each scenario and compare the same machine
and configuration; the project does not claim a performance improvement
without before/after measurements.

Limitations: the benchmark performs GET requests only, includes TCP setup and
teardown in latency, and samples latency rather than retaining every sample.
CPU/RSS sampling requires Linux `/proc`. It does not model TLS, keep-alive,
HTTP/2, distributed deployments, or production traffic mixes. No Grafana
dashboard or integration is included.

The CTest suite includes parser and policy unit tests and local integration
tests for connection limits, request-size limits, timeouts, rate limiting,
IPv4 filtering, API-key and JWT authentication, role enforcement, security
headers, backend credential stripping, backend failures, partial I/O, cleanup,
metrics endpoint authorization, and request-ID propagation. Observability unit
tests cover bounded metric cardinality, exposition, histograms, request IDs,
and escaped JSON logs. Integration tests bind dynamically allocated ports and
do not require external network access.

### Optional JWT fuzz target

With Clang/libFuzzer available, build the optional JWT parser/verifier fuzzer:

```sh
CC=clang CXX=clang++ cmake -S . -B build-fuzz \
  -DCLOUDSHIELD_BUILD_JWT_FUZZER=ON \
  -DCLOUDSHIELD_FETCH_NLOHMANN_JSON=ON
cmake --build build-fuzz --target jwt_fuzz
build-fuzz/gateway/jwt_fuzz -runs=1000
```

The target is disabled by default and is not part of normal builds or CTest.
*** End Patch
