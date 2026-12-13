# 🛡️ CloudShield

<h3 align="center">A Security-Focused API Gateway Engine Built in Modern C++</h3>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=17&duration=3000&pause=900&color=38BDF8&center=true&vCenter=true&width=650&lines=One+Entry+Point.+Controlled+API+Traffic.;Built+with+C%2B%2B20+and+Linux+epoll.;Client+Requests+%E2%86%92+Gateway+%E2%86%92+Backend+Services." alt="CloudShield animated tagline" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/C%2B%2B-20-00599C?style=for-the-badge&logo=cplusplus&logoColor=white" />
  <img src="https://img.shields.io/badge/Platform-Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black" />
  <img src="https://img.shields.io/badge/Networking-epoll-0A66C2?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Architecture-Event--Driven-8B5CF6?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Status-Active%20Development-orange?style=for-the-badge" />
</p>

<p align="center">
  <b>Intercept. Inspect. Route. Protect.</b>
</p>

---

## 01 — What is CloudShield?

CloudShield is a C++20 API gateway project built around Linux's event-driven networking model.

It sits between API clients and backend services, providing a single point where incoming HTTP traffic can be processed, routed, and eventually governed by security policies.

The project focuses on implementing gateway-level functionality close to the networking layer rather than relying on a high-level web framework.

At its core, CloudShield combines:

- TCP connection management.
- Non-blocking socket operations.
- Linux epoll-based event handling.
- HTTP request processing.
- Backend request forwarding.
- Backend response parsing.
- Gateway-level error handling.

The current implementation includes a working HTTP gateway and reverse proxy connected to a Node.js backend.

The larger objective is to develop CloudShield into a configurable gateway with authentication, traffic controls, backend management, and operational visibility.

## 02 — The Engineering Problem

As applications grow, their backend architecture often changes from a single service into multiple independently running services.

This introduces a traffic-management problem.

Without a dedicated gateway, backend services may individually need to deal with:

| Concern | Why it matters |
|---|---|
| Request routing | Clients need a consistent way to reach services. |
| Authentication | Protected APIs need controlled access. |
| Rate limiting | Excessive requests can overwhelm services. |
| IP access control | Certain clients or networks may need restrictions. |
| Connection management | Backend communication needs predictable lifecycle handling. |
| Error handling | Backend failures should not become uncontrolled client failures. |
| Observability | Operators need visibility into API traffic and failures. |

CloudShield is being developed to centralize these responsibilities at the API entry point.

Rather than distributing gateway-related logic across every backend, the gateway becomes the place where these policies can be applied consistently.

## 03 — How CloudShield Works

### Current implementation

<p align="center">
  <img src="https://img.shields.io/badge/Client-HTTP%20Requests-2563EB?style=flat-square" />
  <img src="https://img.shields.io/badge/Gateway-Port%208080-7C3AED?style=flat-square" />
  <img src="https://img.shields.io/badge/Backend-Port%203000-16A34A?style=flat-square" />
</p>

```text
                    API CLIENT
                        |
                        | HTTP Request
                        v
              +----------------------+
              |                      |
              |     CLOUDSHIELD      |
              |                      |
              |      C++20           |
              |                      |
              |  TCP Server          |
              |  epoll Event Loop     |
              |  HTTP Processing     |
              |  Request Routing     |
              |                      |
              +----------------------+
                        |
               +--------+--------+
               |                 |
               v                 v
          LOCAL ROUTES       /api/*
               |                 |
               v                 v
          /health          REVERSE PROXY
                                 |
                                 v
                       +------------------+
                       |   Node.js        |
                       |   Express        |
                       |                  |
                       |   127.0.0.1      |
                       |   Port 3000      |
                       +------------------+
```

### Request lifecycle

1. A client establishes a TCP connection with CloudShield.
2. The gateway accepts the connection using a non-blocking socket.
3. The epoll event loop monitors incoming network events.
4. Incoming HTTP data is passed to the request parser.
5. The router determines whether the request is handled locally or forwarded.
6. Requests matching `/api/*` are forwarded to the configured development backend.
7. CloudShield receives and parses the backend response.
8. The gateway serializes and sends the response back to the client.

Local endpoints, such as `/health`, are handled without contacting the Node.js backend.

## 04 — Technology and Design Choices

| Technology | Role in CloudShield |
|---|---|
| **C++20** | Core gateway implementation and low-level resource management |
| **Linux epoll** | Monitoring multiple socket events through an event loop |
| **TCP Sockets** | Client-to-gateway and gateway-to-backend communication |
| **Non-blocking I/O** | Handling partial reads, writes, and asynchronous connections |
| **HTTP** | Request parsing and response serialization |
| **CMake** | Project configuration and compilation |
| **CTest** | Test execution infrastructure |
| **Node.js** | Development backend |
| **Express.js** | Backend API endpoints |
| **Git** | Version control |

### Why C++20?

The choice of C++ is deliberate.

CloudShield is intended to explore the mechanics that high-level gateway frameworks generally abstract away:

- Socket lifecycle management.
- File descriptor ownership.
- Non-blocking network communication.
- Partial reads and writes.
- Event-driven request processing.
- Memory and resource management.
- Explicit error handling.

### Why epoll?

Linux epoll provides an event-notification mechanism for monitoring file descriptors.

CloudShield uses it as the foundation of its networking loop, allowing the server to monitor client and backend sockets without relying on blocking I/O for every connection.

This architecture is intended to support efficient handling of concurrent network activity.

---

## 05 — Implemented Components

The following components are present in the current codebase.

### TCP Server

- TCP socket creation and binding.
- Incoming connection acceptance.
- Non-blocking client sockets.
- Client read and write operations.
- Connection state tracking.

### HTTP Processing

- HTTP request parsing.
- Incomplete request detection.
- Invalid request handling.
- HTTP response serialization.
- Local route processing.

### Event Loop

- Linux epoll integration.
- Client socket event handling.
- Read/write event monitoring.
- Client and backend state management.

### Reverse Proxy

- Non-blocking backend connection initiation.
- Backend HTTP request construction.
- Request forwarding.
- Backend response parsing.
- Response forwarding to the original client.
- Hop-by-hop request header filtering.
- Content-Length recalculation.

### Backend Response Parser

The current response parser includes:

- HTTP/1.0 and HTTP/1.1 status-line validation.
- A 1 MiB maximum response size.
- A 16 KiB maximum header size.
- Explicit Content-Length validation.
- Duplicate Content-Length rejection.
- Transfer-Encoding/chunked response rejection.
- Incomplete response detection.
- Malformed response rejection.
- Trailing-byte rejection.

### Error Handling

- Backend connection failure detection.
- Backend registration failure handling.
- Invalid backend response handling.
- HTTP 502 Bad Gateway generation.
- Backend connection cleanup helper.

---

## 06 — Development Backend

CloudShield currently uses a Node.js and Express backend to validate reverse-proxy functionality.

The backend is a separate service. It is not the gateway itself.

| Component | Address | Port |
|---|---|---|
| CloudShield | `127.0.0.1` | `8080` |
| Express Backend | `127.0.0.1` | `3000` |

### Available routes

| Method | Endpoint | Handler |
|---|---|---|
| GET | `/health` | CloudShield |
| GET | `/api/hello` | Express Backend |
| GET | `/api/health` | Express Backend |

### Example backend response

```json
{
  "message": "Hello from Node.js backend!",
  "service": "CloudShield Backend",
  "status": "ok"
}
```

The gateway forwards the backend response to the original client.

---

## 07 — Verification Results

CloudShield has been tested through local runtime checks using `curl`, sequential requests, concurrent requests, backend failure simulation, and file descriptor inspection.

### Runtime verification

| Test | Observed Result |
|---|---|
| Local `/health` endpoint | HTTP 200 |
| `/api/hello` reverse proxy | HTTP 200 |
| `/api/health` reverse proxy | HTTP 200 |
| Backend unavailable | HTTP 502 |
| Backend restart and recovery | HTTP 200 |

### Request handling tests

<p align="center">
  <img src="https://img.shields.io/badge/Sequential%20Requests-20%2F20%20Passed-16A34A?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Concurrent%20Requests-50%2F50%20Passed-16A34A?style=for-the-badge" />
</p>

| Test | Configuration | Result |
|---|---|---|
| Sequential requests | 20 requests | 20 successful |
| Concurrent requests | 50 requests, 10 workers | 50 successful |
| Additional requests | 100 requests | Completed |
| File descriptor inspection | Before and after 100 requests | 6 → 6 |

The file descriptor result is an initial indication that the tested requests did not increase the gateway's open descriptor count. It is not a substitute for long-running leak testing or sanitizer-based verification.

These results describe local development tests, not production load benchmarks.

---

## 08 — Development Roadmap

CloudShield is actively being developed. The next engineering milestones are focused on reliability, security, and backend traffic management.

### Networking and Reliability

- [ ] Complete client/backend connection lifecycle handling.
- [ ] Client disconnect cleanup.
- [ ] Backend disconnect handling.
- [ ] Connection timeout support.
- [ ] Read and write timeout support.
- [ ] Configurable connection limits.
- [ ] Improved HTTP protocol handling.

### Security Layer

- [ ] JWT authentication and verification.
- [ ] Token Bucket rate limiting.
- [ ] IP allowlisting and blocklisting.
- [ ] Protected route configuration.
- [ ] Request validation policies.
- [ ] Secure header handling.

### Backend Traffic Management

- [ ] Configuration-driven routing.
- [ ] Multiple backend services.
- [ ] Backend health checks.
- [ ] Load-balancing strategies.
- [ ] Backend connection limits.

### Observability

- [ ] Structured logging.
- [ ] Request IDs.
- [ ] Request latency tracking.
- [ ] Gateway traffic metrics.
- [ ] Backend failure statistics.

### Testing and Deployment

- [ ] Expanded unit and integration tests.
- [ ] Stress and long-running tests.
- [ ] AddressSanitizer and UndefinedBehaviorSanitizer.
- [ ] Docker support.
- [ ] Docker Compose deployment.
- [ ] Linux/VPS deployment documentation.

---

## 09 — Repository Layout

The repository follows a modular gateway structure.

```text
CloudShield/
│
├── gateway/
│   ├── include/
│   │   ├── concurrency/
│   │   ├── config/
│   │   ├── core/
│   │   ├── http/
│   │   ├── logging/
│   │   ├── network/
│   │   ├── proxy/
│   │   ├── router/
│   │   └── security/
│   │
│   ├── src/
│   │   ├── concurrency/
│   │   ├── config/
│   │   ├── core/
│   │   ├── http/
│   │   ├── logging/
│   │   ├── network/
│   │   ├── proxy/
│   │   ├── router/
│   │   └── security/
│   │
│   └── CMakeLists.txt
│
├── docs/
├── frontend/
├── CMakeLists.txt
└── README.md
```

*The directory listing is a structural overview; the actual repository may contain additional files and modules.*

---

## 10 — Building from Source

### Requirements

- Linux
- C++20-compatible compiler
- CMake
- Git
- Node.js and npm for backend integration testing

### Clone

```bash
git clone https://github.com/Thatcoderboy01/CloudShield.git

cd CloudShield
```

### Configure

```bash
cmake -S . -B build
```

### Compile

```bash
cmake --build build -j$(nproc)
```

### Run automated tests

```bash
ctest --test-dir build --output-on-failure
```

### Run the gateway

After starting the development backend on port `3000`, launch the CloudShield executable using its actual build location.

For the current known build layout:

```bash
./build/gateway/cloudshield
```

### Verify the local endpoint

```bash
curl -i http://127.0.0.1:8080/health
```

### Verify reverse proxying

```bash
curl -i http://127.0.0.1:8080/api/hello
```

```bash
curl -i http://127.0.0.1:8080/api/health
```

---

## 11 — Project Direction

CloudShield is being developed around a specific engineering question:

**How can a lightweight API gateway be designed using modern C++ and Linux networking primitives while keeping request processing, backend communication, and security policies under explicit control?**

The work focuses on understanding and implementing the networking mechanisms behind an API gateway rather than simply integrating an existing gateway framework.

The intended result is a modular Linux API gateway with configurable routing, controlled backend access, traffic policies, and measurable operational behavior.

---

## Author

**Ritesh Ray**

Independent Software Developer

[GitHub](https://github.com/Thatcoderboy01) · [Portfolio](https://riteshray.tech)

---

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=15&duration=3500&pause=1000&color=38BDF8&center=true&vCenter=true&width=600&lines=Built+from+the+socket+up.;Designed+for+controlled+API+traffic.;CloudShield+%E2%80%94+Engineering+at+the+gateway." alt="CloudShield closing animation" />
</p>

<p align="center">
  <sub>CloudShield — A gateway between incoming traffic and the services behind it.</sub>
</p>

### Docker Compose quick start

Copy the environment template and replace the placeholder API key:

```bash
cp .env.example .env
```

Start the complete stack:

```bash
docker compose up --build
```

The public entry point is `http://127.0.0.1:8080` by default.
Set `CLOUDSHIELD_PUBLIC_PORT` in `.env` to change the host port.

Useful commands:

```bash
docker compose ps
docker compose logs -f
docker compose logs --tail=100 gateway
docker compose down
```

### Run the gateway

After starting the development backend on port `3000`, launch the CloudShield executable using its actual build location.

For the current known build layout:

```bash
./build/gateway/cloudshield
```

### Verify the local endpoint

```bash
curl -i http://127.0.0.1:8080/health
```

### Verify reverse proxying

```bash
curl -i http://127.0.0.1:8080/api/hello
```

```bash
curl -i http://127.0.0.1:8080/api/health
```

---

## 11 — Project Direction

CloudShield is being developed around a specific engineering question:

**How can a lightweight API gateway be designed using modern C++ and Linux networking primitives while keeping request processing, backend communication, and security policies under explicit control?**

The work focuses on understanding and implementing the networking mechanisms behind an API gateway rather than simply integrating an existing gateway framework.

The intended result is a modular Linux API gateway with configurable routing, controlled backend access, traffic policies, and measurable operational behavior.

---

## Author

**Ritesh Ray**

Independent Software Developer

[GitHub](https://github.com/Thatcoderboy01) · [Portfolio](https://riteshray.tech)

---

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=15&duration=3500&pause=1000&color=38BDF8&center=true&vCenter=true&width=600&lines=Built+from+the+socket+up.;Designed+for+controlled+API+traffic.;CloudShield+%E2%80%94+Engineering+at+the+gateway." alt="CloudShield closing animation" />
</p>

<p align="center">
  <sub>CloudShield — A gateway between incoming traffic and the services behind it.</sub>
</p>
