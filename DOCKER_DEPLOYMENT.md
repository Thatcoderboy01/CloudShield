# CloudShield Docker Deployment

## Architecture

```text
Browser
  -> Nginx :80 (host port CLOUDSHIELD_PUBLIC_PORT)
       -> React static frontend
       -> C++ gateway :8080
            -> Node upstream :3000
```

Nginx is the only published service. The gateway and Node upstream are reachable only on the dedicated Docker network.

## Services

| Service | Image/build | Internal address | Responsibility |
|---|---|---|---|
| `nginx` | `nginx:1.27-alpine` | `nginx:80` | Public reverse proxy and static SPA entry |
| `frontend` | `docker/frontend.Dockerfile` | `frontend:8081` | React static assets and deployment metadata |
| `gateway` | `docker/gateway.Dockerfile` | `gateway:8080` | C++ authentication, routing, metrics, proxy |
| `backend` | `docker/backend.Dockerfile` | `backend:3000` | Node/Express development upstream |

## Environment

```bash
cp .env.example .env
```

Set:

- `CLOUDSHIELD_API_KEY`: a random 32-4096 character key shared by the gateway and public Nginx proxy.
- `CLOUDSHIELD_PUBLIC_PORT`: optional host port, default `8080`.

Do not add the key to Dockerfiles, React source, Vite variables, or frontend assets.

## Build and run

```bash
docker compose up --build
```

The stack is available at:

```text
http://127.0.0.1:8080
```

To use another host port:

```bash
CLOUDSHIELD_PUBLIC_PORT=18080 docker compose up --build
```

Stop and remove containers:

```bash
docker compose down
```

## Inspect

```bash
docker compose ps
docker compose logs -f
docker compose logs --tail=100 gateway
docker compose logs --tail=100 backend
docker compose logs --tail=100 frontend
docker compose logs --tail=100 nginx
docker compose build
```

## Public routes

| Browser route | Destination |
|---|---|
| `/` and React SPA paths | Static frontend |
| `/__cloudshield/deployment` | Validated local example deployment metadata |
| `/health` | C++ gateway |
| `/__cloudshield/health` | C++ gateway |
| `/metrics` | C++ gateway, server-side API key attached |
| `/__cloudshield/metrics` | C++ gateway, server-side API key attached |
| `/api/*` | C++ gateway, then Node upstream |

The gateway remains authoritative for authentication and reverse proxying. Nginx never proxies `/api/*` directly to Node.

## Verification

```bash
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/health
curl -i http://127.0.0.1:8080/metrics
curl -i http://127.0.0.1:8080/api/health
curl -i http://127.0.0.1:8080/api/hello
curl -i http://127.0.0.1:8080/__cloudshield/deployment
```

For an alternate public port, replace `8080`.

To test direct gateway authentication inside the Docker network:

```bash
docker compose exec gateway sh
curl -i http://127.0.0.1:8080/metrics
curl -i -H 'X-API-Key: invalid-key' http://127.0.0.1:8080/metrics
```

## Troubleshooting

- Missing key: Compose requires `CLOUDSHIELD_API_KEY`.
- Port conflict: set `CLOUDSHIELD_PUBLIC_PORT`.
- Gateway unhealthy: inspect `docker compose logs gateway`; verify the backend service is healthy.
- `/api/*` returns 502: verify the backend health and `backend:3000` DNS reachability.
- `/metrics` returns 401: verify `CLOUDSHIELD_API_KEY` is at least 32 characters and is supplied to both gateway and Nginx.
- SPA route returns frontend HTML: React Router fallback is configured in the frontend Nginx container.

## Security considerations

- Gateway and Node run non-root.
- Compose drops Linux capabilities for gateway and Node.
- Nginx services retain startup capabilities required by the official images.
- `no-new-privileges` is enabled for all services.
- Only Nginx publishes a host port.
- Gateway and Node are not published directly.
- Browser credentials are stripped and replaced server-side by Nginx.
- TLS is not configured in this phase.
- `.env` is ignored by Git.
