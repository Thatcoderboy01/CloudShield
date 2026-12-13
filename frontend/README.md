# CloudShield Console

Premium operations console for the CloudShield C++20 API gateway. Every value on screen comes from a real gateway response, a calculation on one, or an operator-supplied metadata file, and each is tagged with its provenance. Nothing is simulated.

## Run

```bash
npm install
# Gateway on http://127.0.0.1:8080 by default
npm run dev            # http://127.0.0.1:5173
npm run build && npm run preview
npm run typecheck && npm test
```

Server-side environment variables (read by `vite.config.ts` only, never bundled, none use `VITE_`):

| Variable | Purpose |
|---|---|
| `CLOUDSHIELD_GATEWAY_URL` | Gateway origin, default `http://127.0.0.1:8080` |
| `CLOUDSHIELD_METRICS_PATH` | Metrics path, default `/metrics`, or `off` |
| `CLOUDSHIELD_METRICS_API_KEY` | Optional key (32+ chars) the **proxy** attaches to the metrics request as `X-API-Key` |
| `CLOUDSHIELD_GATEWAY_API_KEY` | Optional key (32+ chars) the **proxy** attaches to browser-facing `/api/*` requests |
| `CLOUDSHIELD_DEPLOYMENT_METADATA` | Optional path to a non-secret JSON file (see `deployment.example.json`) |

Local development automatically loads `deployment.example.json` when
`CLOUDSHIELD_DEPLOYMENT_METADATA` is unset. The file is labeled as example data
and must not contain secrets. Set `CLOUDSHIELD_DEPLOYMENT_METADATA` to an
operator-supplied non-secret JSON file to replace it.

The only `VITE_` variable is the non-secret `VITE_GATEWAY_BASE_URL` (defaults to the same-origin `/__cloudshield`).

## Pages

Command Center · Security Operations · Gateway Routes · Performance & Analytics · Infrastructure & Connection · Settings

## Integration architecture

Browser → same-origin `/__cloudshield/*` or `/api/*` → C++ gateway. The integration routes are GET-only; `/api/*` is proxied to the gateway for upstream development APIs. The proxy strips browser-supplied `Authorization`, `Cookie` and `X-API-Key`, and may attach server-side metrics or gateway keys only where configured. `/__cloudshield/deployment` serves the validated metadata file, allowlisted fields only. This is a development/preview layer; for production put HTTPS and an authenticated read-only or scoped BFF in front.

## Honesty rules in the UI

- Unreachable, unauthenticated or disabled states show "—" and an explanation, never a healthy-looking default.
- Time-series are **session-collected** by the tab (cleared on reload). Rates use counter deltas and are dropped across a counter reset (gateway restart).
- Percentiles other than the gateway's own p50/90/95/99 request gauges are **derived** from histogram buckets and marked approximate.
- Configuration is **operator-supplied**, never labelled live.
- No controls issue/rotate/revoke credentials, edit routes, or change gateway config. No credential fields exist.

## QA fixture

`node tools/mock-gateway.mjs --port 18080 --mode ok|auth|no-metrics|down-after-10s` emulates the gateway's `/health` and Prometheus metric names from the capability audit, for testing the console without building the C++ gateway. It is not part of the product and the UI never references it.
