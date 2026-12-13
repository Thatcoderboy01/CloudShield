#!/usr/bin/env node
/**
 * QA FIXTURE — not part of the product and never imported by the frontend.
 *
 * A tiny stand-in for the CloudShield C++ gateway that serves GET /health and a
 * Prometheus exposition using the exact metric names, types and labels in
 * CLOUDSHIELD_BACKEND_CAPABILITY_AUDIT.md. Counters advance with real elapsed
 * time so polling, rate derivation and restart detection can be exercised
 * without compiling the gateway.
 *
 *   node tools/mock-gateway.mjs [--port 18080] [--mode ok|auth|no-metrics|down-after-10s]
 *   MOCK_API_KEY=<32+ chars> requires X-API-Key on /metrics (mode auth implies it)
 */
import { createServer } from "node:http";

const args = process.argv.slice(2);
const opt = (name, fallback) => { const i = args.indexOf(`--${name}`); return i >= 0 ? args[i + 1] : fallback; };
const port = Number(opt("port", "18080"));
const mode = opt("mode", "ok");
const apiKey = process.env.MOCK_API_KEY || (mode === "auth" ? "qa-fixture-key-qa-fixture-key-123456" : "");
const metricsPath = "/metrics";
const bootedAt = Date.now();
let restartAt = null;

const bounds = [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10];
const state = {
  total: 0, ok: 0, failed: 0, accepted: 0, bytes: 0,
  methods: { GET: 0, POST: 0, PUT: 0, PATCH: 0, DELETE: 0, HEAD: 0, OPTIONS: 0, OTHER: 0 },
  status: { 200: 0, 204: 0, 401: 0, 403: 0, 404: 0, 429: 0, 502: 0, 504: 0 },
  req: bounds.map(() => 0), reqInf: 0, reqSum: 0,
  be: bounds.map(() => 0), beInf: 0, beSum: 0,
  auth: 0, authz: 0, rate: 0, blocked: 0, jwt: 0, revoked: 0, cf: 0, bcf: 0,
  to: { backend: 0, client: 0, request: 0 }, obl: 0, obp: 0, epollCalls: 0, epollEvents: 0, epollSec: 0,
};
const recent = [];

function observe(hist, sumKey, infKey, seconds) {
  let placed = false;
  for (let i = 0; i < bounds.length; i += 1) if (seconds <= bounds[i]) { hist[i] += 1; placed = true; break; }
  if (!placed) state[infKey] += 1;
  state[sumKey] += seconds;
}
const pick = (table) => { const r = Math.random() * Object.values(table).reduce((a, b) => a + b, 0); let acc = 0; for (const [k, w] of Object.entries(table)) { acc += w; if (r <= acc) return k; } return Object.keys(table)[0]; };

function tick() {
  if (mode === "down-after-10s" && Date.now() - bootedAt > 10_000) return;
  const n = 2 + Math.floor(Math.random() * 7);
  for (let i = 0; i < n; i += 1) {
    const method = pick({ GET: 74, POST: 15, PUT: 4, DELETE: 3, PATCH: 2, HEAD: 1, OPTIONS: 1 });
    const status = Number(pick({ 200: 78, 204: 4, 401: 6, 403: 3, 404: 4, 429: 3, 502: 1.2, 504: 0.8 }));
    const seconds = Math.min(12, Math.exp(Math.log(0.012) + Math.random() * 2.2 + (status >= 500 ? 2 : 0)));
    state.total += 1; state.accepted += 1; state.methods[method] += 1; state.status[status] += 1;
    if (status < 400) state.ok += 1; else state.failed += 1;
    if (status === 401) { state.auth += 1; if (Math.random() < 0.25) state.jwt += 1; }
    if (status === 403) state.authz += 1;
    if (status === 429) state.rate += 1;
    if (status === 502) state.bcf += 1;
    if (status === 504) state.to.backend += 1;
    observe(state.req, "reqSum", "reqInf", seconds);
    if (status === 200 || status === 204 || status >= 502) observe(state.be, "beSum", "beInf", seconds * 0.6);
    state.epollCalls += 2; state.epollEvents += 3; state.epollSec += 0.0004;
  }
  if (Math.random() < 0.05) state.blocked += 1;
  if (Math.random() < 0.02) state.obp += 1;
  recent.push({ t: Date.now(), n });
  while (recent.length && Date.now() - recent[0].t > 60_000) recent.shift();
}
setInterval(tick, 900);

function histogram(name, hist, inf, sum) {
  let cumulative = 0;
  const lines = [`# TYPE ${name} histogram`];
  bounds.forEach((b, i) => { cumulative += hist[i]; lines.push(`${name}_bucket{le="${b}"} ${cumulative}`); });
  cumulative += inf;
  lines.push(`${name}_bucket{le="+Inf"} ${cumulative}`, `${name}_sum ${sum.toFixed(6)}`, `${name}_count ${cumulative}`);
  return lines;
}
function quantile(hist, inf, q) {
  const total = hist.reduce((a, b) => a + b, 0) + inf; if (!total) return 0;
  let cum = 0, lower = 0;
  for (let i = 0; i < bounds.length; i += 1) { if (cum + hist[i] >= q * total) return bounds[i]; cum += hist[i]; lower = bounds[i]; }
  return lower;
}
const g = (name, type, value) => [`# TYPE ${name} ${type}`, `${name} ${value}`];

function exposition() {
  const rps = recent.reduce((a, r) => a + r.n, 0) / 60;
  const reqCount = state.req.reduce((a, b) => a + b, 0) + state.reqInf;
  const beCount = state.be.reduce((a, b) => a + b, 0) + state.beInf;
  const L = [
    ...g("cloudshield_http_requests_total", "counter", state.total),
    ...g("cloudshield_http_requests_success_total", "counter", state.ok),
    ...g("cloudshield_http_requests_failed_total", "counter", state.failed),
    "# TYPE cloudshield_http_requests_by_method_total counter",
    ...Object.entries(state.methods).map(([m, v]) => `cloudshield_http_requests_by_method_total{method="${m}"} ${v}`),
    "# TYPE cloudshield_http_responses_by_status_total counter",
    ...Object.entries(state.status).filter(([, v]) => v > 0).map(([s, v]) => `cloudshield_http_responses_by_status_total{status="${s}"} ${v}`),
    ...histogram("cloudshield_http_request_duration_seconds", state.req, state.reqInf, state.reqSum),
    ...g("cloudshield_http_request_latency_min_seconds", "gauge", 0.0011),
    ...g("cloudshield_http_request_latency_max_seconds", "gauge", 3.4),
    ...g("cloudshield_http_request_latency_average_seconds", "gauge", reqCount ? (state.reqSum / reqCount).toFixed(6) : 0),
    "# TYPE cloudshield_http_request_latency_quantile_seconds gauge",
    ...[0.5, 0.9, 0.95, 0.99].map((q) => `cloudshield_http_request_latency_quantile_seconds{quantile="${q}"} ${quantile(state.req, state.reqInf, q)}`),
    ...g("cloudshield_http_requests_per_second", "gauge", rps.toFixed(6)),
    ...g("cloudshield_active_connections", "gauge", 3 + Math.floor(Math.random() * 6)),
    ...g("cloudshield_backend_connections", "gauge", 1 + Math.floor(Math.random() * 4)),
    ...g("cloudshield_total_accepted_connections_total", "counter", state.accepted),
    ...g("cloudshield_connection_failures_total", "counter", state.cf),
    ...g("cloudshield_backend_connection_failures_total", "counter", state.bcf),
    ...g("cloudshield_client_disconnects_total", "counter", 2),
    ...g("cloudshield_auth_failures_total", "counter", state.auth),
    ...g("cloudshield_authorization_failures_total", "counter", state.authz),
    ...g("cloudshield_rate_limit_rejections_total", "counter", state.rate),
    ...g("cloudshield_blocked_ip_requests_total", "counter", state.blocked),
    ...g("cloudshield_jwt_verification_failures_total", "counter", state.jwt),
    ...g("cloudshield_revoked_jwt_rejections_total", "counter", state.revoked),
    "# TYPE cloudshield_timeouts_total counter",
    ...Object.entries(state.to).map(([t, v]) => `cloudshield_timeouts_total{type="${t}"} ${v}`),
    ...g("cloudshield_output_buffer_limit_rejections_total", "counter", state.obl),
    ...g("cloudshield_output_backpressure_events_total", "counter", state.obp),
    ...histogram("cloudshield_backend_response_duration_seconds", state.be, state.beInf, state.beSum),
    ...g("cloudshield_backend_response_latency_min_seconds", "gauge", 0.0007),
    ...g("cloudshield_backend_response_latency_max_seconds", "gauge", 2.1),
    ...g("cloudshield_open_file_descriptors", "gauge", 12 + Math.floor(Math.random() * 8)),
    ...g("cloudshield_output_buffer_bytes", "gauge", Math.floor(Math.random() * 9000)),
    ...g("cloudshield_max_client_output_buffer_bytes", "gauge", 18_432),
    ...g("cloudshield_input_buffer_bytes", "gauge", Math.floor(Math.random() * 2000)),
    ...g("cloudshield_epoll_wait_calls_total", "counter", state.epollCalls),
    ...g("cloudshield_epoll_ready_events_total", "counter", state.epollEvents),
    ...g("cloudshield_epoll_wait_duration_seconds_total", "counter", state.epollSec.toFixed(6)),
  ];
  return `${L.join("\n")}\n`;
}

createServer((req, res) => {
  const path = new URL(req.url ?? "/", "http://x").pathname;
  const send = (code, type, body, extra = {}) => { res.writeHead(code, { "Content-Type": type, "X-Content-Type-Options": "nosniff", Connection: "close", ...extra }); res.end(body); };
  if (mode === "down-after-10s" && Date.now() - bootedAt > 10_000) return req.socket.destroy();
  if (path === "/health" && req.method === "GET") return send(200, "application/json", '{"status":"ok"}');
  if (path === "/health") return send(405, "text/plain", "Method Not Allowed\n");
  if (path === metricsPath && mode !== "no-metrics") {
    if (req.method !== "GET") return send(405, "text/plain", "Method Not Allowed\n");
    if (apiKey && req.headers["x-api-key"] !== apiKey) return send(401, "text/plain", "Unauthorized\n", { "Cache-Control": "no-store" });
    return send(200, "text/plain; version=0.0.4; charset=utf-8", exposition());
  }
  if (path === "/") return send(200, "text/plain", "CloudShield Gateway is running.\n");
  return send(404, "text/plain", "Not Found\n");
}).listen(port, "127.0.0.1", () => console.log(`mock gateway (QA fixture) on http://127.0.0.1:${port} mode=${mode}`));
void restartAt;
