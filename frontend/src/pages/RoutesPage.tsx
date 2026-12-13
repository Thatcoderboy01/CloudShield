import { motion } from "framer-motion";
import { ArrowRight } from "lucide-react";
import { MethodBadge } from "../components/ui/Controls";
import { DataNotice } from "../components/ui/DataNotice";
import { Chip, Notice, PageHeader, Panel } from "../components/ui/Primitives";
import type { Tone } from "../components/ui/Primitives";
import { useGateway } from "../hooks/GatewayIntegration";
import { usePreferences } from "../hooks/Preferences";
import { cn } from "../lib/cn";
import { fmtInt } from "../lib/format";

interface RouteEntry {
  method: string; path: string; scope: "local" | "backend" | "proxy"; purpose: string; auth: string; response: string; live?: "health";
}

const stagger = { show: { transition: { staggerChildren: 0.06 } } };
const reveal = { hidden: { opacity: 0, y: 10 }, show: { opacity: 1, y: 0, transition: { duration: 0.45, ease: [0.22, 1, 0.36, 1] as const } } };

const STATUSES: { code: number; meaning: string }[] = [
  { code: 400, meaning: "Malformed or incomplete HTTP request" },
  { code: 401, meaning: "Missing or invalid credentials" },
  { code: 403, meaning: "Authenticated, but the role is not allowed" },
  { code: 404, meaning: "Unknown local route" },
  { code: 405, meaning: "Wrong method for /, /health or the metrics path" },
  { code: 408, meaning: "Client or request timeout" },
  { code: 413, meaning: "Request body or output limit exceeded" },
  { code: 429, meaning: "Rate limit, with an integer Retry-After" },
  { code: 431, meaning: "Request headers too large" },
  { code: 500, meaning: "Metrics or internal response limit" },
  { code: 502, meaning: "Backend connection, communication or parse failure" },
  { code: 503, meaning: "Client or backend capacity exhausted" },
  { code: 504, meaning: "Backend connect, response or request deadline" },
  { code: 499, meaning: "Accounting only: the client left before a response was generated. Never sent on the wire." },
];

const scopeTone: Record<RouteEntry["scope"], { tone: Tone; label: string }> = {
  local: { tone: "info", label: "Gateway-local" },
  backend: { tone: "cyan", label: "Backend via proxy" },
  proxy: { tone: "cyan", label: "Reverse proxy" },
};

export default function RoutesPage() {
  const { metrics: m, deployment, connectionState } = useGateway();
  const { reducedMotion } = usePreferences();
  const meta = deployment.status === "available" ? deployment.metadata : null;
  const metricsPath = meta && "metricsPath" in meta && meta.metricsPath !== undefined ? meta.metricsPath : undefined;
  const backend = meta?.backend?.address ? `${meta.backend.address}${meta.backend.port !== undefined ? `:${meta.backend.port}` : ""}` : null;
  const motionProps = reducedMotion ? { initial: false as const } : { initial: "hidden" as const, animate: "show" as const };

  const routes: RouteEntry[] = [
    { method: "GET", path: "/", scope: "local", purpose: "Service banner", auth: "Public unless a protected prefix or role rule matches", response: "200 text/plain. 405 for other methods.", live: undefined },
    { method: "GET", path: "/health", scope: "local", purpose: "Gateway liveness. Not backend health.", auth: "Public by default. May be explicitly protected.", response: "200 application/json {\"status\":\"ok\"}. 405 for other methods.", live: "health" },
    { method: "GET", path: metricsPath === null ? "Metrics disabled" : metricsPath ?? "Configured metrics path", scope: "local", purpose: "Prometheus text snapshot", auth: "Always authenticated. Public-route rules cannot bypass this.", response: "200 text/plain version=0.0.4. 401, 403, 405, 429." },
    { method: "GET", path: "/api/hello", scope: "backend", purpose: "Development backend greeting (Node.js, Express)", auth: "Protected by default through the /api/ prefix", response: "200 JSON from the backend. Gateway statuses may apply." },
    { method: "GET", path: "/api/health", scope: "backend", purpose: "Development backend health. Separate from /health.", auth: "Protected by default through the /api/ prefix", response: "200 {\"status\":\"healthy\"} from the backend." },
    { method: "ANY", path: "/api/*", scope: "proxy", purpose: "Reverse proxy to the single configured IPv4 backend", auth: "Protected by default. Prefixes and roles are configurable.", response: "Upstream 100–599 with Content-Length, or 400, 401, 403, 408, 413, 429, 431, 502, 503, 504." },
  ];

  return (
    <motion.div variants={stagger} {...motionProps} className="space-y-5">
      <motion.div variants={reveal}>
        <PageHeader title="Gateway Routes" description="The verified route set. The gateway has no dynamic route registry, so this is a fixed reference of implemented behaviour, not a live route listing, and it cannot be edited." />
        <DataNotice needsMetrics={false} />
      </motion.div>

      <motion.div variants={reveal}>
        <Panel title="How a target is resolved" provenance="reference" description="After rate limiting and authorization, the gateway resolves the request target in this order.">
          <div className="grid items-stretch gap-3 lg:grid-cols-[1fr_auto_1fr_auto_1fr_auto_1fr]">
            {[
              { t: "Metrics path?", d: "Exact match on the configured path. Served locally, authentication forced.", tone: "info" as Tone },
              { t: "Starts with /api/ ?", d: "Forwarded to the configured backend. Response parsed and relayed.", tone: "cyan" as Tone },
              { t: "Local router", d: "GET / and GET /health. Wrong method returns 405.", tone: "info" as Tone },
              { t: "Anything else", d: "Plain-text 404.", tone: "neutral" as Tone },
            ].flatMap((step, index, all) => [
              <div key={step.t} className={cn("rounded-lg border bg-ink-950/35 p-3.5", step.tone === "cyan" ? "border-cyan-500/30" : "border-line-soft")}>
                <p className="text-[14px] font-medium">{step.t}</p><p className="mt-1 text-[12.5px] leading-snug text-fg-3">{step.d}</p>
              </div>,
              index < all.length - 1 ? <ArrowRight key={`a${index}`} size={16} className="hidden self-center text-line lg:block" aria-hidden /> : null,
            ])}
          </div>
        </Panel>
      </motion.div>

      <motion.div variants={reveal}>
        <Panel title="Route inventory" provenance={["reference", ...(meta ? ["operator" as const] : [])]} description={backend ? `Backend destination ${backend}, from operator-supplied deployment metadata.` : "Backend destination is not supplied. The gateway does not report it."}>
          <ul className="divide-y divide-line-soft">
            {routes.map((route) => {
              const scope = scopeTone[route.scope];
              return (
                <li key={route.method + route.path} className="grid gap-x-6 gap-y-2 py-4 first:pt-0 last:pb-0 md:grid-cols-[minmax(0,1.1fr)_minmax(0,1.6fr)_minmax(0,1.6fr)]">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2"><MethodBadge method={route.method} /><code className="mono break-all text-[14px] text-fg-1">{route.path}</code></div>
                    <div className="mt-2 flex flex-wrap gap-2">
                      <Chip tone={scope.tone}>{scope.label}</Chip>
                      {route.live === "health" && (
                        <Chip tone={connectionState === "connected" ? "ok" : connectionState === "disconnected" ? "crit" : "neutral"} dot>
                          {connectionState === "connected" ? "Reachable now" : connectionState === "disconnected" ? "Unreachable" : "Not checked"}
                        </Chip>
                      )}
                    </div>
                  </div>
                  <div><p className="text-[12.5px] text-fg-3">Purpose and authentication</p><p className="text-[13.5px] text-fg-1">{route.purpose}</p><p className="text-[13px] text-fg-2">{route.auth}</p></div>
                  <div><p className="text-[12.5px] text-fg-3">Expected response</p><p className="text-[13.5px] text-fg-2">{route.response}</p></div>
                </li>
              );
            })}
          </ul>
        </Panel>
      </motion.div>

      <motion.div variants={reveal} className="grid gap-5 lg:grid-cols-3">
        <Panel className="lg:col-span-2" title="Response statuses" provenance={["reference", "gateway"]} description="What each status means at the gateway. The count column is the cumulative number the gateway has recorded for that status.">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[420px] text-left text-[13.5px]">
              <thead><tr className="text-[12.5px] text-fg-3"><th className="pb-2 font-medium">Status</th><th className="pb-2 font-medium">Meaning</th><th className="pb-2 text-right font-medium">Recorded</th></tr></thead>
              <tbody className="divide-y divide-line-soft">
                {STATUSES.map((status) => {
                  const count = m ? (m.responseStatuses.find((s) => s.status === status.code)?.count ?? 0) : undefined;
                  const error = status.code >= 500 || status.code === 499;
                  return (
                    <tr key={status.code}>
                      <td className={cn("mono py-2 pr-4 align-top", error ? "text-red-400" : status.code >= 400 ? "text-warn" : "text-fg-1")}>{status.code}</td>
                      <td className="py-2 pr-4 text-fg-2">{status.meaning}</td>
                      <td className="mono py-2 text-right align-top text-fg-1">{fmtInt(count)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title="On every generated response" provenance="reference">
          <ul className="space-y-3 text-[13.5px] text-fg-2">
            <li><code className="mono text-fg-1">X-Request-ID</code>: a 128-bit identifier generated per connection, or a valid supplied one. It is forwarded to the backend and returned to the client so logs can be correlated.</li>
            <li><code className="mono text-fg-1">X-Content-Type-Options: nosniff</code> and <code className="mono text-fg-1">Referrer-Policy: no-referrer</code>.</li>
            <li><code className="mono text-fg-1">Connection: close</code>. One request per connection, no keep-alive or pipelining.</li>
            <li>Authentication failures add <code className="mono text-fg-1">Cache-Control: no-store</code>. JWT modes add <code className="mono text-fg-1">WWW-Authenticate: Bearer</code>.</li>
            <li>The proxy strips <code className="mono text-fg-1">Authorization</code>, <code className="mono text-fg-1">X-API-Key</code> and hop-by-hop headers before reaching the backend.</li>
          </ul>
        </Panel>
      </motion.div>

      <motion.div variants={reveal}>
        <Notice tone="neutral" title="Not available">Per-route traffic or latency, a live route list, and any way to add or edit routes. Metrics carry no route labels.</Notice>
      </motion.div>
    </motion.div>
  );
}
