import { motion } from "framer-motion";
import { Activity } from "lucide-react";
import { DataNotice } from "../components/ui/DataNotice";
import { EmptyState, KeyValue, PageHeader, Panel } from "../components/ui/Primitives";
import { DistributionBar } from "../components/viz/DistributionBar";
import { GatePipeline } from "../components/viz/GatePipeline";
import { GatewayFlow } from "../components/viz/GatewayFlow";
import { Kpi, KpiStrip } from "../components/viz/Kpi";
import { LatencyRuler } from "../components/viz/LatencyRuler";
import { ChartLegend, SessionChart } from "../components/viz/SessionChart";
import type { ChartSeries } from "../components/viz/SessionChart";
import { useGateway } from "../hooks/GatewayIntegration";
import { usePreferences } from "../hooks/Preferences";
import { cn } from "../lib/cn";
import { describeConnection } from "../lib/connection";
import { fmtClock, fmtCompact, fmtInt, fmtMs, fmtPercent, fmtRate } from "../lib/format";
import { backendEvidence, backendMarkers, backendP95, methodSegments, requestMarkers, statusSegments } from "../lib/view";
import { ratio } from "../services/gateway/derive";

const THROUGHPUT: ChartSeries[] = [
  { key: "gatewayRequestsPerSecond", label: "Gateway 60 s mean", color: "#38a3ff", area: true },
  { key: "scrapeRequestsPerSecond", label: "Between scrapes", color: "#31d9f2" },
  { key: "scrapeFailedPerSecond", label: "Failed between scrapes", color: "#ff334f" },
];

const stagger = { show: { transition: { staggerChildren: 0.06 } } };
const reveal = { hidden: { opacity: 0, y: 10 }, show: { opacity: 1, y: 0, transition: { duration: 0.45, ease: [0.22, 1, 0.36, 1] as const } } };

export default function CommandCenterPage() {
  const g = useGateway();
  const { reducedMotion } = usePreferences();
  const m = g.metrics;
  const samples = g.series.samples;
  const conn = describeConnection(g.connectionState);
  const evidence = backendEvidence(m);
  const backendAddress = g.deployment.status === "available" && g.deployment.metadata.backend?.address
    ? `${g.deployment.metadata.backend.address}${g.deployment.metadata.backend.port !== undefined ? `:${g.deployment.metadata.backend.port}` : ""}`
    : "Address not supplied";
  const p95Backend = backendP95(m);
  const errorRate = ratio(m?.failedRequests, m?.totalRequests);
  const spark = (key: keyof (typeof samples)[number]) => samples.map((s) => s[key] as number | undefined);
  const gatewayState = g.connectionState === "connected" ? "up" : g.connectionState === "disconnected" ? "down" : g.connectionState === "connecting" ? "checking" : "unknown";
  const asMotion = reducedMotion ? { initial: false as const } : { initial: "hidden" as const, animate: "show" as const };

  return (
    <motion.div variants={stagger} {...asMotion} className="space-y-5">
      <motion.div variants={reveal}>
        <PageHeader title="Command Center" description="Gateway health and security telemetry, read from GET /health and the authenticated Prometheus endpoint. Nothing on this page is simulated."/>
        <DataNotice />
      </motion.div>

      <motion.div variants={reveal}>
        <Panel className="reticle" title="Gateway architecture and request lifecycle" provenance={["gateway", "reference"]}
          description="Client to CloudShield to the configured backend. Each lifecycle stage shows the cumulative rejection counter the gateway records for it.">
          <dl className="mb-5 grid grid-cols-2 gap-x-6 gap-y-3 rounded-lg border border-line-soft bg-ink-950/35 px-4 py-3 sm:grid-cols-4">
            <div><dt className="text-[12px] text-fg-3">Gateway health</dt><dd className={cn("text-[14px] font-medium", conn.tone === "ok" ? "text-ok" : conn.tone === "crit" ? "text-red-400" : conn.tone === "warn" ? "text-warn" : "text-fg-2")}>{conn.label}</dd></div>
            <div><dt className="text-[12px] text-fg-3">HTTP status</dt><dd className="mono text-[14px]">{g.health ? g.health.statusCode : "—"}</dd></div>
            <div><dt className="text-[12px] text-fg-3">Health-check latency</dt><dd className="mono text-[14px]">{g.health ? fmtMs(g.health.latencyMs) : "—"}</dd></div>
            <div><dt className="text-[12px] text-fg-3">Last successful check</dt><dd className="mono text-[14px]">{fmtClock(g.lastSuccessfulHealthAt)}</dd></div>
          </dl>
          <GatewayFlow
            gatewayState={gatewayState}
            backendLane={evidence.lane}
            gatewayChip={{ tone: conn.tone, label: conn.label }}
            healthLine={g.health ? `${g.health.statusCode} · ${fmtMs(g.health.latencyMs)}` : "—"}
            acceptedConnections={fmtCompact(m?.acceptedConnections)}
            activeClients={fmtInt(m?.activeConnections)}
            backendSockets={fmtInt(m?.backendConnections)}
            backendEvidence={evidence.label}
            backendTone={evidence.tone}
            backendAddress={backendAddress}
          />
          <div className="mt-6 border-t border-line-soft pt-5">
            <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
              <h3 className="text-[14px] font-semibold">Security and reliability telemetry</h3>
              <p className="text-[12.5px] text-fg-3">Cumulative since gateway start · reset on restart · totals, not individual events</p>
            </div>
            <GatePipeline metrics={m} />
          </div>
        </Panel>
      </motion.div>

      <motion.div variants={reveal}>
        <KpiStrip>
          <Kpi label="Total requests" value={m?.totalRequests} format={fmtCompact} sub={m ? `${fmtInt(m.successfulRequests)} succeeded` : "Metrics unavailable"} spark={spark("totalRequests")} />
          <Kpi label="Requests per second" value={m?.requestsPerSecond} format={fmtRate} unit="req/s" sub="Trailing 60 s mean" spark={spark("gatewayRequestsPerSecond")} />
          <Kpi label="Active clients" value={m?.activeConnections} format={fmtInt} sub="Open client TCP connections" spark={spark("activeConnections")} />
          <Kpi label="Active backends" value={m?.backendConnections} format={fmtInt} sub="Open backend TCP sockets" spark={spark("backendConnections")} />
          <Kpi label="Failed requests" value={m?.failedRequests} format={fmtCompact} danger sub={errorRate !== undefined ? `${fmtPercent(errorRate)} of all requests` : "non-2xx / non-3xx"} spark={spark("failedRequests")} />
          <Kpi label="Authentication failures" value={m?.authenticationFailures} format={fmtInt} danger sub="Cumulative · 401 decisions" spark={spark("authenticationFailures")} />
          <Kpi label="Rate-limit rejections" value={m?.rateLimitRejections} format={fmtInt} danger sub="Cumulative · 429 responses" spark={spark("rateLimitRejections")} />
          <Kpi label="Request latency p95" value={m?.p95RequestLatencyMs} format={fmtMs} sub="Approximate · bucket-based" spark={spark("p95RequestLatencyMs")} sparkColor="#f5a623" />
        </KpiStrip>
      </motion.div>

      <motion.div variants={reveal} className="grid gap-5 lg:grid-cols-3">
        <Panel className="lg:col-span-2" title="Request throughput" provenance={["session", "gateway"]}
          description={samples.length >= 2 ? `${samples.length} samples collected by this tab since ${fmtClock(g.series.startedAt)}. The gateway keeps no history; reloading clears this chart.` : "Built from scrapes collected by this browser tab. The gateway stores no history."}
>
          {samples.length >= 2 ? (
            <div className="flex h-full flex-col"><div className="mb-3"><ChartLegend series={THROUGHPUT} /></div><div className="min-h-[260px] flex-1"><SessionChart id="cc-throughput" samples={samples} series={THROUGHPUT} format={fmtRate} height="fill" /></div></div>
          ) : (
            <EmptyState icon={<Activity size={22} />} title={m ? `Collecting samples (${samples.length} of 2)` : "No metrics to chart"} className="min-h-[260px]">
              {m ? "The chart appears after the second successful scrape. Nothing is back-filled." : "Throughput is plotted only from real scrapes. Resolve the connection issue above to begin collecting."}
            </EmptyState>
          )}
        </Panel>

        <div className="grid gap-5">
          <Panel title="Responses by status" provenance="gateway" description="Every completed request, grouped by status class.">
            <DistributionBar segments={statusSegments(m)} emptyLabel={m ? "No completed requests recorded yet." : "Unavailable without metrics."} />
          </Panel>
          <Panel title="Requests by method" provenance="gateway">
            <DistributionBar segments={methodSegments(m)} emptyLabel={m ? "No method counts recorded yet." : "Unavailable without metrics."} />
          </Panel>
        </div>
      </motion.div>

      <motion.div variants={reveal} className="grid gap-5 lg:grid-cols-3">
        <Panel className="lg:col-span-2" title="Latency distribution" provenance={["gateway", "derived"]}
          description="Fixed histogram buckets on a logarithmic axis. Percentile markers are approximations interpolated within a bucket.">
          <div className="space-y-6">
            <div>
              <p className="mb-1 flex items-baseline justify-between text-[13px] text-fg-2">Request duration <span className="mono text-fg-3">avg {fmtMs(m?.averageRequestLatencyMs)} · min {fmtMs(m?.minimumRequestLatencyMs)} · max {fmtMs(m?.maximumRequestLatencyMs)}</span></p>
              {m ? <LatencyRuler histogram={m.requestHistogram} markers={requestMarkers(m)} idleLabel="No completed requests yet" /> : <EmptyState title="Metrics unavailable" className="min-h-32" />}
            </div>
            <div>
              <p className="mb-1 flex items-baseline justify-between text-[13px] text-fg-2">Backend response <span className="mono text-fg-3">avg {fmtMs(m?.averageBackendLatencyMs)} · p95 {p95Backend ? `${p95Backend.lowerBoundOnly ? "≥" : ""}${fmtMs(p95Backend.valueMs)}` : "—"}</span></p>
              {m ? <LatencyRuler histogram={m.backendHistogram} markers={backendMarkers(m)} barHeight={90} idleLabel="No backend responses timed yet" /> : <EmptyState title="Metrics unavailable" className="min-h-32" />}
            </div>
          </div>
        </Panel>

        <Panel title="Reliability counters" provenance="gateway" description="Cumulative since gateway start.">
          <dl>
            <KeyValue label="Client timeouts" value={<Count v={m?.clientTimeouts} />} />
            <KeyValue label="Backend timeouts" value={<Count v={m?.backendTimeouts} />} />
            <KeyValue label="Request timeouts" value={<Count v={m?.requestTimeouts} />} />
            <KeyValue label="Connection failures" value={<Count v={m?.connectionFailures} />} />
            <KeyValue label="Backend connection failures" value={<Count v={m?.backendConnectionFailures} />} />
            <KeyValue label="Output buffer limit rejections" value={<Count v={m?.outputBufferLimitRejections} />} />
            <KeyValue label="Output backpressure events" value={<Count v={m?.outputBackpressureEvents} />} />
          </dl>
        </Panel>
      </motion.div>
    </motion.div>
  );
}

function Count({ v }: { v: number | undefined }) {
  return <span className={cn(v !== undefined && v > 0 && "text-red-400")}>{fmtInt(v)}</span>;
}
