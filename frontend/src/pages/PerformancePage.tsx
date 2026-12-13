import { motion } from "framer-motion";
import { FlaskConical } from "lucide-react";
import { Counter } from "../components/ui/Controls";
import { DataNotice } from "../components/ui/DataNotice";
import { EmptyState, KeyValue, Notice, PageHeader, Panel } from "../components/ui/Primitives";
import { Meter } from "../components/viz/DistributionBar";
import { Kpi, KpiStrip } from "../components/viz/Kpi";
import { LatencyRuler } from "../components/viz/LatencyRuler";
import { ChartLegend, SessionChart } from "../components/viz/SessionChart";
import type { ChartSeries } from "../components/viz/SessionChart";
import { useGateway } from "../hooks/GatewayIntegration";
import { usePreferences } from "../hooks/Preferences";
import { fmtBytes, fmtCompact, fmtInt, fmtMs, fmtRate, fmtClock, NA } from "../lib/format";
import { backendMarkers, requestMarkers } from "../lib/view";
import { histogramQuantile, ratio } from "../services/gateway/derive";

const THROUGHPUT: ChartSeries[] = [
  { key: "gatewayRequestsPerSecond", label: "Gateway 60 s mean", color: "#38a3ff", area: true },
  { key: "scrapeRequestsPerSecond", label: "Between scrapes", color: "#31d9f2" },
];
const CONNECTIONS: ChartSeries[] = [
  { key: "activeConnections", label: "Client connections", color: "#38a3ff", area: true },
  { key: "backendConnections", label: "Backend connections", color: "#31d9f2" },
];
const EPOLL: ChartSeries[] = [
  { key: "epollCallsPerSecond", label: "epoll_wait calls / s", color: "#38a3ff" },
  { key: "epollEventsPerSecond", label: "Ready events / s", color: "#31d9f2" },
];

const stagger = { show: { transition: { staggerChildren: 0.06 } } };
const reveal = { hidden: { opacity: 0, y: 10 }, show: { opacity: 1, y: 0, transition: { duration: 0.45, ease: [0.22, 1, 0.36, 1] as const } } };

function SessionPlaceholder({ count, hasMetrics }: { count: number; hasMetrics: boolean }) {
  return <EmptyState title={hasMetrics ? `Collecting samples (${count} of 2)` : "No metrics to chart"} className="min-h-[220px]">{hasMetrics ? "Appears after the second successful scrape. Nothing is back-filled." : "Charts are drawn only from real scrapes."}</EmptyState>;
}

export default function PerformancePage() {
  const g = useGateway();
  const { reducedMotion } = usePreferences();
  const m = g.metrics;
  const samples = g.series.samples;
  const ready = samples.length >= 2;
  const meta = g.deployment.status === "available" ? g.deployment.metadata : null;
  const benchmarks = meta?.benchmarks ?? [];
  const spark = (key: keyof (typeof samples)[number]) => samples.map((s) => s[key] as number | undefined);
  const eventsPerWait = ratio(m?.epollReadyEvents, m?.epollWaitCalls);
  const meanWaitMs = m?.epollWaitCalls && m.epollWaitDurationSeconds !== undefined && m.epollWaitCalls > 0 ? (m.epollWaitDurationSeconds / m.epollWaitCalls) * 1000 : undefined;
  const motionProps = reducedMotion ? { initial: false as const } : { initial: "hidden" as const, animate: "show" as const };
  const bq = (q: number) => histogramQuantile(m?.backendHistogram, q);
  const fmtQ = (v: ReturnType<typeof bq>) => (v ? `${v.lowerBoundOnly ? "≥ " : ""}${fmtMs(v.valueMs)}` : NA);

  return (
    <motion.div variants={stagger} {...motionProps} className="space-y-5">
      <motion.div variants={reveal}>
        <PageHeader title="Performance & Analytics" description="Throughput, latency, resource pressure and event-loop activity from the gateway's Prometheus metrics. The gateway holds no history, so time-series views are collected by this tab." />
        <DataNotice />
      </motion.div>

      <motion.div variants={reveal}>
        <KpiStrip columns="md:grid-cols-3 2xl:grid-cols-6">
          <Kpi label="Requests per second" value={m?.requestsPerSecond} format={fmtRate} unit="req/s" sub="Trailing 60 s mean" spark={spark("gatewayRequestsPerSecond")} />
          <Kpi label="Request avg latency" value={m?.averageRequestLatencyMs} format={fmtMs} sub={m ? `max ${fmtMs(m.maximumRequestLatencyMs)}` : undefined} />
          <Kpi label="Backend avg latency" value={m?.averageBackendLatencyMs} format={fmtMs} sub={m ? `max ${fmtMs(m.maximumBackendLatencyMs)}` : undefined} />
          <Kpi label="Accepted connections" value={m?.acceptedConnections} format={fmtCompact} sub="Cumulative" />
          <Kpi label="Open descriptors" value={m?.trackedFileDescriptors} format={fmtInt} sub="Tracked by the gateway" spark={spark("openFileDescriptors")} />
          <Kpi label="Output backpressure" value={m?.outputBackpressureEvents} format={fmtInt} danger sub="Send would block" />
        </KpiStrip>
      </motion.div>

      <motion.div variants={reveal} className="grid gap-5 xl:grid-cols-2">
        <Panel title="Request throughput" provenance={["session", "gateway"]} description={ready ? `${samples.length} samples since ${fmtClock(g.series.startedAt)}` : "Collected by this tab"}>
          {ready ? <><div className="mb-3"><ChartLegend series={THROUGHPUT} /></div><SessionChart id="pf-rps" samples={samples} series={THROUGHPUT} format={fmtRate} height={230} /></> : <SessionPlaceholder count={samples.length} hasMetrics={!!m} />}
        </Panel>
        <Panel title="Connections" provenance={["session", "gateway"]} description="Open TCP connections at each scrape.">
          {ready ? <><div className="mb-3"><ChartLegend series={CONNECTIONS} /></div><SessionChart id="pf-conn" samples={samples} series={CONNECTIONS} format={fmtInt} height={230} /></> : <SessionPlaceholder count={samples.length} hasMetrics={!!m} />}
        </Panel>
      </motion.div>

      <motion.div variants={reveal} className="grid gap-5 xl:grid-cols-2">
        <Panel title="Request duration" provenance={["gateway", "derived"]} description="Time from accept to completion. Buckets are fixed; percentiles are approximate.">
          <p className="mono mb-1 text-right text-[12.5px] text-fg-3">avg {fmtMs(m?.averageRequestLatencyMs)} · min {fmtMs(m?.minimumRequestLatencyMs)} · max {fmtMs(m?.maximumRequestLatencyMs)}</p>
          {m ? <LatencyRuler histogram={m.requestHistogram} markers={requestMarkers(m)} idleLabel="No completed requests yet" /> : <EmptyState title="Metrics unavailable" className="min-h-40" />}
        </Panel>
        <Panel title="Backend response duration" provenance={["gateway", "derived"]} description="Gateway-to-backend response time. Percentiles are interpolated from histogram buckets in this browser.">
          <p className="mono mb-1 text-right text-[12.5px] text-fg-3">avg {fmtMs(m?.averageBackendLatencyMs)} · min {fmtMs(m?.minimumBackendLatencyMs)} · max {fmtMs(m?.maximumBackendLatencyMs)}</p>
          {m ? <LatencyRuler histogram={m.backendHistogram} markers={backendMarkers(m)} idleLabel="No backend responses timed yet" /> : <EmptyState title="Metrics unavailable" className="min-h-40" />}
        </Panel>
      </motion.div>

      <motion.div variants={reveal} className="grid gap-5 lg:grid-cols-3">
        <Panel title="Percentile ladder" provenance={["gateway", "derived"]} description="Request percentiles come from the gateway. Backend percentiles are derived here.">
          <div className="overflow-x-auto"><table className="w-full text-left text-[13.5px]">
            <thead><tr className="text-[12.5px] text-fg-3"><th className="pb-2 font-medium">Percentile</th><th className="pb-2 text-right font-medium">Request</th><th className="pb-2 text-right font-medium">Backend</th></tr></thead>
            <tbody className="divide-y divide-line-soft mono">
              {([["p50", m?.p50RequestLatencyMs, 0.5], ["p90", m?.p90RequestLatencyMs, 0.9], ["p95", m?.p95RequestLatencyMs, 0.95], ["p99", m?.p99RequestLatencyMs, 0.99]] as const).map(([label, request, q]) => (
                <tr key={label}><td className="py-2 font-sans text-fg-2">{label}</td><td className="py-2 text-right">{fmtMs(request)}</td><td className="py-2 text-right">{fmtQ(bq(q))}</td></tr>
              ))}
            </tbody></table></div>
        </Panel>
        <Panel title="Buffers and backpressure" provenance="gateway" description="Pending bytes at the last scrape.">
          <dl>
            <KeyValue label="Input buffers" value={fmtBytes(m?.inputBufferBytes)} />
            <KeyValue label="Output buffers" value={fmtBytes(m?.outputBufferBytes)} />
            <KeyValue label="Largest client output buffer" value={fmtBytes(m?.maximumClientOutputBufferBytes)} />
          </dl>
          {meta?.limits?.maxOutputBytes !== undefined && m?.maximumClientOutputBufferBytes !== undefined && (
            <div className="mt-3"><div className="mb-1.5 flex justify-between text-[12.5px] text-fg-3"><span>Largest buffer vs output limit</span><span className="mono">{fmtBytes(meta.limits.maxOutputBytes)}</span></div><Meter value={m.maximumClientOutputBufferBytes} max={meta.limits.maxOutputBytes} /><p className="mt-1.5 text-[12px] text-fg-3">Limit is operator-supplied.</p></div>
          )}
          <div className="mt-4 grid grid-cols-2 gap-3"><Counter label="Backpressure events" value={m?.outputBackpressureEvents} /><Counter label="Output limit rejections" value={m?.outputBufferLimitRejections} /></div>
        </Panel>
        <Panel title="Connection health" provenance="gateway" description="Cumulative since gateway start.">
          <div className="grid grid-cols-2 gap-3">
            <Counter label="Accepted" value={m?.acceptedConnections} />
            <Counter label="Connection failures" value={m?.connectionFailures} />
            <Counter label="Backend failures" value={m?.backendConnectionFailures} />
            <Counter label="Client disconnects" value={m?.clientDisconnects} hint="Transport-error client removals" />
          </div>
        </Panel>
      </motion.div>

      <motion.div variants={reveal}>
        <Panel title="Event loop (epoll)" provenance={["gateway", "derived", "session"]} description="The gateway is one thread around epoll_wait. Rates are between this tab's scrapes; ratios are lifetime means.">
          <div className="grid gap-6 lg:grid-cols-[1fr_1.6fr]">
            <div>
              <div className="grid grid-cols-2 gap-3">
                <Counter label="epoll_wait calls" value={m?.epollWaitCalls} />
                <Counter label="Ready events" value={m?.epollReadyEvents} />
              </div>
              <dl className="mt-3">
                <KeyValue label="Total wait time" value={m?.epollWaitDurationSeconds !== undefined ? fmtMs(m.epollWaitDurationSeconds * 1000) : NA} />
                <KeyValue label="Events per wait" value={eventsPerWait !== undefined ? eventsPerWait.toFixed(2) : NA} hint="ready events ÷ wait calls, lifetime" />
                <KeyValue label="Mean wait duration" value={fmtMs(meanWaitMs)} hint="total wait time ÷ wait calls, lifetime" />
              </dl>
            </div>
            <div>{ready ? <><div className="mb-3"><ChartLegend series={EPOLL} /></div><SessionChart id="pf-epoll" samples={samples} series={EPOLL} format={fmtRate} height={200} /></> : <SessionPlaceholder count={samples.length} hasMetrics={!!m} />}</div>
          </div>
        </Panel>
      </motion.div>

      <motion.div variants={reveal}>
        <Panel title={<span className="flex items-center gap-2"><FlaskConical size={17} className="text-blue-300" />Benchmarking</span>} provenance={["reference", ...(benchmarks.length ? ["operator" as const] : [])]}
          description="Methodology of the benchmark that ships with the gateway. This console never runs it.">
          <div className="grid gap-6 lg:grid-cols-2 [&>*]:min-w-0">
            <ul className="space-y-2 text-[13.5px] leading-snug text-fg-2">
              <li>A Python HTTP load client at <code className="mono break-all text-fg-1">gateway/tests/benchmark/benchmark_http.py</code>.</li>
              <li>Issues GET requests over plain HTTP against a local gateway, with bounded sampling.</li>
              <li>The repository tests only its URL, header and percentile helpers. It makes no production performance claim.</li>
              <li>Run it yourself against a controlled instance. Do not point load at a production gateway.</li>
            </ul>
            {benchmarks.length ? (
              <div className="overflow-x-auto"><table className="w-full min-w-[420px] text-left text-[13px]">
                <thead><tr className="text-[12.5px] text-fg-3"><th className="pb-2 font-medium">Run</th><th className="pb-2 text-right font-medium">Req/s</th><th className="pb-2 text-right font-medium">p95</th><th className="pb-2 text-right font-medium">p99</th></tr></thead>
                <tbody className="divide-y divide-line-soft">{benchmarks.map((b) => (
                  <tr key={b.label}><td className="py-2 pr-3"><p className="text-fg-1">{b.label}</p><p className="text-[12px] text-fg-3">{b.tool}{b.recordedAt ? ` · ${b.recordedAt}` : ""}{b.concurrency ? ` · ${b.concurrency} workers` : ""}</p></td>
                    <td className="mono py-2 text-right">{fmtRate(b.requestsPerSecond)}</td><td className="mono py-2 text-right">{fmtMs(b.p95Ms)}</td><td className="mono py-2 text-right">{fmtMs(b.p99Ms)}</td></tr>))}</tbody></table>
                <p className="mt-2 text-[12px] text-fg-3">Recorded by the operator and read from deployment metadata. Not measured by this console.</p></div>
            ) : (
              <EmptyState title="No benchmark results supplied" className="min-h-36">Results appear here only when the operator adds them to the deployment metadata file. No numbers are estimated.</EmptyState>
            )}
          </div>
        </Panel>
      </motion.div>

      <Notice tone="neutral" title="About the approximations">The gateway reports percentiles from fixed buckets (1 ms to 10 s), so they carry bucket-width error. Rates between scrapes are exact counter differences over the actual elapsed time and are dropped across a gateway restart.</Notice>
    </motion.div>
  );
}
