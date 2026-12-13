import { motion } from "framer-motion";
import { FileJson, ArrowRight } from "lucide-react";
import { DataNotice } from "../components/ui/DataNotice";
import { Chip, EmptyState, KeyValue, Notice, PageHeader, Panel } from "../components/ui/Primitives";
import { Meter } from "../components/viz/DistributionBar";
import { GatewayFlow } from "../components/viz/GatewayFlow";
import { useGateway } from "../hooks/GatewayIntegration";
import { usePreferences } from "../hooks/Preferences";
import { describeConnection, describeMetrics } from "../lib/connection";
import { fmtBytes, fmtClock, fmtCompact, fmtDurationMs, fmtInt, fmtMs, NA } from "../lib/format";
import { backendEvidence } from "../lib/view";

const stagger = { show: { transition: { staggerChildren: 0.06 } } };
const reveal = { hidden: { opacity: 0, y: 10 }, show: { opacity: 1, y: 0, transition: { duration: 0.45, ease: [0.22, 1, 0.36, 1] as const } } };

const ns = "Not supplied";
const endpoint = (e?: { address?: string; port?: number }) => (e?.address ? `${e.address}${e.port !== undefined ? `:${e.port}` : ""}` : undefined);

export default function InfrastructurePage() {
  const g = useGateway();
  const { reducedMotion } = usePreferences();
  const m = g.metrics;
  const conn = describeConnection(g.connectionState);
  const mt = describeMetrics(g.metricsState);
  const meta = g.deployment.status === "available" ? g.deployment.metadata : null;
  const evidence = backendEvidence(m);
  const listener = endpoint(meta?.listener);
  const backend = endpoint(meta?.backend);
  const gatewayState = g.connectionState === "connected" ? "up" : g.connectionState === "disconnected" ? "down" : g.connectionState === "connecting" ? "checking" : "unknown";
  const motionProps = reducedMotion ? { initial: false as const } : { initial: "hidden" as const, animate: "show" as const };
  const lim = meta?.limits;
  const metricsPathText = meta === null ? ns : meta.metricsPath === undefined ? ns : meta.metricsPath === null ? "Disabled" : meta.metricsPath;

  return (
    <motion.div variants={stagger} {...motionProps} className="space-y-5">
      <motion.div variants={reveal}>
        <PageHeader title="Infrastructure & Connection" description="Live connection state, plus the gateway's deployment configuration when an operator supplies it. The gateway exposes no configuration endpoint, so configuration is never read from it." />
        <DataNotice />
      </motion.div>

      <motion.div variants={reveal}>
        <Panel title="Topology" provenance={["gateway", "reference"]} description="One gateway, one fixed IPv4 backend. No other hosts are discovered or inferred.">
          <GatewayFlow gatewayState={gatewayState} backendLane={evidence.lane} gatewayChip={{ tone: conn.tone, label: conn.label }}
            healthLine={g.health ? `${g.health.statusCode} · ${fmtMs(g.health.latencyMs)}` : NA} acceptedConnections={fmtCompact(m?.acceptedConnections)}
            activeClients={fmtInt(m?.activeConnections)} backendSockets={fmtInt(m?.backendConnections)} backendEvidence={evidence.label} backendTone={evidence.tone}
            backendAddress={backend ?? "Address not supplied"} listener={listener} />
        </Panel>
      </motion.div>

      <motion.div variants={reveal} className="grid gap-5 lg:grid-cols-2">
        <Panel title="Gateway health" provenance="gateway" description="Result of GET /health through the integration path. This is the gateway process only.">
          <dl>
            <KeyValue label="State" value={<Chip tone={conn.tone} dot>{conn.label}</Chip>} mono={false} />
            <KeyValue label="HTTP status" value={g.health ? g.health.statusCode : NA} />
            <KeyValue label="Check latency" value={g.health ? fmtMs(g.health.latencyMs) : NA} />
            <KeyValue label="Last attempt" value={fmtClock(g.lastAttemptAt)} />
            <KeyValue label="Last successful check" value={fmtClock(g.lastSuccessfulHealthAt)} />
            <KeyValue label="Consecutive failures" value={fmtInt(g.consecutiveHealthFailures)} />
            {g.healthError && <KeyValue label="Last error" value={g.healthError} mono={false} />}
          </dl>
        </Panel>
        <Panel title="Metrics and backend" provenance="gateway" description="Backend health is not probed. /api/health sits behind gateway authentication and the read-only integration path forwards only /health and the metrics path.">
          <dl>
            <KeyValue label="Metrics endpoint" value={<Chip tone={mt.tone} dot>{mt.label}</Chip>} mono={false} />
            <KeyValue label="Last successful scrape" value={fmtClock(g.lastSuccessfulMetricsAt)} />
            <KeyValue label="Backend sockets open" value={fmtInt(m?.backendConnections)} />
            <KeyValue label="Backend responses timed" value={fmtInt(m?.backendHistogram?.count)} hint="Cumulative count from the backend duration histogram" />
            <KeyValue label="Backend connection failures" value={fmtInt(m?.backendConnectionFailures)} />
          </dl>
        </Panel>
      </motion.div>

      <motion.div variants={reveal}>
        <Panel title="Deployment configuration" provenance="operator"
          description="Static values from a deployment metadata file. They describe how the gateway was started, not what it is running now, and can be out of date."
          action={meta?.source ? <Chip tone="neutral" title="Source label from the file">{meta.source}</Chip> : undefined}>
          {meta ? (
            <div className="grid gap-x-8 gap-y-6 md:grid-cols-2 xl:grid-cols-3">
              <Group title="Endpoints">
                <KeyValue label="Listener" value={listener ?? ns} />
                <KeyValue label="Backend" value={backend ?? ns} />
                <KeyValue label="Environment" value={meta.environment ?? ns} />
                <KeyValue label="Metrics path" value={metricsPathText} />
              </Group>
              <Group title="Limits">
                <KeyValue label="Max clients" value={lim?.maxClients !== undefined ? fmtInt(lim.maxClients) : ns} />
                <KeyValue label="Max backends" value={lim?.maxBackends !== undefined ? fmtInt(lim.maxBackends) : ns} />
                <KeyValue label="Request bytes" value={lim?.maxRequestBytes !== undefined ? fmtBytes(lim.maxRequestBytes) : ns} />
                <KeyValue label="Header bytes" value={lim?.maxHeaderBytes !== undefined ? fmtBytes(lim.maxHeaderBytes) : ns} />
                <KeyValue label="Output bytes" value={lim?.maxOutputBytes !== undefined ? fmtBytes(lim.maxOutputBytes) : ns} />
              </Group>
              <Group title="Timeouts">
                <KeyValue label="Client idle" value={meta.timeouts?.clientIdleMs !== undefined ? fmtDurationMs(meta.timeouts.clientIdleMs) : ns} />
                <KeyValue label="Backend connect" value={meta.timeouts?.backendConnectMs !== undefined ? fmtDurationMs(meta.timeouts.backendConnectMs) : ns} />
                <KeyValue label="Backend response" value={meta.timeouts?.backendResponseMs !== undefined ? fmtDurationMs(meta.timeouts.backendResponseMs) : ns} />
                <KeyValue label="Overall request" value={meta.timeouts?.requestMs !== undefined ? fmtDurationMs(meta.timeouts.requestMs) : ns} />
              </Group>
              <Group title="Rate limiting and IP filter">
                <KeyValue label="Refill rate" value={meta.rateLimit?.perSecond !== undefined ? (meta.rateLimit.perSecond === 0 ? "Disabled" : `${meta.rateLimit.perSecond} / s`) : ns} />
                <KeyValue label="Burst" value={meta.rateLimit?.burst !== undefined ? fmtInt(meta.rateLimit.burst) : ns} />
                <KeyValue label="Tracked IPs" value={meta.rateLimit?.maxEntries !== undefined ? fmtInt(meta.rateLimit.maxEntries) : ns} />
                <KeyValue label="IP filter" value={meta.ipFilter?.mode ?? ns} />
              </Group>
              <Group title="Authentication">
                <KeyValue label="Mode" value={meta.authentication?.mode ?? ns} />
                <KeyValue label="Protected prefixes" value={meta.authentication?.protectedRoutes?.join(", ") ?? ns} />
                <KeyValue label="Public prefixes" value={meta.authentication?.publicRoutes?.join(", ") ?? ns} />
              </Group>
              <Group title="Logging">
                <KeyValue label="Level" value={meta.logging?.level ?? ns} />
                <KeyValue label="Output" value={meta.logging?.output ?? ns} />
              </Group>
            </div>
          ) : g.deployment.status === "error" ? (
            <Notice tone="crit" title="Deployment metadata could not be used">{g.deployment.message}</Notice>
          ) : (
            <EmptyState icon={<FileJson size={22} />} title={g.deployment.status === "not-checked" ? "Checking for deployment metadata" : "Not configured"} className="min-h-48">
              {g.deployment.status === "not-checked" ? "Looking for the optional metadata route." : <>Point <code className="mono text-fg-1">CLOUDSHIELD_DEPLOYMENT_METADATA</code> at a JSON file on the server running this console. Copy <code className="mono text-fg-1">deployment.example.json</code> as a starting point. Only allowlisted, non-secret fields are read. Nothing is guessed or defaulted.</>}
            </EmptyState>
          )}
        </Panel>
      </motion.div>

      {meta && (lim?.maxClients !== undefined || lim?.maxBackends !== undefined) && (
        <motion.div variants={reveal}>
          <Panel title="Connection headroom" provenance={["gateway", "operator", "derived"]} description="Live connection gauges against the operator-supplied limits.">
            <div className="grid gap-6 md:grid-cols-2">
              {lim?.maxClients !== undefined && <Headroom label="Client connections" value={m?.activeConnections} max={lim.maxClients} />}
              {lim?.maxBackends !== undefined && <Headroom label="Backend connections" value={m?.backendConnections} max={lim.maxBackends} />}
            </div>
          </Panel>
        </motion.div>
      )}

      <motion.div variants={reveal}>
        <Panel title="Integration architecture" provenance="reference" description="The gateway has no TLS, CORS, login or configuration API, so the browser never talks to it directly.">
          <div className="flex flex-wrap items-stretch gap-2">
            {[
              ["Browser", "Holds no gateway credentials"],
              ["HTTPS reverse proxy", "Terminates TLS in production"],
              ["Read-only BFF or proxy route", "Holds the metrics credential server-side"],
              ["CloudShield gateway", "GET /health and the metrics path only"],
            ].flatMap(([title, note], index, all) => [
              <div key={title} className="min-w-[180px] flex-1 rounded-lg border border-line-soft bg-ink-950/35 p-3.5"><p className="text-[14px] font-medium">{title}</p><p className="mt-0.5 text-[12.5px] text-fg-3">{note}</p></div>,
              index < all.length - 1 ? <ArrowRight key={`a${index}`} size={16} className="hidden self-center text-line xl:block" aria-hidden /> : null,
            ])}
          </div>
          <p className="mt-4 text-[13px] leading-relaxed text-fg-2">This build ships a loopback-only Vite proxy for development and preview. It forwards only <span className="mono text-fg-1">GET /health</span> and the metrics path, strips any browser-supplied credentials, and can attach a metrics key read from a server-side environment variable. It is not a production deployment: put HTTPS and an authenticated read-only proxy in front of it.</p>
        </Panel>
      </motion.div>
    </motion.div>
  );
}

function Group({ title, children }: { title: string; children: React.ReactNode }) {
  return <div className="min-w-0"><h3 className="mb-1 text-[13.5px] font-semibold text-fg-1">{title}</h3><dl>{children}</dl></div>;
}

function Headroom({ label, value, max }: { label: string; value: number | undefined; max: number }) {
  return (
    <div>
      <div className="mb-1.5 flex items-baseline justify-between text-[13px]"><span className="text-fg-2">{label}</span><span className="mono text-fg-1">{fmtInt(value)} <span className="text-fg-3">of {fmtInt(max)}</span></span></div>
      <Meter value={value ?? 0} max={max} />
    </div>
  );
}
