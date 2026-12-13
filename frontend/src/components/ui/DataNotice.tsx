import { AlertTriangle, KeyRound, PlugZap, RotateCcw, SearchX } from "lucide-react";
import { Link } from "react-router-dom";
import { useGateway } from "../../hooks/GatewayIntegration";
import { describeConnection, describeMetrics } from "../../lib/connection";
import { fmtClock } from "../../lib/format";
import { Notice } from "./Primitives";

/**
 * Explains why data is missing. Absence of data is never presented as health.
 * Renders nothing when both the health check and metrics scrape are healthy.
 */
export function DataNotice({ needsMetrics = true }: { needsMetrics?: boolean }) {
  const g = useGateway();
  const conn = describeConnection(g.connectionState);
  const metrics = describeMetrics(g.metricsState);
  const settingsLink = <Link to="/settings" className="whitespace-nowrap text-[13px] font-medium text-blue-300 hover:underline">Connection settings</Link>;

  if (g.connectionState === "not-checked" || (g.connectionState === "connecting" && !g.lastSuccessfulHealthAt)) {
    return <Notice tone="info" icon={<PlugZap size={18} />} title="Checking the gateway">Waiting for the first health response and metrics scrape. No values are shown until they arrive.</Notice>;
  }

  if (g.connectionState === "disconnected") {
    return (
      <Notice tone="crit" icon={<PlugZap size={18} />} title="Not connected to the gateway" action={settingsLink}>
        {g.healthError ?? conn.detail}{" "}
        {g.lastSuccessfulHealthAt ? <>Last successful check at <span className="mono">{fmtClock(g.lastSuccessfulHealthAt)}</span>. </> : null}
        Every figure below is hidden until a response is received; an unreachable gateway is not reported as healthy.
      </Notice>
    );
  }
  if (g.connectionState === "authentication-required") {
    return <Notice tone="warn" icon={<KeyRound size={18} />} title="Authentication required" action={settingsLink}>{g.healthError}</Notice>;
  }
  if (g.connectionState === "configuration-error") {
    return <Notice tone="warn" icon={<AlertTriangle size={18} />} title="Gateway endpoint misconfigured" action={settingsLink}>{g.healthError}</Notice>;
  }

  if (needsMetrics && g.metricsState !== "available" && g.metricsState !== "not-checked") {
    const icon = g.metricsState === "authentication-required" ? <KeyRound size={18} /> : g.metricsState === "unavailable" ? <SearchX size={18} /> : <AlertTriangle size={18} />;
    return (
      <Notice tone={metrics.tone} icon={icon} title={metrics.label}>
        {g.metricsState === "error" ? (g.metricsError ?? metrics.detail) : metrics.detail}{" "}
        The gateway is reachable, but metric-based values stay empty until this is resolved.
      </Notice>
    );
  }

  if (g.series.resetDetectedAt) {
    return (
      <Notice tone="info" icon={<RotateCcw size={18} />} title="Gateway counter reset detected">
        A cumulative counter decreased at <span className="mono">{fmtClock(g.series.resetDetectedAt)}</span>, which indicates the gateway process restarted. Session samples before that moment were discarded.
      </Notice>
    );
  }
  return null;
}
