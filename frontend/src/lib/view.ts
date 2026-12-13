import type { Segment } from "../components/viz/DistributionBar";
import type { RulerMarker } from "../components/viz/LatencyRuler";
import { histogramQuantile, statusClassTotals } from "../services/gateway/derive";
import type { GatewayMetricsSnapshot } from "../services/gateway/gatewayTypes";
import { fmtInt } from "./format";

export type BackendEvidence = {
  lane: "active" | "unknown";
  label: string;
  tone: "text-ok" | "text-warn" | "text-red-400" | "text-fg-3";
};

/**
 * The gateway does not probe or report backend health. This only reports what
 * cumulative counters prove: whether any backend response has ever been timed.
 */
export function backendEvidence(metrics: GatewayMetricsSnapshot | null): BackendEvidence {
  if (!metrics) return { lane: "unknown", label: "Metrics unavailable", tone: "text-fg-3" };
  const responses = metrics.backendHistogram?.count;
  const failures = metrics.backendConnectionFailures;
  if (responses !== undefined && responses > 0) {
    return {
      lane: "active",
      label: `${fmtInt(responses)} responses timed`,
      tone: failures ? "text-warn" : "text-ok",
    };
  }
  if (failures !== undefined && failures > 0) {
    return { lane: "unknown", label: "No responses timed", tone: "text-red-400" };
  }
  return { lane: "unknown", label: "No backend response yet", tone: "text-fg-3" };
}

export const STATUS_COLORS = { "2xx": "#19c37d", "3xx": "#38a3ff", "4xx": "#f5a623", "5xx": "#ff334f", other: "#7f94b3" } as const;

export function statusSegments(metrics: GatewayMetricsSnapshot | null): Segment[] {
  if (!metrics) return [];
  const totals = statusClassTotals(metrics.responseStatuses);
  return (["2xx", "3xx", "4xx", "5xx", "other"] as const)
    .filter((key) => key !== "other" || totals.other > 0)
    .map((key) => ({
      key, label: key === "other" ? "Other" : `${key} ${{ "2xx": "success", "3xx": "redirect", "4xx": "client error", "5xx": "server error" }[key]}`,
      value: totals[key], color: STATUS_COLORS[key],
      note: key === "4xx" ? "Includes synthetic 499 (client closed before a response), which is accounting only." : undefined,
    }));
}

const METHOD_COLORS = ["#1677ff", "#31d9f2", "#38a3ff", "#00c8e8", "#268bff", "#7f94b3", "#4a6286", "#2a4a74"];

export function methodSegments(metrics: GatewayMetricsSnapshot | null): Segment[] {
  if (!metrics) return [];
  return [...metrics.requestsByMethod]
    .sort((a, b) => b.count - a.count)
    .map((entry, index) => ({ key: entry.method, label: entry.method, value: entry.count, color: METHOD_COLORS[index % METHOD_COLORS.length] }));
}

export function requestMarkers(metrics: GatewayMetricsSnapshot | null): RulerMarker[] {
  return [
    { label: "p50", ms: metrics?.p50RequestLatencyMs, color: "#31d9f2" },
    { label: "p90", ms: metrics?.p90RequestLatencyMs, color: "#38a3ff" },
    { label: "p95", ms: metrics?.p95RequestLatencyMs, color: "#f5a623" },
    { label: "p99", ms: metrics?.p99RequestLatencyMs, color: "#ff334f" },
  ];
}

export function backendMarkers(metrics: GatewayMetricsSnapshot | null): RulerMarker[] {
  const histogram = metrics?.backendHistogram;
  const colors = { 0.5: "#31d9f2", 0.9: "#38a3ff", 0.95: "#f5a623", 0.99: "#ff334f" } as const;
  return ([0.5, 0.9, 0.95, 0.99] as const).flatMap((q) => {
    const result = histogramQuantile(histogram, q);
    return result ? [{ label: `p${q * 100}`, ms: result.valueMs, color: colors[q], lowerBound: result.lowerBoundOnly }] : [];
  });
}

export function backendP95(metrics: GatewayMetricsSnapshot | null) {
  return histogramQuantile(metrics?.backendHistogram, 0.95);
}
