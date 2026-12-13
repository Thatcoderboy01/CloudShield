import type { GatewayConnectionState, GatewayMetricsState } from "../services/gateway/gatewayTypes";
import type { Tone } from "../components/ui/Primitives";

export interface ConnectionDescriptor {
  tone: Tone;
  label: string;
  detail: string;
}

export function describeConnection(state: GatewayConnectionState): ConnectionDescriptor {
  switch (state) {
    case "connected":
      return { tone: "ok", label: "Gateway reachable", detail: "GET /health returned the expected response." };
    case "connecting":
      return { tone: "info", label: "Checking gateway", detail: "Waiting for the first health response." };
    case "disconnected":
      return { tone: "crit", label: "Gateway unreachable", detail: "The health check failed or timed out." };
    case "authentication-required":
      return { tone: "warn", label: "Authentication required", detail: "The gateway answered 401/403 for this endpoint." };
    case "configuration-error":
      return { tone: "warn", label: "Endpoint misconfigured", detail: "The configured base URL or route does not resolve to the gateway." };
    default:
      return { tone: "neutral", label: "Not checked", detail: "No health check has completed yet." };
  }
}

export interface MetricsDescriptor extends ConnectionDescriptor {
  available: boolean;
}

export function describeMetrics(state: GatewayMetricsState): MetricsDescriptor {
  switch (state) {
    case "available":
      return { available: true, tone: "ok", label: "Metrics available", detail: "The Prometheus endpoint returned a valid exposition." };
    case "authentication-required":
      return { available: false, tone: "warn", label: "Authentication required", detail: "The metrics endpoint requires authentication. The browser sends no credentials; supply one server-side through the proxy or a BFF." };
    case "unavailable":
      return { available: false, tone: "warn", label: "Metrics unavailable", detail: "The metrics endpoint is disabled, or its path differs from the one the proxy forwards." };
    case "error":
      return { available: false, tone: "crit", label: "Metrics error", detail: "The metrics response could not be read." };
    default:
      return { available: false, tone: "neutral", label: "Not checked", detail: "No metrics scrape has completed yet." };
  }
}
