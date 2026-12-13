export type GatewayConnectionState =
  | "not-checked"
  | "connected"
  | "disconnected"
  | "connecting"
  | "authentication-required"
  | "configuration-error";

export type GatewayMetricsState =
  | "not-checked"
  | "available"
  | "authentication-required"
  | "unavailable"
  | "error";

export type GatewayClientErrorKind =
  | "configuration-error"
  | "timeout"
  | "network"
  | "authentication-required"
  | "http-error"
  | "malformed-response"
  | "empty-response"
  | "response-too-large"
  | "aborted";

export class GatewayClientError extends Error {
  constructor(
    readonly kind: GatewayClientErrorKind,
    message: string,
    readonly statusCode?: number,
  ) {
    super(message);
    this.name = "GatewayClientError";
  }
}

export interface GatewayConnectionSettings {
  baseUrl: string;
  pollingIntervalMs: number;
  requestTimeoutMs: number;
  /** When false, the console only refreshes on request. */
  autoRefresh: boolean;
}

export interface GatewayHealthSnapshot {
  statusCode: number;
  latencyMs: number;
  checkedAt: string;
  configuredBaseUrl: string;
}

export type PrometheusMetricType =
  | "counter"
  | "gauge"
  | "histogram"
  | "summary"
  | "untyped";

export interface PrometheusSample {
  name: string;
  labels: Readonly<Record<string, string>>;
  value: number;
  timestamp?: number;
}

export interface PrometheusExposition {
  types: ReadonlyMap<string, PrometheusMetricType>;
  samples: ReadonlyMap<string, readonly PrometheusSample[]>;
}

export interface HistogramBucket {
  /** Upper bound in seconds; Infinity for the +Inf bucket. */
  upperBoundSeconds: number;
  /** Cumulative observation count (Prometheus semantics). */
  cumulativeCount: number;
}

export interface HistogramSnapshot {
  buckets: readonly HistogramBucket[];
  count: number;
  sumSeconds: number;
}

export interface GatewayMetricsSnapshot {
  collectedAt: string;
  totalRequests?: number;
  successfulRequests?: number;
  failedRequests?: number;
  requestsPerSecond?: number;
  activeConnections?: number;
  backendConnections?: number;
  acceptedConnections?: number;
  connectionFailures?: number;
  backendConnectionFailures?: number;
  clientDisconnects?: number;
  averageRequestLatencyMs?: number;
  minimumRequestLatencyMs?: number;
  maximumRequestLatencyMs?: number;
  p50RequestLatencyMs?: number;
  p90RequestLatencyMs?: number;
  p95RequestLatencyMs?: number;
  p99RequestLatencyMs?: number;
  averageBackendLatencyMs?: number;
  minimumBackendLatencyMs?: number;
  maximumBackendLatencyMs?: number;
  authenticationFailures?: number;
  authorizationFailures?: number;
  rateLimitRejections?: number;
  blockedIpRequests?: number;
  jwtVerificationFailures?: number;
  revokedJwtRejections?: number;
  backendTimeouts?: number;
  clientTimeouts?: number;
  requestTimeouts?: number;
  outputBufferLimitRejections?: number;
  outputBackpressureEvents?: number;
  trackedFileDescriptors?: number;
  inputBufferBytes?: number;
  outputBufferBytes?: number;
  maximumClientOutputBufferBytes?: number;
  epollWaitCalls?: number;
  epollReadyEvents?: number;
  epollWaitDurationSeconds?: number;
  responseStatuses: readonly {
    status: number;
    count: number;
  }[];
  requestsByMethod: readonly {
    method: string;
    count: number;
  }[];
  requestHistogram?: HistogramSnapshot;
  backendHistogram?: HistogramSnapshot;
}
