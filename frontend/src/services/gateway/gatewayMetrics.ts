import {
  gatewayResponseLimits,
  requestGatewayText,
} from "./gatewayClient";
import { GatewayClientError } from "./gatewayTypes";
import type {
  GatewayConnectionSettings,
  GatewayMetricsSnapshot,
  HistogramBucket,
  HistogramSnapshot,
  PrometheusExposition,
  PrometheusMetricType,
  PrometheusSample,
} from "./gatewayTypes";

const metricNamePattern = /^[a-zA-Z_:][a-zA-Z0-9_:]*$/;
const labelNamePattern = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const expositionNumberPattern =
  /^(?:[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|[-+]Inf|NaN)$/;

function malformed(message: string): GatewayClientError {
  return new GatewayClientError("malformed-response", message);
}

function parseLabels(source: string): Readonly<Record<string, string>> {
  if (source === "") return {};
  if (!source.startsWith("{") || !source.endsWith("}")) {
    throw malformed("Prometheus labels are malformed.");
  }

  const labels: Record<string, string> = {};
  let index = 1;
  const end = source.length - 1;
  while (index < end) {
    const nameStart = index;
    while (index < end && /[a-zA-Z0-9_]/.test(source[index])) index += 1;
    const name = source.slice(nameStart, index);
    if (!labelNamePattern.test(name) || source[index] !== "=") {
      throw malformed("Prometheus label name or separator is malformed.");
    }
    if (Object.hasOwn(labels, name)) {
      throw malformed(`Prometheus label "${name}" is duplicated.`);
    }
    index += 1;
    if (source[index] !== '"') {
      throw malformed("Prometheus label value must be quoted.");
    }
    index += 1;
    let value = "";
    let closed = false;
    while (index < end) {
      const character = source[index];
      if (character === '"') {
        index += 1;
        closed = true;
        break;
      }
      if (character === "\\") {
        index += 1;
        if (index >= end) throw malformed("Prometheus label escape is incomplete.");
        const escaped = source[index];
        if (escaped === "n") value += "\n";
        else if (escaped === "\\" || escaped === '"') value += escaped;
        else throw malformed("Prometheus label escape is invalid.");
      } else {
        if (character === "\n" || character === "\r" || character.charCodeAt(0) < 32) {
          throw malformed("Prometheus label contains an unescaped control character.");
        }
        value += character;
      }
      index += 1;
    }
    if (!closed) throw malformed("Prometheus label value is not closed.");
    labels[name] = value;

    if (index === end) break;
    if (source[index] !== ",") {
      throw malformed("Prometheus label separator is malformed.");
    }
    index += 1;
    if (index === end) throw malformed("Prometheus label set has a trailing separator.");
  }

  if (index !== end) {
    throw malformed("Prometheus label set is malformed.");
  }
  return labels;
}

function parseSample(line: string): PrometheusSample {
  const separator = line.search(/\s/);
  if (separator <= 0) throw malformed("Prometheus sample is missing a value.");
  const selector = line.slice(0, separator);
  const values = line.slice(separator).trim().split(/\s+/);
  if (values.length < 1 || values.length > 2 || !expositionNumberPattern.test(values[0])) {
    throw malformed("Prometheus sample value or timestamp is malformed.");
  }

  const labelStart = selector.indexOf("{");
  const name = labelStart < 0 ? selector : selector.slice(0, labelStart);
  if (!metricNamePattern.test(name)) {
    throw malformed("Prometheus metric name is malformed.");
  }
  const labels = labelStart < 0
    ? {}
    : parseLabels(selector.slice(labelStart));

  let value: number;
  if (values[0] === "+Inf") value = Number.POSITIVE_INFINITY;
  else if (values[0] === "-Inf") value = Number.NEGATIVE_INFINITY;
  else if (values[0] === "NaN") value = Number.NaN;
  else value = Number(values[0]);

  const timestamp = values[1] === undefined ? undefined : Number(values[1]);
  if (timestamp !== undefined && !Number.isInteger(timestamp)) {
    throw malformed("Prometheus sample timestamp is malformed.");
  }

  return {
    name,
    labels,
    value,
    ...(timestamp === undefined ? {} : { timestamp }),
  };
}

export function parsePrometheusExposition(body: string): PrometheusExposition {
  const types = new Map<string, PrometheusMetricType>();
  const samples = new Map<string, PrometheusSample[]>();
  const seriesKeys = new Set<string>();

  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    if (line.startsWith("#")) {
      const typeMatch = /^#\s+TYPE\s+(\S+)\s+(counter|gauge|histogram|summary|untyped)\s*$/i.exec(line);
      if (typeMatch) {
        const metricName = typeMatch[1];
        const metricType = typeMatch[2].toLowerCase() as PrometheusMetricType;
        if (!metricNamePattern.test(metricName)) {
          throw malformed("Prometheus metric type declaration is malformed.");
        }
        const existing = types.get(metricName);
        if (existing && existing !== metricType) {
          throw malformed(`Prometheus metric "${metricName}" has conflicting types.`);
        }
        types.set(metricName, metricType);
      } else if (/^#\s+TYPE\b/.test(line)) {
        throw malformed("Prometheus metric type declaration is malformed.");
      }
      continue;
    }

    const sample = parseSample(line);
    const labelKey = Object.entries(sample.labels)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([name, value]) => `${name}=${JSON.stringify(value)}`)
      .join(",");
    const seriesKey = `${sample.name}{${labelKey}}`;
    if (seriesKeys.has(seriesKey)) {
      throw malformed(`Prometheus series "${sample.name}" is duplicated.`);
    }
    seriesKeys.add(seriesKey);
    const metricSamples = samples.get(sample.name) ?? [];
    metricSamples.push(sample);
    samples.set(sample.name, metricSamples);
  }

  if (samples.size === 0) {
    throw new GatewayClientError(
      "empty-response",
      "The metrics endpoint returned no Prometheus samples.",
    );
  }
  return { types, samples };
}

function getScalar(
  exposition: PrometheusExposition,
  name: string,
  expectedType: PrometheusMetricType,
): number | undefined {
  if (exposition.types.get(name) !== expectedType) return undefined;
  const samples = exposition.samples.get(name);
  if (!samples || samples.length !== 1 || Object.keys(samples[0].labels).length) {
    return undefined;
  }
  const value = samples[0].value;
  if (!Number.isFinite(value) || value < 0) {
    return undefined;
  }
  return value;
}

function getLatencyMilliseconds(
  exposition: PrometheusExposition,
  name: string,
): number | undefined {
  const seconds = getScalar(exposition, name, "gauge");
  return seconds === undefined ? undefined : seconds * 1000;
}

function getQuantile(
  exposition: PrometheusExposition,
  quantile: string,
): number | undefined {
  if (
    exposition.types.get("cloudshield_http_request_latency_quantile_seconds") !==
    "gauge"
  ) {
    return undefined;
  }
  const sample = exposition.samples
    .get("cloudshield_http_request_latency_quantile_seconds")
    ?.find((item) => item.labels.quantile === quantile);
  return sample && Number.isFinite(sample.value) && sample.value >= 0
    ? sample.value * 1000
    : undefined;
}

function getTimeout(
  exposition: PrometheusExposition,
  type: string,
): number | undefined {
  if (exposition.types.get("cloudshield_timeouts_total") !== "counter") {
    return undefined;
  }
  const sample = exposition.samples
    .get("cloudshield_timeouts_total")
    ?.find((item) => item.labels.type === type);
  return sample && Number.isFinite(sample.value) && sample.value >= 0
    ? sample.value
    : undefined;
}

function parseUpperBound(value: string | undefined): number | undefined {
  if (value === undefined) return undefined;
  if (value === "+Inf") return Number.POSITIVE_INFINITY;
  if (!expositionNumberPattern.test(value)) return undefined;
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : undefined;
}

/**
 * Reads a declared histogram. Returns undefined unless every part is present,
 * the bucket series is cumulative/monotonic, and +Inf equals the count.
 */
export function getHistogram(
  exposition: PrometheusExposition,
  name: string,
): HistogramSnapshot | undefined {
  if (exposition.types.get(name) !== "histogram") return undefined;
  const sums = exposition.samples.get(`${name}_sum`);
  const counts = exposition.samples.get(`${name}_count`);
  const rawBuckets = exposition.samples.get(`${name}_bucket`);
  if (!sums || sums.length !== 1 || !counts || counts.length !== 1 || !rawBuckets) {
    return undefined;
  }
  const sum = sums[0].value;
  const count = counts[0].value;
  if (!Number.isFinite(sum) || sum < 0 || !Number.isFinite(count) || count < 0) {
    return undefined;
  }

  const buckets: HistogramBucket[] = [];
  for (const sample of rawBuckets) {
    const upperBoundSeconds = parseUpperBound(sample.labels.le);
    if (
      upperBoundSeconds === undefined ||
      !Number.isFinite(sample.value) ||
      sample.value < 0
    ) {
      return undefined;
    }
    buckets.push({ upperBoundSeconds, cumulativeCount: sample.value });
  }
  buckets.sort((a, b) => a.upperBoundSeconds - b.upperBoundSeconds);
  if (buckets.length === 0 || buckets[buckets.length - 1].upperBoundSeconds !== Number.POSITIVE_INFINITY) {
    return undefined;
  }
  for (let index = 1; index < buckets.length; index += 1) {
    if (buckets[index].cumulativeCount < buckets[index - 1].cumulativeCount) return undefined;
  }
  if (buckets[buckets.length - 1].cumulativeCount !== count) return undefined;
  return { buckets, count, sumSeconds: sum };
}

function getMethodCounts(
  exposition: PrometheusExposition,
): GatewayMetricsSnapshot["requestsByMethod"] {
  const name = "cloudshield_http_requests_by_method_total";
  if (exposition.types.get(name) !== "counter") return [];
  return (exposition.samples.get(name) ?? []).flatMap((sample) => {
    const method = sample.labels.method;
    if (
      !method ||
      !/^[A-Z]{1,16}$/.test(method) ||
      !Number.isFinite(sample.value) ||
      sample.value < 0
    ) {
      return [];
    }
    return [{ method, count: sample.value }];
  });
}

function getResponseStatuses(
  exposition: PrometheusExposition,
): GatewayMetricsSnapshot["responseStatuses"] {
  if (
    exposition.types.get("cloudshield_http_responses_by_status_total") !==
    "counter"
  ) {
    return [];
  }
  return (exposition.samples.get("cloudshield_http_responses_by_status_total") ?? [])
    .flatMap((sample) => {
      const status = Number(sample.labels.status);
      if (!Number.isInteger(status) || status < 100 || status > 599 ||
          !Number.isFinite(sample.value) ||
          sample.value < 0 ||
          !Number.isInteger(sample.value)) {
        return [];
      }
      return [{ status, count: sample.value }];
    })
    .sort((left, right) => left.status - right.status);
}

export function mapPrometheusMetrics(
  exposition: PrometheusExposition,
  collectedAt = new Date().toISOString(),
): GatewayMetricsSnapshot {
  const requestHistogram = getHistogram(exposition, "cloudshield_http_request_duration_seconds");
  const backendHistogram = getHistogram(exposition, "cloudshield_backend_response_duration_seconds");
  const averageBackendLatencyMs =
    backendHistogram && backendHistogram.count > 0
      ? (backendHistogram.sumSeconds / backendHistogram.count) * 1000
      : undefined;

  return {
    collectedAt,
    totalRequests: getScalar(exposition, "cloudshield_http_requests_total", "counter"),
    successfulRequests: getScalar(exposition, "cloudshield_http_requests_success_total", "counter"),
    failedRequests: getScalar(exposition, "cloudshield_http_requests_failed_total", "counter"),
    requestsPerSecond: getScalar(exposition, "cloudshield_http_requests_per_second", "gauge"),
    activeConnections: getScalar(exposition, "cloudshield_active_connections", "gauge"),
    backendConnections: getScalar(exposition, "cloudshield_backend_connections", "gauge"),
    acceptedConnections: getScalar(exposition, "cloudshield_total_accepted_connections_total", "counter"),
    connectionFailures: getScalar(exposition, "cloudshield_connection_failures_total", "counter"),
    backendConnectionFailures: getScalar(exposition, "cloudshield_backend_connection_failures_total", "counter"),
    clientDisconnects: getScalar(exposition, "cloudshield_client_disconnects_total", "counter"),
    averageRequestLatencyMs: getLatencyMilliseconds(exposition, "cloudshield_http_request_latency_average_seconds"),
    minimumRequestLatencyMs: getLatencyMilliseconds(exposition, "cloudshield_http_request_latency_min_seconds"),
    maximumRequestLatencyMs: getLatencyMilliseconds(exposition, "cloudshield_http_request_latency_max_seconds"),
    p50RequestLatencyMs: getQuantile(exposition, "0.5"),
    p90RequestLatencyMs: getQuantile(exposition, "0.9"),
    p95RequestLatencyMs: getQuantile(exposition, "0.95"),
    p99RequestLatencyMs: getQuantile(exposition, "0.99"),
    averageBackendLatencyMs,
    minimumBackendLatencyMs: getLatencyMilliseconds(exposition, "cloudshield_backend_response_latency_min_seconds"),
    maximumBackendLatencyMs: getLatencyMilliseconds(exposition, "cloudshield_backend_response_latency_max_seconds"),
    authenticationFailures: getScalar(exposition, "cloudshield_auth_failures_total", "counter"),
    authorizationFailures: getScalar(exposition, "cloudshield_authorization_failures_total", "counter"),
    rateLimitRejections: getScalar(exposition, "cloudshield_rate_limit_rejections_total", "counter"),
    blockedIpRequests: getScalar(exposition, "cloudshield_blocked_ip_requests_total", "counter"),
    jwtVerificationFailures: getScalar(exposition, "cloudshield_jwt_verification_failures_total", "counter"),
    revokedJwtRejections: getScalar(exposition, "cloudshield_revoked_jwt_rejections_total", "counter"),
    backendTimeouts: getTimeout(exposition, "backend"),
    clientTimeouts: getTimeout(exposition, "client"),
    requestTimeouts: getTimeout(exposition, "request"),
    outputBufferLimitRejections: getScalar(exposition, "cloudshield_output_buffer_limit_rejections_total", "counter"),
    outputBackpressureEvents: getScalar(exposition, "cloudshield_output_backpressure_events_total", "counter"),
    trackedFileDescriptors: getScalar(exposition, "cloudshield_open_file_descriptors", "gauge"),
    inputBufferBytes: getScalar(exposition, "cloudshield_input_buffer_bytes", "gauge"),
    outputBufferBytes: getScalar(exposition, "cloudshield_output_buffer_bytes", "gauge"),
    maximumClientOutputBufferBytes: getScalar(exposition, "cloudshield_max_client_output_buffer_bytes", "gauge"),
    epollWaitCalls: getScalar(exposition, "cloudshield_epoll_wait_calls_total", "counter"),
    epollReadyEvents: getScalar(exposition, "cloudshield_epoll_ready_events_total", "counter"),
    epollWaitDurationSeconds: getScalar(exposition, "cloudshield_epoll_wait_duration_seconds_total", "counter"),
    responseStatuses: getResponseStatuses(exposition),
    requestsByMethod: getMethodCounts(exposition),
    requestHistogram,
    backendHistogram,
  };
}

export async function fetchGatewayMetrics(
  settings: Pick<GatewayConnectionSettings, "baseUrl">,
  options: { timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<GatewayMetricsSnapshot> {
  const response = await requestGatewayText(settings, "/metrics", {
    accept: "text/plain; version=0.0.4",
    timeoutMs: options.timeoutMs,
    maximumBytes: gatewayResponseLimits.metricsBytes,
    signal: options.signal,
  });

  if (!response.contentType.toLowerCase().startsWith("text/plain")) {
    throw malformed("The metrics endpoint did not return Prometheus text.");
  }
  if (!response.body.trim()) {
    throw new GatewayClientError(
      "empty-response",
      "The metrics endpoint returned an empty response.",
    );
  }

  return mapPrometheusMetrics(parsePrometheusExposition(response.body));
}
