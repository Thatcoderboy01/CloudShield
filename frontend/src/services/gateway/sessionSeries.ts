import { counterRate } from "./derive";
import type { GatewayMetricsSnapshot } from "./gatewayTypes";

export const MAX_SESSION_SAMPLES = 240;

/** One timestamped observation collected by this browser session. */
export interface SessionSample {
  /** Epoch milliseconds when the scrape completed in this browser. */
  at: number;
  totalRequests?: number;
  failedRequests?: number;
  /** Gateway-reported trailing 60-second mean (gauge). */
  gatewayRequestsPerSecond?: number;
  /** Rate between this and the previous scrape, from counter deltas. */
  scrapeRequestsPerSecond?: number;
  scrapeFailedPerSecond?: number;
  activeConnections?: number;
  backendConnections?: number;
  p95RequestLatencyMs?: number;
  p50RequestLatencyMs?: number;
  authenticationFailures?: number;
  rateLimitRejections?: number;
  openFileDescriptors?: number;
  inputBufferBytes?: number;
  outputBufferBytes?: number;
  /** epoll_wait calls per second between this and the previous scrape. */
  epollCallsPerSecond?: number;
  /** Ready events per second between this and the previous scrape. */
  epollEventsPerSecond?: number;
  epollWaitCalls?: number;
  epollReadyEvents?: number;
}

export interface SessionSeriesState {
  samples: readonly SessionSample[];
  startedAt: number | null;
  /** Set when a counter decreased, which indicates a gateway restart. */
  resetDetectedAt: number | null;
}

export const emptySessionSeries: SessionSeriesState = {
  samples: [],
  startedAt: null,
  resetDetectedAt: null,
};

export function appendSessionSample(
  state: SessionSeriesState,
  metrics: GatewayMetricsSnapshot,
  at: number,
): SessionSeriesState {
  const previous = state.samples[state.samples.length - 1];
  const restarted =
    previous !== undefined &&
    previous.totalRequests !== undefined &&
    metrics.totalRequests !== undefined &&
    metrics.totalRequests < previous.totalRequests;

  const base = restarted ? [] : state.samples;
  const prior = restarted ? undefined : previous;

  const totalRate = prior
    ? counterRate(
        { value: prior.totalRequests, at: prior.at },
        { value: metrics.totalRequests, at },
      )
    : undefined;
  const failedRate = prior
    ? counterRate(
        { value: prior.failedRequests, at: prior.at },
        { value: metrics.failedRequests, at },
      )
    : undefined;

  const epollCalls = prior
    ? counterRate({ value: prior.epollWaitCalls, at: prior.at }, { value: metrics.epollWaitCalls, at })
    : undefined;
  const epollEvents = prior
    ? counterRate({ value: prior.epollReadyEvents, at: prior.at }, { value: metrics.epollReadyEvents, at })
    : undefined;

  const sample: SessionSample = {
    at,
    totalRequests: metrics.totalRequests,
    failedRequests: metrics.failedRequests,
    gatewayRequestsPerSecond: metrics.requestsPerSecond,
    scrapeRequestsPerSecond: totalRate?.perSecond,
    scrapeFailedPerSecond: failedRate?.perSecond,
    activeConnections: metrics.activeConnections,
    backendConnections: metrics.backendConnections,
    p95RequestLatencyMs: metrics.p95RequestLatencyMs,
    p50RequestLatencyMs: metrics.p50RequestLatencyMs,
    authenticationFailures: metrics.authenticationFailures,
    rateLimitRejections: metrics.rateLimitRejections,
    openFileDescriptors: metrics.trackedFileDescriptors,
    inputBufferBytes: metrics.inputBufferBytes,
    outputBufferBytes: metrics.outputBufferBytes,
    epollCallsPerSecond: epollCalls?.perSecond,
    epollEventsPerSecond: epollEvents?.perSecond,
    epollWaitCalls: metrics.epollWaitCalls,
    epollReadyEvents: metrics.epollReadyEvents,
  };

  const samples = [...base, sample].slice(-MAX_SESSION_SAMPLES);
  return {
    samples,
    startedAt: restarted || state.startedAt === null ? at : state.startedAt,
    resetDetectedAt: restarted ? at : state.resetDetectedAt,
  };
}
