import type {
  GatewayMetricsSnapshot,
  HistogramSnapshot,
} from "./gatewayTypes";

export interface ApproximateQuantile {
  valueMs: number;
  /** True when the quantile fell in the +Inf bucket; valueMs is then a lower bound. */
  lowerBoundOnly: boolean;
}

/**
 * Standard Prometheus-style histogram_quantile with linear interpolation inside
 * the bucket. The result is an approximation limited by the fixed bucket layout.
 */
export function histogramQuantile(
  histogram: HistogramSnapshot | undefined,
  quantile: number,
): ApproximateQuantile | undefined {
  if (!histogram || histogram.count <= 0 || quantile < 0 || quantile > 1) {
    return undefined;
  }
  const rank = quantile * histogram.count;
  let previousBound = 0;
  let previousCount = 0;
  for (const bucket of histogram.buckets) {
    if (bucket.cumulativeCount >= rank) {
      if (!Number.isFinite(bucket.upperBoundSeconds)) {
        return { valueMs: previousBound * 1000, lowerBoundOnly: true };
      }
      const inBucket = bucket.cumulativeCount - previousCount;
      const fraction = inBucket <= 0 ? 1 : (rank - previousCount) / inBucket;
      const seconds = previousBound + (bucket.upperBoundSeconds - previousBound) * fraction;
      return { valueMs: seconds * 1000, lowerBoundOnly: false };
    }
    previousBound = Number.isFinite(bucket.upperBoundSeconds) ? bucket.upperBoundSeconds : previousBound;
    previousCount = bucket.cumulativeCount;
  }
  return undefined;
}

export interface CounterRate {
  perSecond: number;
}

/**
 * Rate from two counter observations. Returns undefined for a non-increasing
 * clock or a counter reset (value decreased), which must never be plotted as data.
 */
export function counterRate(
  previous: { value: number | undefined; at: number },
  current: { value: number | undefined; at: number },
): CounterRate | undefined {
  if (previous.value === undefined || current.value === undefined) return undefined;
  const elapsedSeconds = (current.at - previous.at) / 1000;
  if (!(elapsedSeconds > 0)) return undefined;
  const delta = current.value - previous.value;
  if (delta < 0) return undefined;
  return { perSecond: delta / elapsedSeconds };
}

export type StatusClass = "2xx" | "3xx" | "4xx" | "5xx" | "other";

export function statusClass(status: number): StatusClass {
  if (status >= 200 && status < 300) return "2xx";
  if (status >= 300 && status < 400) return "3xx";
  if (status >= 400 && status < 500) return "4xx";
  if (status >= 500 && status < 600) return "5xx";
  return "other";
}

export function statusClassTotals(
  statuses: GatewayMetricsSnapshot["responseStatuses"],
): Record<StatusClass, number> {
  const totals: Record<StatusClass, number> = { "2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0, other: 0 };
  for (const entry of statuses) totals[statusClass(entry.status)] += entry.count;
  return totals;
}

export function ratio(part: number | undefined, whole: number | undefined): number | undefined {
  if (part === undefined || whole === undefined || whole <= 0) return undefined;
  return part / whole;
}
