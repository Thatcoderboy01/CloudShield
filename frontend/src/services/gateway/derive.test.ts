import { describe, expect, it } from "vitest";
import { counterRate, histogramQuantile, statusClassTotals } from "./derive";
import { mapPrometheusMetrics, parsePrometheusExposition } from "./gatewayMetrics";
import { appendSessionSample, emptySessionSeries } from "./sessionSeries";

const histogramText = (overrides: Record<string, string> = {}) => [
  "# TYPE cloudshield_http_request_duration_seconds histogram",
  `cloudshield_http_request_duration_seconds_bucket{le="0.001"} ${overrides.b1 ?? "0"}`,
  'cloudshield_http_request_duration_seconds_bucket{le="0.01"} 50',
  'cloudshield_http_request_duration_seconds_bucket{le="0.1"} 90',
  'cloudshield_http_request_duration_seconds_bucket{le="+Inf"} 100',
  "cloudshield_http_request_duration_seconds_sum 2.5",
  `cloudshield_http_request_duration_seconds_count ${overrides.count ?? "100"}`,
].join("\n");

describe("histogram parsing and quantiles", () => {
  it("parses cumulative buckets and interpolates quantiles inside a bucket", () => {
    const metrics = mapPrometheusMetrics(parsePrometheusExposition(histogramText()));
    const histogram = metrics.requestHistogram!;
    expect(histogram.count).toBe(100);
    expect(histogram.buckets.at(-1)?.upperBoundSeconds).toBe(Number.POSITIVE_INFINITY);
    // rank 50 sits exactly at the top of the 0.001-0.01 bucket
    expect(histogramQuantile(histogram, 0.5)?.valueMs).toBeCloseTo(10, 5);
    // rank 70 is 20/40 of the way through 0.01-0.1
    expect(histogramQuantile(histogram, 0.7)?.valueMs).toBeCloseTo(55, 5);
  });

  it("reports a lower bound when the quantile lands in the +Inf bucket", () => {
    const histogram = mapPrometheusMetrics(parsePrometheusExposition(histogramText())).requestHistogram!;
    expect(histogramQuantile(histogram, 0.99)).toEqual({ valueMs: 100, lowerBoundOnly: true });
  });

  it("rejects non-monotonic or inconsistent histograms instead of guessing", () => {
    expect(mapPrometheusMetrics(parsePrometheusExposition(histogramText({ b1: "75" }))).requestHistogram).toBeUndefined();
    expect(mapPrometheusMetrics(parsePrometheusExposition(histogramText({ count: "99" }))).requestHistogram).toBeUndefined();
  });

  it("returns no quantile for an empty histogram", () => {
    expect(histogramQuantile(undefined, 0.5)).toBeUndefined();
    expect(histogramQuantile({ buckets: [{ upperBoundSeconds: Infinity, cumulativeCount: 0 }], count: 0, sumSeconds: 0 }, 0.5)).toBeUndefined();
  });
});

describe("derived counters", () => {
  it("computes rates and refuses counter resets, bad clocks and missing values", () => {
    expect(counterRate({ value: 100, at: 0 }, { value: 150, at: 5000 })).toEqual({ perSecond: 10 });
    expect(counterRate({ value: 100, at: 0 }, { value: 10, at: 5000 })).toBeUndefined();
    expect(counterRate({ value: 100, at: 5000 }, { value: 150, at: 5000 })).toBeUndefined();
    expect(counterRate({ value: undefined, at: 0 }, { value: 1, at: 1000 })).toBeUndefined();
  });

  it("groups statuses into classes", () => {
    expect(statusClassTotals([{ status: 200, count: 5 }, { status: 204, count: 1 }, { status: 429, count: 2 }, { status: 499, count: 1 }, { status: 502, count: 3 }]))
      .toEqual({ "2xx": 6, "3xx": 0, "4xx": 3, "5xx": 3, other: 0 });
  });

  it("maps request methods and ignores malformed labels", () => {
    const metrics = mapPrometheusMetrics(parsePrometheusExposition([
      "# TYPE cloudshield_http_requests_by_method_total counter",
      'cloudshield_http_requests_by_method_total{method="GET"} 7',
      'cloudshield_http_requests_by_method_total{method="get;drop"} 1',
    ].join("\n")));
    expect(metrics.requestsByMethod).toEqual([{ method: "GET", count: 7 }]);
  });
});

describe("session series", () => {
  const snap = (total: number, rps = 1) => mapPrometheusMetrics(parsePrometheusExposition([
    "# TYPE cloudshield_http_requests_total counter", `cloudshield_http_requests_total ${total}`,
    "# TYPE cloudshield_http_requests_per_second gauge", `cloudshield_http_requests_per_second ${rps}`,
  ].join("\n")));

  it("derives a rate from consecutive scrapes and never invents the first one", () => {
    const first = appendSessionSample(emptySessionSeries, snap(100), 1_000);
    expect(first.samples[0].scrapeRequestsPerSecond).toBeUndefined();
    const second = appendSessionSample(first, snap(160), 7_000);
    expect(second.samples[1].scrapeRequestsPerSecond).toBeCloseTo(10);
  });

  it("discards samples when a counter decreases (gateway restart)", () => {
    const first = appendSessionSample(emptySessionSeries, snap(500), 1_000);
    const afterRestart = appendSessionSample(first, snap(3), 6_000);
    expect(afterRestart.samples).toHaveLength(1);
    expect(afterRestart.resetDetectedAt).toBe(6_000);
    expect(afterRestart.samples[0].scrapeRequestsPerSecond).toBeUndefined();
  });

  it("keeps a bounded number of samples", () => {
    let state = emptySessionSeries;
    for (let i = 0; i < 300; i += 1) state = appendSessionSample(state, snap(i), i * 1000);
    expect(state.samples.length).toBe(240);
  });
});
