import { describe, expect, it } from "vitest";
import {
  mapPrometheusMetrics,
  parsePrometheusExposition,
} from "./gatewayMetrics";

describe("Prometheus exposition parser", () => {
  it("maps only declared metric types and parses bounded status labels", () => {
    const exposition = parsePrometheusExposition([
      "# HELP cloudshield_http_requests_total Total completed HTTP requests.",
      "# TYPE cloudshield_http_requests_total counter",
      "cloudshield_http_requests_total 28",
      "# TYPE cloudshield_http_requests_per_second gauge",
      "cloudshield_http_requests_per_second 0.466666667",
      "# TYPE cloudshield_active_connections gauge",
      "cloudshield_active_connections 4",
      "# TYPE cloudshield_http_responses_by_status_total counter",
      'cloudshield_http_responses_by_status_total{status="200"} 24',
      'cloudshield_http_responses_by_status_total{status="401"} 4',
    ].join("\n"));

    const metrics = mapPrometheusMetrics(exposition, "2025-01-01T00:00:00.000Z");
    expect(metrics.totalRequests).toBe(28);
    expect(metrics.requestsPerSecond).toBeCloseTo(0.466666667);
    expect(metrics.activeConnections).toBe(4);
    expect(metrics.responseStatuses).toEqual([
      { status: 200, count: 24 },
      { status: 401, count: 4 },
    ]);
    expect(metrics.authenticationFailures).toBeUndefined();
  });

  it("decodes escaped labels and rejects duplicate or malformed series", () => {
    const exposition = parsePrometheusExposition([
      "# TYPE cloudshield_test_metric gauge",
      'cloudshield_test_metric{message="line\\nquote\\"slash\\\\"} 1 1735689600000',
    ].join("\n"));
    expect(exposition.samples.get("cloudshield_test_metric")?.[0]).toMatchObject({
      labels: { message: 'line\nquote"slash\\' },
      value: 1,
      timestamp: 1735689600000,
    });

    expect(() => parsePrometheusExposition("not a valid exposition")).toThrow();
    expect(() => parsePrometheusExposition([
      "# TYPE cloudshield_test_metric gauge",
      "cloudshield_test_metric 1",
      "cloudshield_test_metric 2",
    ].join("\n"))).toThrow(/duplicated/);
  });

  it("keeps a valid but unsupported exposition empty rather than fabricating metrics", () => {
    const exposition = parsePrometheusExposition([
      "# TYPE other_service_requests_total counter",
      "other_service_requests_total 5",
    ].join("\n"));
    const metrics = mapPrometheusMetrics(exposition);
    expect(metrics.totalRequests).toBeUndefined();
    expect(metrics.activeConnections).toBeUndefined();
    expect(metrics.responseStatuses).toEqual([]);
  });

  it("rejects empty exposition bodies", () => {
    expect(() => parsePrometheusExposition(" \n# no samples\n")).toThrow(
      /no Prometheus samples/,
    );
  });
});
