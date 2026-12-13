import { afterEach, describe, expect, it, vi } from "vitest";
import { fetchGatewayHealth } from "./gatewayHealth";
import { fetchGatewayMetrics } from "./gatewayMetrics";

const settings = { baseUrl: "/__cloudshield" };

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("gateway health client", () => {
  it("validates the implemented health response and requests without credentials", async () => {
    const fetchMock = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
      expect(init?.credentials).toBe("omit");
      expect(init?.method).toBe("GET");
      return new Response('{"status":"ok"}', {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });
    vi.stubGlobal("fetch", fetchMock);

    const health = await fetchGatewayHealth(settings);

    expect(health.statusCode).toBe(200);
    expect(health.configuredBaseUrl).toBe("/__cloudshield");
    expect(health.latencyMs).toBeGreaterThanOrEqual(0);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("rejects URL-embedded credentials before making a request", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    await expect(
      fetchGatewayHealth({ baseUrl: "https://operator@example.test" }),
    ).rejects.toMatchObject({ kind: "configuration-error" });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("reports an unreachable gateway without a success-shaped fallback", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => {
      throw new TypeError("fetch failed");
    }));

    await expect(fetchGatewayHealth(settings)).rejects.toMatchObject({
      kind: "network",
    });
  });

  it("reports protected endpoint responses as authentication required", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("Unauthorized", { status: 401 })),
    );

    await expect(fetchGatewayMetrics(settings)).rejects.toMatchObject({
      kind: "authentication-required",
      statusCode: 401,
    });
  });

  it("distinguishes a timeout from an unreachable gateway", async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      "fetch",
      vi.fn(
        (_input: RequestInfo | URL, init?: RequestInit) =>
          new Promise<Response>((_resolve, reject) => {
            init?.signal?.addEventListener(
              "abort",
              () => reject(new DOMException("Aborted", "AbortError")),
              { once: true },
            );
          }),
      ),
    );

    const request = fetchGatewayHealth(settings, { timeoutMs: 20 });
    const rejection = expect(request).rejects.toMatchObject({ kind: "timeout" });
    await vi.advanceTimersByTimeAsync(20);
    await rejection;
  });

  it("rejects malformed health JSON instead of treating it as healthy", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response('{"status":"degraded"}', {
        status: 200,
        headers: { "Content-Type": "application/json" },
      })),
    );

    await expect(fetchGatewayHealth(settings)).rejects.toMatchObject({
      kind: "malformed-response",
    });
  });

  it("does not turn a missing metrics endpoint into sample values", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("Not Found", { status: 404 })),
    );

    await expect(fetchGatewayMetrics(settings)).rejects.toMatchObject({
      kind: "http-error",
      statusCode: 404,
    });
  });

  it("rejects malformed Prometheus text from an otherwise successful endpoint", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("not prometheus text", {
        status: 200,
        headers: { "Content-Type": "text/plain; version=0.0.4" },
      })),
    );

    await expect(fetchGatewayMetrics(settings)).rejects.toMatchObject({
      kind: "malformed-response",
    });
  });
});
