import { gatewayResponseLimits, requestGatewayText } from "./gatewayClient";
import { GatewayClientError } from "./gatewayTypes";
import type {
  GatewayConnectionSettings,
  GatewayHealthSnapshot,
} from "./gatewayTypes";

export async function fetchGatewayHealth(
  settings: Pick<GatewayConnectionSettings, "baseUrl">,
  options: { timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<GatewayHealthSnapshot> {
  const startedAt = performance.now();
  const response = await requestGatewayText(settings, "/health", {
    accept: "application/json",
    timeoutMs: options.timeoutMs,
    maximumBytes: gatewayResponseLimits.healthBytes,
    signal: options.signal,
  });

  if (!response.contentType.toLowerCase().includes("application/json")) {
    throw new GatewayClientError(
      "malformed-response",
      "The gateway health endpoint did not return JSON.",
    );
  }

  let payload: unknown;
  try {
    payload = JSON.parse(response.body);
  } catch {
    throw new GatewayClientError(
      "malformed-response",
      "The gateway health endpoint returned invalid JSON.",
    );
  }

  if (
    typeof payload !== "object" ||
    payload === null ||
    !("status" in payload) ||
    payload.status !== "ok"
  ) {
    throw new GatewayClientError(
      "malformed-response",
      'The gateway health response did not match {"status":"ok"}.',
    );
  }

  return {
    statusCode: response.statusCode,
    latencyMs: Math.max(0, performance.now() - startedAt),
    checkedAt: new Date().toISOString(),
    configuredBaseUrl: settings.baseUrl,
  };
}
