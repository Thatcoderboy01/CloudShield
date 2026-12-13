import { GatewayClientError } from "./gatewayTypes";
import type { GatewayConnectionSettings } from "./gatewayTypes";

const DEFAULT_TIMEOUT_MS = 5_000;
const MAX_TIMEOUT_MS = 60_000;
const MAX_HEALTH_RESPONSE_BYTES = 16 * 1024;
const MAX_METRICS_RESPONSE_BYTES = 1024 * 1024;

export interface GatewayTextResponse {
  statusCode: number;
  contentType: string;
  body: string;
}

function currentOrigin(): string {
  return typeof window === "undefined"
    ? "http://localhost"
    : window.location.origin;
}

export function resolveGatewayBaseUrl(baseUrl: string): URL {
  const trimmed = baseUrl.trim();
  if (!trimmed) {
    throw new GatewayClientError(
      "configuration-error",
      "Enter a gateway URL before connecting.",
    );
  }

  if (
    trimmed.startsWith("//") ||
    (!trimmed.startsWith("/") && !/^https?:\/\//i.test(trimmed))
  ) {
    throw new GatewayClientError(
      "configuration-error",
      "Use an absolute http(s) URL or a same-origin path such as /__cloudshield.",
    );
  }

  let url: URL;
  try {
    url = new URL(trimmed, currentOrigin());
  } catch {
    throw new GatewayClientError(
      "configuration-error",
      "The gateway URL is not valid.",
    );
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new GatewayClientError(
      "configuration-error",
      "The gateway URL must use HTTP or HTTPS.",
    );
  }
  if (url.username || url.password) {
    throw new GatewayClientError(
      "configuration-error",
      "Do not include credentials in the gateway URL.",
    );
  }
  if (url.search || url.hash) {
    throw new GatewayClientError(
      "configuration-error",
      "The gateway base URL cannot contain a query string or fragment.",
    );
  }

  return url;
}

export function validateGatewayBaseUrl(baseUrl: string): void {
  resolveGatewayBaseUrl(baseUrl);
}

export function buildGatewayEndpoint(baseUrl: string, endpoint: string): URL {
  const base = resolveGatewayBaseUrl(baseUrl);
  const basePath = base.pathname.replace(/\/+$/, "");
  const endpointPath = endpoint.replace(/^\/+/, "");
  return new URL(`${basePath}/${endpointPath}`, base.origin);
}

async function readBoundedText(
  response: Response,
  maximumBytes: number,
): Promise<string> {
  const contentLength = response.headers.get("content-length");
  if (contentLength && Number(contentLength) > maximumBytes) {
    throw new GatewayClientError(
      "response-too-large",
      "The gateway response exceeded the configured size limit.",
    );
  }

  if (!response.body) {
    const body = await response.text();
    if (new TextEncoder().encode(body).byteLength > maximumBytes) {
      throw new GatewayClientError(
        "response-too-large",
        "The gateway response exceeded the configured size limit.",
      );
    }
    return body;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let byteCount = 0;
  let body = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    byteCount += value.byteLength;
    if (byteCount > maximumBytes) {
      throw new GatewayClientError(
        "response-too-large",
        "The gateway response exceeded the configured size limit.",
      );
    }
    try {
      body += decoder.decode(value, { stream: true });
    } catch {
      throw new GatewayClientError(
        "malformed-response",
        "The gateway response was not valid UTF-8 text.",
      );
    }
  }
  try {
    body += decoder.decode();
  } catch {
    throw new GatewayClientError(
      "malformed-response",
      "The gateway response was not valid UTF-8 text.",
    );
  }

  return body;
}

export async function requestGatewayText(
  settings: Pick<GatewayConnectionSettings, "baseUrl">,
  endpoint: string,
  options: {
    accept: string;
    timeoutMs?: number;
    maximumBytes?: number;
    signal?: AbortSignal;
  },
): Promise<GatewayTextResponse> {
  const url = buildGatewayEndpoint(settings.baseUrl, endpoint);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > MAX_TIMEOUT_MS) {
    throw new GatewayClientError(
      "configuration-error",
      `Request timeout must be between 1 and ${MAX_TIMEOUT_MS} milliseconds.`,
    );
  }

  if (options.signal?.aborted) {
    throw new GatewayClientError("aborted", "The gateway request was cancelled.");
  }

  const controller = new AbortController();
  let timedOut = false;
  const timeout = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const abortParent = () => controller.abort();
  options.signal?.addEventListener("abort", abortParent, { once: true });
  let responseConsumed = false;

  try {
    const response = await fetch(url, {
      method: "GET",
      headers: { Accept: options.accept },
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      signal: controller.signal,
    });
    const body = await readBoundedText(
      response,
      options.maximumBytes ?? MAX_HEALTH_RESPONSE_BYTES,
    );
    responseConsumed = true;

    if (response.status === 401 || response.status === 403) {
      throw new GatewayClientError(
        "authentication-required",
        response.status === 401
          ? "The gateway requires authentication for this endpoint. Browser credentials are intentionally unsupported."
          : "The gateway denied access to this endpoint. Configure authentication outside the browser.",
        response.status,
      );
    }
    if (!response.ok) {
      throw new GatewayClientError(
        "http-error",
        response.status === 404
          ? endpoint === "/metrics"
            ? "The metrics endpoint was not found. Metrics may be disabled or the configured path may differ."
            : "The health endpoint was not found. Check the gateway base URL and its routing configuration."
          : `The gateway returned HTTP ${response.status}.`,
        response.status,
      );
    }

    return {
      statusCode: response.status,
      contentType: response.headers.get("content-type") ?? "",
      body,
    };
  } catch (error) {
    if (error instanceof GatewayClientError) throw error;
    if (timedOut) {
      throw new GatewayClientError(
        "timeout",
        `The gateway request timed out after ${timeoutMs} ms.`,
      );
    }
    if (options.signal?.aborted) {
      throw new GatewayClientError("aborted", "The gateway request was cancelled.");
    }
    throw new GatewayClientError(
      "network",
      "The gateway could not be reached. Check the URL and same-origin/CORS proxy configuration.",
    );
  } finally {
    clearTimeout(timeout);
    if (!responseConsumed && !controller.signal.aborted) controller.abort();
    options.signal?.removeEventListener("abort", abortParent);
  }
}

export const gatewayResponseLimits = {
  healthBytes: MAX_HEALTH_RESPONSE_BYTES,
  metricsBytes: MAX_METRICS_RESPONSE_BYTES,
} as const;
