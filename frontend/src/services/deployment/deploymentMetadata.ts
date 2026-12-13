/**
 * Operator-supplied deployment metadata.
 *
 * The C++ gateway exposes no configuration endpoint. This schema describes a
 * hand-maintained, NON-SECRET JSON file that a deployment may serve through a
 * read-only same-origin route. Only allowlisted keys are copied; everything
 * else (including anything that could be a credential) is dropped.
 */

export type AuthMode = "off" | "api-key" | "jwt" | "either";
export type IpFilterMode = "off" | "allow" | "block";
export type LogLevel = "debug" | "info" | "warn" | "error";

export interface BenchmarkRecord {
  label: string;
  tool: string;
  recordedAt?: string;
  requests?: number;
  concurrency?: number;
  requestsPerSecond?: number;
  p50Ms?: number;
  p95Ms?: number;
  p99Ms?: number;
  notes?: string;
}

export interface DeploymentMetadata {
  source?: string;
  environment?: string;
  listener?: { address?: string; port?: number };
  backend?: { address?: string; port?: number };
  authentication?: {
    mode?: AuthMode;
    protectedRoutes?: string[];
    publicRoutes?: string[];
    routeRoles?: string[];
    routeMethodRoles?: string[];
    jwt?: {
      issuer?: string;
      audience?: string;
      clockSkewSeconds?: number;
      maxTokenBytes?: number;
      revocationCapacity?: number;
      signingKeyCount?: number;
    };
  };
  /** A path string, or null when the metrics endpoint is disabled. */
  metricsPath?: string | null;
  rateLimit?: { perSecond?: number; burst?: number; maxEntries?: number; entryTtlMs?: number };
  ipFilter?: { mode?: IpFilterMode; addressCount?: number };
  limits?: {
    maxClients?: number;
    maxBackends?: number;
    maxRequestBytes?: number;
    maxHeaderBytes?: number;
    maxOutputBytes?: number;
  };
  timeouts?: {
    clientIdleMs?: number;
    backendConnectMs?: number;
    backendResponseMs?: number;
    requestMs?: number;
  };
  logging?: { level?: LogLevel; output?: "stdout" | "stderr" };
  benchmarks?: BenchmarkRecord[];
}

export class DeploymentMetadataError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DeploymentMetadataError";
  }
}

export const MAX_DEPLOYMENT_METADATA_BYTES = 64 * 1024;

type Obj = Record<string, unknown>;

function isObject(value: unknown): value is Obj {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(path: string, expectation: string): never {
  throw new DeploymentMetadataError(`Deployment metadata field "${path}" must be ${expectation}.`);
}

function text(value: unknown, path: string, max = 128): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.length > max || /[\u0000-\u001f\u007f]/.test(value)) {
    fail(path, `printable text of at most ${max} characters`);
  }
  return value;
}

function integer(value: unknown, path: string, min = 0, max = Number.MAX_SAFE_INTEGER): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isInteger(value) || value < min || value > max) {
    fail(path, `an integer between ${min} and ${max}`);
  }
  return value;
}

function finite(value: unknown, path: string): number | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) fail(path, "a non-negative number");
  return value;
}

function oneOf<T extends string>(value: unknown, path: string, allowed: readonly T[]): T | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || !allowed.includes(value as T)) fail(path, `one of ${allowed.join(", ")}`);
  return value as T;
}

function stringList(value: unknown, path: string, maxItems = 64): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.length > maxItems) fail(path, `a list of at most ${maxItems} strings`);
  return value.map((item, index) => text(item, `${path}[${index}]`, 160) as string);
}

function section(value: unknown, path: string): Obj | undefined {
  if (value === undefined) return undefined;
  if (!isObject(value)) fail(path, "an object");
  return value;
}

function compact<T extends object>(value: T): T | undefined {
  const entries = Object.entries(value).filter(([, v]) => v !== undefined);
  return entries.length ? (Object.fromEntries(entries) as T) : undefined;
}

function endpoint(raw: unknown, path: string) {
  const s = section(raw, path);
  if (!s) return undefined;
  return compact({
    address: text(s.address, `${path}.address`, 64),
    port: integer(s.port, `${path}.port`, 0, 65535),
  });
}

export function validateDeploymentMetadata(input: unknown): DeploymentMetadata {
  if (!isObject(input)) fail("(root)", "a JSON object");

  const auth = section(input.authentication, "authentication");
  const jwt = auth ? section(auth.jwt, "authentication.jwt") : undefined;
  const rate = section(input.rateLimit, "rateLimit");
  const ip = section(input.ipFilter, "ipFilter");
  const limits = section(input.limits, "limits");
  const timeouts = section(input.timeouts, "timeouts");
  const logging = section(input.logging, "logging");

  let metricsPath: string | null | undefined;
  if (input.metricsPath === null) metricsPath = null;
  else if (input.metricsPath !== undefined) {
    const value = text(input.metricsPath, "metricsPath", 128) as string;
    if (!value.startsWith("/") || value.startsWith("//") || /[?#\s]/.test(value)) {
      fail("metricsPath", 'a path beginning with "/" or null');
    }
    metricsPath = value;
  }

  let benchmarks: BenchmarkRecord[] | undefined;
  if (input.benchmarks !== undefined) {
    if (!Array.isArray(input.benchmarks) || input.benchmarks.length > 12) {
      fail("benchmarks", "a list of at most 12 records");
    }
    benchmarks = input.benchmarks.map((item, index) => {
      const p = `benchmarks[${index}]`;
      if (!isObject(item)) fail(p, "an object");
      const label = text(item.label, `${p}.label`, 80);
      const tool = text(item.tool, `${p}.tool`, 80);
      if (!label || !tool) fail(p, "an object with label and tool");
      return {
        label,
        tool,
        recordedAt: text(item.recordedAt, `${p}.recordedAt`, 40),
        requests: integer(item.requests, `${p}.requests`),
        concurrency: integer(item.concurrency, `${p}.concurrency`),
        requestsPerSecond: finite(item.requestsPerSecond, `${p}.requestsPerSecond`),
        p50Ms: finite(item.p50Ms, `${p}.p50Ms`),
        p95Ms: finite(item.p95Ms, `${p}.p95Ms`),
        p99Ms: finite(item.p99Ms, `${p}.p99Ms`),
        notes: text(item.notes, `${p}.notes`, 240),
      };
    });
  }

  return {
    source: text(input.source, "source", 80),
    environment: text(input.environment, "environment", 32),
    listener: endpoint(input.listener, "listener"),
    backend: endpoint(input.backend, "backend"),
    authentication: auth
      ? compact({
          mode: oneOf(auth.mode, "authentication.mode", ["off", "api-key", "jwt", "either"] as const),
          protectedRoutes: stringList(auth.protectedRoutes, "authentication.protectedRoutes"),
          publicRoutes: stringList(auth.publicRoutes, "authentication.publicRoutes"),
          routeRoles: stringList(auth.routeRoles, "authentication.routeRoles"),
          routeMethodRoles: stringList(auth.routeMethodRoles, "authentication.routeMethodRoles"),
          jwt: jwt
            ? compact({
                issuer: text(jwt.issuer, "authentication.jwt.issuer", 128),
                audience: text(jwt.audience, "authentication.jwt.audience", 128),
                clockSkewSeconds: integer(jwt.clockSkewSeconds, "authentication.jwt.clockSkewSeconds", 0, 3600),
                maxTokenBytes: integer(jwt.maxTokenBytes, "authentication.jwt.maxTokenBytes", 1, 65536),
                revocationCapacity: integer(jwt.revocationCapacity, "authentication.jwt.revocationCapacity", 0, 100000),
                signingKeyCount: integer(jwt.signingKeyCount, "authentication.jwt.signingKeyCount", 0, 64),
              })
            : undefined,
        })
      : undefined,
    metricsPath,
    rateLimit: rate
      ? compact({
          perSecond: finite(rate.perSecond, "rateLimit.perSecond"),
          burst: integer(rate.burst, "rateLimit.burst"),
          maxEntries: integer(rate.maxEntries, "rateLimit.maxEntries"),
          entryTtlMs: integer(rate.entryTtlMs, "rateLimit.entryTtlMs"),
        })
      : undefined,
    ipFilter: ip
      ? compact({
          mode: oneOf(ip.mode, "ipFilter.mode", ["off", "allow", "block"] as const),
          addressCount: integer(ip.addressCount, "ipFilter.addressCount", 0, 100000),
        })
      : undefined,
    limits: limits
      ? compact({
          maxClients: integer(limits.maxClients, "limits.maxClients"),
          maxBackends: integer(limits.maxBackends, "limits.maxBackends"),
          maxRequestBytes: integer(limits.maxRequestBytes, "limits.maxRequestBytes"),
          maxHeaderBytes: integer(limits.maxHeaderBytes, "limits.maxHeaderBytes"),
          maxOutputBytes: integer(limits.maxOutputBytes, "limits.maxOutputBytes"),
        })
      : undefined,
    timeouts: timeouts
      ? compact({
          clientIdleMs: integer(timeouts.clientIdleMs, "timeouts.clientIdleMs"),
          backendConnectMs: integer(timeouts.backendConnectMs, "timeouts.backendConnectMs"),
          backendResponseMs: integer(timeouts.backendResponseMs, "timeouts.backendResponseMs"),
          requestMs: integer(timeouts.requestMs, "timeouts.requestMs"),
        })
      : undefined,
    logging: logging
      ? compact({
          level: oneOf(logging.level, "logging.level", ["debug", "info", "warn", "error"] as const),
          output: oneOf(logging.output, "logging.output", ["stdout", "stderr"] as const),
        })
      : undefined,
    benchmarks,
  };
}

/** Parses untrusted JSON text; throws DeploymentMetadataError on any violation. */
export function parseDeploymentMetadata(body: string): DeploymentMetadata {
  if (new TextEncoder().encode(body).byteLength > MAX_DEPLOYMENT_METADATA_BYTES) {
    throw new DeploymentMetadataError("Deployment metadata exceeds the 64 KiB limit.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new DeploymentMetadataError("Deployment metadata is not valid JSON.");
  }
  return validateDeploymentMetadata(parsed);
}
