import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { fetchGatewayHealth } from "../services/gateway/gatewayHealth";
import { fetchGatewayMetrics } from "../services/gateway/gatewayMetrics";
import { createPollingScheduler } from "../services/gateway/polling";
import { validateGatewayBaseUrl } from "../services/gateway/gatewayClient";
import { GatewayClientError } from "../services/gateway/gatewayTypes";
import {
  appendSessionSample,
  emptySessionSeries,
} from "../services/gateway/sessionSeries";
import type { SessionSeriesState } from "../services/gateway/sessionSeries";
import { fetchDeploymentMetadata } from "../services/deployment/deploymentClient";
import type { DeploymentMetadataResult } from "../services/deployment/deploymentClient";
import type {
  GatewayConnectionSettings,
  GatewayConnectionState,
  GatewayHealthSnapshot,
  GatewayMetricsSnapshot,
  GatewayMetricsState,
} from "../services/gateway/gatewayTypes";

const STORAGE_KEY = "cloudshield.connection.v2";
export const POLLING_INTERVALS = [5_000, 10_000, 30_000] as const;
export const REQUEST_TIMEOUTS = [3_000, 5_000, 10_000, 30_000] as const;

const defaultSettings: GatewayConnectionSettings = {
  baseUrl: import.meta.env.VITE_GATEWAY_BASE_URL || "/__cloudshield",
  pollingIntervalMs: 5_000,
  requestTimeoutMs: 5_000,
  autoRefresh: true,
};

export type DeploymentState =
  | { status: "not-checked" }
  | DeploymentMetadataResult;

interface GatewayIntegrationValue {
  settings: GatewayConnectionSettings;
  connectionState: GatewayConnectionState;
  metricsState: GatewayMetricsState;
  health: GatewayHealthSnapshot | null;
  metrics: GatewayMetricsSnapshot | null;
  healthError: string | null;
  metricsError: string | null;
  lastAttemptAt: string | null;
  lastSuccessfulHealthAt: string | null;
  lastSuccessfulMetricsAt: string | null;
  consecutiveHealthFailures: number;
  isRefreshing: boolean;
  series: SessionSeriesState;
  deployment: DeploymentState;
  storageError: string | null;
  updateSettings: (changes: Partial<GatewayConnectionSettings>) => void;
  refresh: () => Promise<void>;
}

const Context = createContext<GatewayIntegrationValue | null>(null);

type Captured<T> = { ok: true; value: T } | { ok: false; error: GatewayClientError };

function oneOf<T extends number>(list: readonly T[], value: unknown): value is T {
  return typeof value === "number" && (list as readonly number[]).includes(value);
}

function readSettings(): { settings: GatewayConnectionSettings; error: string | null } {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return { settings: defaultSettings, error: null };
    const candidate = JSON.parse(raw) as Partial<GatewayConnectionSettings>;
    if (
      typeof candidate.baseUrl !== "string" ||
      !oneOf(POLLING_INTERVALS, candidate.pollingIntervalMs) ||
      !oneOf(REQUEST_TIMEOUTS, candidate.requestTimeoutMs) ||
      typeof candidate.autoRefresh !== "boolean"
    ) {
      throw new Error("malformed");
    }
    validateGatewayBaseUrl(candidate.baseUrl);
    return {
      settings: {
        baseUrl: candidate.baseUrl,
        pollingIntervalMs: candidate.pollingIntervalMs,
        requestTimeoutMs: candidate.requestTimeoutMs,
        autoRefresh: candidate.autoRefresh,
      },
      error: null,
    };
  } catch {
    return { settings: defaultSettings, error: "Saved connection preferences could not be read; defaults are active." };
  }
}

async function capture<T>(request: Promise<T>): Promise<Captured<T>> {
  try {
    return { ok: true, value: await request };
  } catch (error) {
    if (error instanceof GatewayClientError) return { ok: false, error };
    return { ok: false, error: new GatewayClientError("network", "An unexpected error occurred while checking the gateway.") };
  }
}

function metricsStateFor(error: GatewayClientError): GatewayMetricsState {
  if (error.kind === "authentication-required") return "authentication-required";
  if ((error.kind === "http-error" && error.statusCode === 404) || error.kind === "empty-response") {
    return "unavailable";
  }
  return "error";
}

export function GatewayIntegrationProvider({ children }: { children: ReactNode }) {
  const [initial] = useState(readSettings);
  const [settings, setSettings] = useState(initial.settings);
  const [storageError, setStorageError] = useState<string | null>(initial.error);
  const [connectionState, setConnectionState] = useState<GatewayConnectionState>("not-checked");
  const [metricsState, setMetricsState] = useState<GatewayMetricsState>("not-checked");
  const [health, setHealth] = useState<GatewayHealthSnapshot | null>(null);
  const [metrics, setMetrics] = useState<GatewayMetricsSnapshot | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [metricsError, setMetricsError] = useState<string | null>(null);
  const [lastAttemptAt, setLastAttemptAt] = useState<string | null>(null);
  const [lastSuccessfulHealthAt, setLastSuccessfulHealthAt] = useState<string | null>(null);
  const [lastSuccessfulMetricsAt, setLastSuccessfulMetricsAt] = useState<string | null>(null);
  const [failures, setFailures] = useState(0);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [series, setSeries] = useState<SessionSeriesState>(emptySessionSeries);
  const [deployment, setDeployment] = useState<DeploymentState>({ status: "not-checked" });

  const inFlight = useRef<Promise<void> | null>(null);
  const controllerRef = useRef<AbortController | null>(null);
  const settingsRef = useRef(settings);
  settingsRef.current = settings;

  const updateSettings = useCallback((changes: Partial<GatewayConnectionSettings>) => {
    const next = { ...settingsRef.current, ...changes };
    validateGatewayBaseUrl(next.baseUrl);
    if (!oneOf(POLLING_INTERVALS, next.pollingIntervalMs) || !oneOf(REQUEST_TIMEOUTS, next.requestTimeoutMs)) {
      throw new GatewayClientError("configuration-error", "Refresh interval or request timeout is invalid.");
    }
    setSettings(next);
    setStorageError(null);
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
    } catch {
      setStorageError("Preferences apply to this session but could not be saved in this browser.");
    }
  }, []);

  const refresh = useCallback((): Promise<void> => {
    if (inFlight.current) return inFlight.current;
    const { baseUrl, requestTimeoutMs } = settingsRef.current;
    const controller = new AbortController();
    controllerRef.current = controller;
    setIsRefreshing(true);
    setConnectionState((current) => (current === "connected" ? current : "connecting"));
    setLastAttemptAt(new Date().toISOString());

    const config = { baseUrl };
    const options = { signal: controller.signal, timeoutMs: requestTimeoutMs };

    const work = Promise.all([
      capture(fetchGatewayHealth(config, options)),
      capture(fetchGatewayMetrics(config, options)),
    ]).then(([healthResult, metricsResult]) => {
      if (controller.signal.aborted) return;

      if (healthResult.ok) {
        setHealth(healthResult.value);
        setHealthError(null);
        setConnectionState("connected");
        setLastSuccessfulHealthAt(healthResult.value.checkedAt);
        setFailures(0);
      } else {
        const { error } = healthResult;
        setHealth(null);
        setHealthError(error.message);
        setFailures((count) => count + 1);
        setConnectionState(
          error.kind === "authentication-required"
            ? "authentication-required"
            : error.kind === "configuration-error" || (error.kind === "http-error" && error.statusCode === 404)
              ? "configuration-error"
              : "disconnected",
        );
      }

      if (metricsResult.ok) {
        setMetrics(metricsResult.value);
        setMetricsState("available");
        setMetricsError(null);
        setLastSuccessfulMetricsAt(metricsResult.value.collectedAt);
        setSeries((state) => appendSessionSample(state, metricsResult.value, Date.now()));
      } else {
        setMetrics(null);
        setMetricsState(metricsStateFor(metricsResult.error));
        setMetricsError(metricsResult.error.message);
      }
    });

    const pending = work.finally(() => {
      if (inFlight.current === pending) {
        inFlight.current = null;
        controllerRef.current = null;
        setIsRefreshing(false);
      }
    });
    inFlight.current = pending;
    return pending;
  }, []);

  // Deployment metadata is not polled: it is operator-supplied and static per deploy.
  const loadDeployment = useCallback(async (signal?: AbortSignal) => {
    const { baseUrl, requestTimeoutMs } = settingsRef.current;
    try {
      setDeployment(await fetchDeploymentMetadata({ baseUrl }, { timeoutMs: requestTimeoutMs, signal }));
    } catch {
      /* aborted during cleanup */
    }
  }, []);

  const { baseUrl, pollingIntervalMs, autoRefresh } = settings;

  useEffect(() => {
    const controller = new AbortController();
    void loadDeployment(controller.signal);
    return () => controller.abort();
  }, [baseUrl, loadDeployment]);

  const manualRefresh = useCallback(async () => {
    await Promise.all([refresh(), loadDeployment()]);
  }, [refresh, loadDeployment]);

  // Base URL changes invalidate prior samples: they belong to another gateway.
  const previousBaseUrl = useRef(baseUrl);
  useEffect(() => {
    if (previousBaseUrl.current === baseUrl) return;
    previousBaseUrl.current = baseUrl;
    controllerRef.current?.abort();
    inFlight.current = null;
    setSeries(emptySessionSeries);
    setHealth(null);
    setMetrics(null);
    setConnectionState("not-checked");
    setMetricsState("not-checked");
    void refresh();
  }, [baseUrl, refresh]);

  useEffect(() => {
    const report = (error: unknown) => {
      setHealthError(error instanceof Error ? error.message : "Gateway polling failed unexpectedly.");
      setConnectionState("disconnected");
    };
    if (!autoRefresh) {
      void refresh().catch(report);
      return;
    }
    const scheduler = createPollingScheduler(refresh, pollingIntervalMs, report, () => document.visibilityState === "visible");
    const onVisible = () => {
      if (document.visibilityState === "visible") void scheduler.trigger().catch(report);
    };
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      scheduler.stop();
      document.removeEventListener("visibilitychange", onVisible);
      controllerRef.current?.abort();
      inFlight.current = null;
      setIsRefreshing(false);
    };
  }, [autoRefresh, pollingIntervalMs, refresh]);

  const value = useMemo<GatewayIntegrationValue>(
    () => ({
      settings, connectionState, metricsState, health, metrics, healthError, metricsError,
      lastAttemptAt, lastSuccessfulHealthAt, lastSuccessfulMetricsAt,
      consecutiveHealthFailures: failures, isRefreshing, series, deployment, storageError,
      updateSettings, refresh: manualRefresh,
    }),
    [settings, connectionState, metricsState, health, metrics, healthError, metricsError, lastAttemptAt,
      lastSuccessfulHealthAt, lastSuccessfulMetricsAt, failures, isRefreshing, series, deployment,
      storageError, updateSettings, manualRefresh],
  );

  return <Context.Provider value={value}>{children}</Context.Provider>;
}

export function useGateway() {
  const context = useContext(Context);
  if (!context) throw new Error("useGateway must be used within GatewayIntegrationProvider.");
  return context;
}
