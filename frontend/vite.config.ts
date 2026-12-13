import { readFileSync, statSync } from "node:fs";
import { resolve } from "node:path";
import type { ClientRequest } from "node:http";
import { defineConfig, loadEnv } from "vite";
import type { PreviewServer, ViteDevServer } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
import {
  MAX_DEPLOYMENT_METADATA_BYTES,
  parseDeploymentMetadata,
} from "./src/services/deployment/deploymentMetadata";

/**
 * Same-origin, read-only integration layer for local development and
 * `vite preview`. It is NOT a production BFF. It forwards only:
 *   GET /__cloudshield/health      -> gateway GET /health
 *   GET /__cloudshield/metrics     -> gateway GET <configured metrics path>
 *   GET /__cloudshield/deployment  -> validated operator-supplied JSON file
 * The optional metrics credential is read from a server-side environment
 * variable (never VITE_*), is attached only to the metrics request, and is
 * never sent to the browser.
 */

function gatewayTarget(value: string | undefined): string {
  const targetValue = value || "http://127.0.0.1:8080";
  let target: URL;
  try {
    target = new URL(targetValue);
  } catch {
    throw new Error("CLOUDSHIELD_GATEWAY_URL must be an absolute HTTP(S) URL.");
  }
  if (
    (target.protocol !== "http:" && target.protocol !== "https:") ||
    target.username ||
    target.password ||
    target.pathname !== "/" ||
    target.search ||
    target.hash
  ) {
    throw new Error(
      "CLOUDSHIELD_GATEWAY_URL must contain only an HTTP(S) origin, without credentials or a path.",
    );
  }
  return target.origin;
}

function configuredMetricsPath(value: string | undefined): string | null {
  if (value === "off") return null;
  if (!value) return "/metrics";
  if (value.startsWith("//") || !value.startsWith("/") || value === "/health" || /[?#\s]/.test(value)) {
    throw new Error("CLOUDSHIELD_METRICS_PATH must be a gateway path such as /metrics, or off.");
  }
  return value;
}

function metricsCredential(value: string | undefined): string | null {
  if (!value) return null;
  if (value.length < 32 || value.length > 4096 || /[\s\u0000-\u001f\u007f]/.test(value)) {
    throw new Error("CLOUDSHIELD_METRICS_API_KEY must be 32-4096 characters without whitespace.");
  }
  return value;
}

function gatewayCredential(value: string | undefined): string | null {
  if (!value) return null;
  if (value.length < 32 || value.length > 4096 || /[\s\u0000-\u001f\u007f]/.test(value)) {
    throw new Error("CLOUDSHIELD_GATEWAY_API_KEY must be 32-4096 characters without whitespace.");
  }
  return value;
}

function deploymentMetadataBody(path: string | undefined): { status: number; body: string } {
  if (!path) return { status: 404, body: '{"error":"not-configured"}' };
  try {
    if (statSync(path).size > MAX_DEPLOYMENT_METADATA_BYTES) {
      return { status: 500, body: '{"error":"metadata-too-large"}' };
    }
    // Re-validated on every request so edits apply without a restart and
    // only allowlisted, sanitized fields ever leave the server.
    const metadata = parseDeploymentMetadata(readFileSync(path, "utf8"));
    return { status: 200, body: JSON.stringify(metadata) };
  } catch {
    return { status: 500, body: '{"error":"metadata-invalid"}' };
  }
}

type Middlewares = ViteDevServer["middlewares"] | PreviewServer["middlewares"];

function guardPlugin(metricsEnabled: boolean, metadataPath: string | undefined) {
  const install = (middlewares: Middlewares) => {
    middlewares.use((request, response, next) => {
      const requestUrl = request.url ?? "/";
      if (!requestUrl.startsWith("/__cloudshield/")) return next();

      const path = new URL(requestUrl, "http://127.0.0.1").pathname;
      const permitted =
        path === "/__cloudshield/health" ||
        path === "/__cloudshield/deployment" ||
        (metricsEnabled && path === "/__cloudshield/metrics");
      if (!permitted) {
        response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
        response.end("CloudShield integration endpoint not found.\n");
        return;
      }
      if (request.method !== "GET") {
        response.writeHead(405, { Allow: "GET", "Content-Type": "text/plain; charset=utf-8" });
        response.end("CloudShield integration layer only supports GET.\n");
        return;
      }
      if (path === "/__cloudshield/deployment") {
        const result = deploymentMetadataBody(metadataPath);
        response.writeHead(result.status, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        });
        response.end(result.body);
        return;
      }
      next();
    });
  };
  return {
    name: "cloudshield-read-only-integration",
    configureServer(server: ViteDevServer) {
      install(server.middlewares);
    },
    configurePreviewServer(server: PreviewServer) {
      install(server.middlewares);
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "");
  const target = gatewayTarget(env.CLOUDSHIELD_GATEWAY_URL);
  const metricsPath = configuredMetricsPath(env.CLOUDSHIELD_METRICS_PATH);
  const credential = metricsCredential(env.CLOUDSHIELD_METRICS_API_KEY);
  const gatewayApiKey = gatewayCredential(env.CLOUDSHIELD_GATEWAY_API_KEY);
  const metadataPath =
    env.CLOUDSHIELD_DEPLOYMENT_METADATA ||
    resolve(process.cwd(), "deployment.example.json");

  const scrub = (request: ClientRequest, key: string | null) => {
    for (const header of ["authorization", "cookie", "x-api-key", "proxy-authorization"]) {
      request.removeHeader(header);
    }
    if (key) request.setHeader("X-API-Key", key);
  };

  const proxy = {
    "/api/": {
      target,
      changeOrigin: true,
      timeout: 10_000,
      proxyTimeout: 10_000,
      configure: (instance: { on: (event: "proxyReq", handler: (request: ClientRequest) => void) => void }) =>
        instance.on("proxyReq", (request) => scrub(request, gatewayApiKey)),
    },
    "/__cloudshield/health": {
      target,
      changeOrigin: true,
      timeout: 10_000,
      proxyTimeout: 10_000,
      rewrite: () => "/health",
      configure: (instance: { on: (event: "proxyReq", handler: (request: ClientRequest) => void) => void }) =>
        instance.on("proxyReq", (request) => scrub(request, null)),
    },
    ...(metricsPath
      ? {
          "/__cloudshield/metrics": {
            target,
            changeOrigin: true,
            timeout: 10_000,
            proxyTimeout: 10_000,
            rewrite: () => metricsPath,
            configure: (instance: { on: (event: "proxyReq", handler: (request: ClientRequest) => void) => void }) =>
              instance.on("proxyReq", (request) => scrub(request, credential)),
          },
        }
      : {}),
  };

  return {
    plugins: [
      react(),
      tailwindcss(),
      guardPlugin(metricsPath !== null, metadataPath),
    ],
    server: { host: "127.0.0.1", proxy },
    preview: { host: "127.0.0.1", proxy },
  };
});
