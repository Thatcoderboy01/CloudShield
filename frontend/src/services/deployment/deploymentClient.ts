import { requestGatewayText } from "../gateway/gatewayClient";
import { GatewayClientError } from "../gateway/gatewayTypes";
import type { GatewayConnectionSettings } from "../gateway/gatewayTypes";
import {
  DeploymentMetadataError,
  MAX_DEPLOYMENT_METADATA_BYTES,
  parseDeploymentMetadata,
} from "./deploymentMetadata";
import type { DeploymentMetadata } from "./deploymentMetadata";

export type DeploymentMetadataResult =
  | { status: "available"; metadata: DeploymentMetadata }
  | { status: "not-configured" }
  | { status: "error"; message: string };

/**
 * Reads optional operator-supplied metadata from the same-origin read-only
 * route. A 404 means "not configured", never an error and never a default.
 */
export async function fetchDeploymentMetadata(
  settings: Pick<GatewayConnectionSettings, "baseUrl">,
  options: { timeoutMs?: number; signal?: AbortSignal } = {},
): Promise<DeploymentMetadataResult> {
  try {
    const response = await requestGatewayText(settings, "/deployment", {
      accept: "application/json",
      timeoutMs: options.timeoutMs,
      maximumBytes: MAX_DEPLOYMENT_METADATA_BYTES,
      signal: options.signal,
    });
    if (!response.contentType.toLowerCase().includes("application/json")) {
      return { status: "error", message: "The deployment metadata route did not return JSON." };
    }
    return { status: "available", metadata: parseDeploymentMetadata(response.body) };
  } catch (error) {
    if (error instanceof GatewayClientError) {
      if (error.kind === "http-error" && error.statusCode === 404) return { status: "not-configured" };
      if (error.kind === "aborted") throw error;
      return { status: "error", message: error.message };
    }
    if (error instanceof DeploymentMetadataError) return { status: "error", message: error.message };
    return { status: "error", message: "Deployment metadata could not be read." };
  }
}
