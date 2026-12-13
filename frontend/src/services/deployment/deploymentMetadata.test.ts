import { describe, expect, it } from "vitest";
import { DeploymentMetadataError, parseDeploymentMetadata, validateDeploymentMetadata } from "./deploymentMetadata";

describe("deployment metadata validation", () => {
  it("copies only allowlisted fields and drops anything that could be a credential", () => {
    const result = validateDeploymentMetadata({
      environment: "staging",
      apiKey: "super-secret-super-secret-super-secret",
      authentication: { mode: "jwt", jwtSecret: "hunter2", jwt: { issuer: "idp", secret: "x", signingKeyCount: 2 } },
      listener: { address: "0.0.0.0", port: 8080, token: "abc" },
    });
    expect(JSON.stringify(result)).not.toMatch(/secret|hunter2|token|apiKey|abc/i);
    expect(result.authentication?.jwt).toEqual({ issuer: "idp", signingKeyCount: 2 });
    expect(result.listener).toEqual({ address: "0.0.0.0", port: 8080 });
  });

  it("rejects wrong types, out-of-range values and unsafe paths", () => {
    expect(() => validateDeploymentMetadata({ listener: { port: 70000 } })).toThrow(DeploymentMetadataError);
    expect(() => validateDeploymentMetadata({ authentication: { mode: "oauth" } })).toThrow(/one of/);
    expect(() => validateDeploymentMetadata({ metricsPath: "//evil" })).toThrow(DeploymentMetadataError);
    expect(() => validateDeploymentMetadata({ environment: "bad\u0007text" })).toThrow(DeploymentMetadataError);
    expect(() => validateDeploymentMetadata([])).toThrow(DeploymentMetadataError);
  });

  it("distinguishes a disabled metrics path (null) from an unsupplied one", () => {
    expect(validateDeploymentMetadata({ metricsPath: null }).metricsPath).toBeNull();
    expect(validateDeploymentMetadata({}).metricsPath).toBeUndefined();
  });

  it("rejects invalid JSON and oversized bodies", () => {
    expect(() => parseDeploymentMetadata("{nope")).toThrow(/not valid JSON/);
    expect(() => parseDeploymentMetadata(JSON.stringify({ environment: "x".repeat(70_000) }))).toThrow(/64 KiB/);
  });

  it("validates benchmark records but requires a label and tool", () => {
    expect(validateDeploymentMetadata({ benchmarks: [{ label: "run", tool: "benchmark_http.py", requestsPerSecond: 900 }] }).benchmarks).toHaveLength(1);
    expect(() => validateDeploymentMetadata({ benchmarks: [{ requestsPerSecond: 1 }] })).toThrow(DeploymentMetadataError);
  });
});
