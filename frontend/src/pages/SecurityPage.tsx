import { motion } from "framer-motion";
import { Gauge, KeyRound, ShieldAlert, Users } from "lucide-react";
import { Capability, Counter } from "../components/ui/Controls";
import { DataNotice } from "../components/ui/DataNotice";
import { Chip, KeyValue, Notice, PageHeader, Panel } from "../components/ui/Primitives";
import { useGateway } from "../hooks/GatewayIntegration";
import { usePreferences } from "../hooks/Preferences";
import { cn } from "../lib/cn";
import { fmtBytes, fmtDurationMs, fmtInt, NA } from "../lib/format";

const MODES = [
  { id: "off", label: "Off" },
  { id: "api-key", label: "API key" },
  { id: "jwt", label: "JWT" },
  { id: "either", label: "API key or JWT" },
] as const;

const PRECEDENCE = [
  "Method-specific role rule. Longest path prefix wins; at equal length a method rule beats a path rule.",
  "Path role rule.",
  "Most specific public or protected prefix. Longer prefix wins; protected wins at equal length.",
  "Defaults: /api/ is protected and /health is public.",
];

const STAGES = [
  { name: "Accept", rule: "IPv4 allow or block list on the peer address", status: "Connection closed", key: "blockedIpRequests", unit: "blocked" },
  { name: "Parse", rule: "Strict HTTP/1.x parsing, size limits, no chunked bodies", status: "400 · 413 · 431", key: null, unit: "" },
  { name: "Rate limit", rule: "Token bucket per peer IP", status: "429 + Retry-After", key: "rateLimitRejections", unit: "rejected" },
  { name: "Authenticate", rule: "API key or HS256 JWT", status: "401", key: "authenticationFailures", unit: "failed" },
  { name: "Authorize", rule: "Path and method role rules", status: "403", key: "authorizationFailures", unit: "forbidden" },
  { name: "Route", rule: "Metrics, /api/ proxy, or local router", status: "Upstream or 404 / 405", key: null, unit: "" },
] as const;

const stagger = { show: { transition: { staggerChildren: 0.06 } } };
const reveal = { hidden: { opacity: 0, y: 10 }, show: { opacity: 1, y: 0, transition: { duration: 0.45, ease: [0.22, 1, 0.36, 1] as const } } };

export default function SecurityPage() {
  const { metrics: m, deployment } = useGateway();
  const { reducedMotion } = usePreferences();
  const meta = deployment.status === "available" ? deployment.metadata : null;
  const auth = meta?.authentication;
  const jwt = auth?.jwt;
  const motionProps = reducedMotion ? { initial: false as const } : { initial: "hidden" as const, animate: "show" as const };

  return (
    <motion.div variants={stagger} {...motionProps} className="space-y-5">
      <motion.div variants={reveal}>
        <PageHeader title="Security Operations" description="What the gateway enforces and the rejection counters it records. Counters are cumulative since process start. The gateway keeps no per-event history, source addresses or attack details, so none are shown." />
        <DataNotice />
      </motion.div>

      <motion.div variants={reveal}>
        <Panel title="Enforcement order" provenance={["reference", "gateway"]} description="The order the gateway applies each control to a request, with the counter it increments when that stage rejects.">
          <ol className="relative grid gap-3 sm:grid-cols-2 lg:grid-cols-6">
            {STAGES.map((stage, index) => {
              const value = stage.key && m ? (m[stage.key] as number | undefined) : undefined;
              const hot = value !== undefined && value > 0;
              return (
                <li key={stage.name} className={cn("flex flex-col rounded-lg border bg-ink-950/35 p-3.5", hot ? "border-red-400/40" : "border-line-soft")}>
                  <p className="flex items-center gap-2 text-[14px] font-medium"><span className="mono grid size-5 place-items-center rounded bg-panel-3 text-[11px] text-fg-2">{index + 1}</span>{stage.name}</p>
                  <p className="mt-2 flex-1 text-[12.5px] leading-snug text-fg-3">{stage.rule}</p>
                  <p className="mono mt-3 text-[12px] text-cyan-300">{stage.status}</p>
                  <p className={cn("mono mt-1", stage.key === null ? "font-sans text-[12.5px] text-fg-3" : cn("text-[18px] font-semibold", hot ? "text-red-400" : "text-fg-1"))}>
                    {stage.key === null ? "No dedicated counter" : <>{fmtInt(value)} <span className="text-[12px] font-normal text-fg-3">{value !== undefined ? stage.unit : ""}</span></>}
                  </p>
                </li>
              );
            })}
          </ol>
        </Panel>
      </motion.div>

      <motion.div variants={reveal} className="grid gap-5 xl:grid-cols-2">
        <Panel title={<span className="flex items-center gap-2"><KeyRound size={17} className="text-blue-300" />Authentication</span>} provenance={["reference", "gateway"]}>
          <div className="mb-4 flex flex-wrap items-center gap-2" aria-label="Authentication modes">
            {MODES.map((mode) => (
              <Chip key={mode.id} tone={auth?.mode === mode.id ? "ok" : "neutral"} dot={auth?.mode === mode.id}>{mode.label}</Chip>
            ))}
          </div>
          <p className="mb-4 text-[13px] text-fg-3">{auth?.mode ? <>Active mode <span className="mono text-fg-1">{auth.mode}</span> from operator-supplied deployment metadata.</> : "Active mode is not supplied. The gateway does not report it, so none is highlighted."}</p>
          <ul className="space-y-2.5">
            <Capability>API keys are 32–4096 characters, hashed with SHA-256 and compared in constant time. Sent in <span className="mono text-fg-1">X-API-Key</span>.</Capability>
            <Capability>JWT verification accepts HS256 only, requires numeric <span className="mono text-fg-1">exp</span> and <span className="mono text-fg-1">iat</span>, and checks issuer and audience when configured.</Capability>
            <Capability>Duplicate credential headers, and API key plus Bearer together, are rejected.</Capability>
            <Capability muted>The gateway does not issue JWTs or API keys. Credential management is outside this console.</Capability>
          </ul>
          <div className="mt-5 grid grid-cols-2 gap-3">
            <Counter label="Authentication failures" value={m?.authenticationFailures} />
            <Counter label="JWT verification failures" value={m?.jwtVerificationFailures} />
          </div>
        </Panel>

        <Panel title={<span className="flex items-center gap-2"><Users size={17} className="text-blue-300" />Authorization</span>} provenance={["reference", "gateway"]}>
          <div className="mb-4 flex flex-wrap gap-2">{["admin", "developer", "viewer"].map((role) => <Chip key={role} tone="info"><span className="mono">{role}</span></Chip>)}</div>
          <p className="mb-2 text-[13px] text-fg-2">Rule precedence, highest first</p>
          <ol className="space-y-2">
            {PRECEDENCE.map((rule, index) => (
              <li key={rule} className="flex gap-3 text-[13.5px] leading-snug text-fg-2"><span className="mono mt-px grid size-5 shrink-0 place-items-center rounded bg-panel-3 text-[11px]">{index + 1}</span>{rule}</li>
            ))}
          </ol>
          <p className="mt-3 text-[13px] text-fg-3">Any matching role rule overrides a public route. Roles are fixed; there is no user directory.</p>
          {auth?.routeRoles || auth?.routeMethodRoles ? (
            <div className="mt-4"><p className="mb-1.5 text-[12.5px] text-fg-3">Role rules <Chip tone="warn" className="ml-1">Operator-supplied</Chip></p>
              <ul className="mono space-y-1 text-[12.5px] text-fg-1">{[...(auth.routeRoles ?? []), ...(auth.routeMethodRoles ?? [])].map((rule) => <li key={rule}>{rule}</li>)}</ul></div>
          ) : null}
          <div className="mt-5"><Counter label="Authorization failures" value={m?.authorizationFailures} unit="403 decisions" /></div>
        </Panel>

        <Panel title={<span className="flex items-center gap-2"><Gauge size={17} className="text-blue-300" />Traffic protection</span>} provenance={["reference", "gateway", ...(meta ? ["operator" as const] : [])]}>
          <ul className="space-y-2.5">
            <Capability><b className="font-medium text-fg-1">Rate limiting.</b> One token bucket per peer IP, held in memory and reset on restart. Rejections return 429 with Retry-After.</Capability>
            <Capability><b className="font-medium text-fg-1">IP filtering.</b> Exact IPv4 allow or block list in off, allow or block mode. No CIDR, no IPv6. Forwarded-for headers are ignored.</Capability>
            <Capability><b className="font-medium text-fg-1">Resource limits.</b> Request, header and output size limits plus client and backend connection caps, and three timeout classes.</Capability>
          </ul>
          <dl className="mt-4">
            <KeyValue label="Rate limit" value={meta?.rateLimit ? (meta.rateLimit.perSecond === 0 ? "disabled" : `${meta.rateLimit.perSecond ?? NA} / s · burst ${meta.rateLimit.burst ?? NA}`) : "Not supplied"} />
            <KeyValue label="IP filter" value={meta?.ipFilter?.mode ? `${meta.ipFilter.mode}${meta.ipFilter.addressCount !== undefined ? ` · ${meta.ipFilter.addressCount} addresses` : ""}` : "Not supplied"} />
            <KeyValue label="Max request / header" value={meta?.limits ? `${fmtBytes(meta.limits.maxRequestBytes)} / ${fmtBytes(meta.limits.maxHeaderBytes)}` : "Not supplied"} />
            <KeyValue label="Request timeout" value={fmtDurationMs(meta?.timeouts?.requestMs)} />
          </dl>
          <div className="mt-4 grid grid-cols-2 gap-3">
            <Counter label="Rate-limit rejections" value={m?.rateLimitRejections} />
            <Counter label="Blocked-IP requests" value={m?.blockedIpRequests} />
          </div>
        </Panel>

        <Panel title={<span className="flex items-center gap-2"><ShieldAlert size={17} className="text-blue-300" />JWT security</span>} provenance={["reference", "gateway", ...(jwt ? ["operator" as const] : [])]}>
          <ul className="space-y-2.5">
            <Capability><b className="font-medium text-fg-1">HS256 verification.</b> The signature is verified before any claims are parsed. Duplicate JSON keys and oversized tokens are rejected.</Capability>
            <Capability><b className="font-medium text-fg-1">Key rotation.</b> Up to 64 <span className="mono text-fg-1">kid</span>-labelled keys. Rotation is static configuration and needs a restart.</Capability>
            <Capability><b className="font-medium text-fg-1">Revocation.</b> A bounded in-memory <span className="mono text-fg-1">jti</span> store, up to 100,000 entries, lost on restart. There is no revocation endpoint.</Capability>
            <Capability muted>Secrets, keys and token contents are never displayed here, and this console has no controls to issue, rotate or revoke credentials.</Capability>
          </ul>
          <dl className="mt-4">
            <KeyValue label="Signing keys configured" value={jwt?.signingKeyCount !== undefined ? fmtInt(jwt.signingKeyCount) : "Not supplied"} />
            <KeyValue label="Revocation capacity" value={jwt?.revocationCapacity !== undefined ? (jwt.revocationCapacity === 0 ? "disabled" : fmtInt(jwt.revocationCapacity)) : "Not supplied"} />
            <KeyValue label="Issuer / audience" value={jwt ? `${jwt.issuer ?? "unset"} / ${jwt.audience ?? "unset"}` : "Not supplied"} />
            <KeyValue label="Clock skew" value={jwt?.clockSkewSeconds !== undefined ? `${jwt.clockSkewSeconds} s` : "Not supplied"} />
          </dl>
          <div className="mt-4 grid grid-cols-2 gap-3">
            <Counter label="Verification failures" value={m?.jwtVerificationFailures} />
            <Counter label="Revoked-token rejections" value={m?.revokedJwtRejections} />
          </div>
        </Panel>
      </motion.div>

      <motion.div variants={reveal}>
        <Panel title="Timeouts and backend reliability" provenance="gateway" description="Reliability counters that sit beside the security counters.">
          <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
            <Counter label="Client timeouts" value={m?.clientTimeouts} />
            <Counter label="Backend timeouts" value={m?.backendTimeouts} />
            <Counter label="Request timeouts" value={m?.requestTimeouts} />
            <Counter label="Connection failures" value={m?.connectionFailures} />
            <Counter label="Backend connection failures" value={m?.backendConnectionFailures} />
          </div>
        </Panel>
      </motion.div>

      <motion.div variants={reveal}>
        <Notice tone="neutral" title="Not available from the gateway">Individual security events, source IPs, attack classification, geolocation and severity ratings. Structured JSON logs go to stdout or stderr only and have no retrieval API.</Notice>
      </motion.div>
    </motion.div>
  );
}
