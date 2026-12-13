import { ArrowRight } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "../../lib/cn";
import { fmtInt } from "../../lib/format";
import type { GatewayMetricsSnapshot } from "../../services/gateway/gatewayTypes";
import { AnimatedNumber } from "./AnimatedNumber";

interface Gate { key: string; name: string; stage: string; value: number | undefined; unit: string; extra?: ReactNode }

function gates(m: GatewayMetricsSnapshot | null): Gate[] {
  return [
    { key: "ip", name: "IP filter", stage: "On accept", value: m?.blockedIpRequests, unit: "blocked connections" },
    { key: "rate", name: "Rate limit", stage: "Per peer IP", value: m?.rateLimitRejections, unit: "rejected requests" },
    {
      key: "auth", name: "Authentication", stage: "API key / JWT", value: m?.authenticationFailures, unit: "failures",
      extra: m && (m.jwtVerificationFailures !== undefined || m.revokedJwtRejections !== undefined) ? (
        <>
          <span>JWT invalid <b className="mono font-medium text-fg-2">{fmtInt(m.jwtVerificationFailures)}</b></span>
          <span>Revoked <b className="mono font-medium text-fg-2">{fmtInt(m.revokedJwtRejections)}</b></span>
        </>
      ) : undefined,
    },
    { key: "authz", name: "Authorization", stage: "Role-based", value: m?.authorizationFailures, unit: "forbidden decisions" },
    {
      key: "proxy", name: "Proxy to backend", stage: "/api/* forwarding", value: m?.backendConnectionFailures, unit: "backend failures",
      extra: m && m.backendTimeouts !== undefined ? <span>Timeouts <b className="mono font-medium text-fg-2">{fmtInt(m.backendTimeouts)}</b></span> : undefined,
    },
  ];
}

/**
 * The real request lifecycle, in the order the gateway applies it, with the
 * cumulative counter recorded at each stage. Counters are totals since process
 * start - they are not individual events.
 */
export function GatePipeline({ metrics }: { metrics: GatewayMetricsSnapshot | null }) {
  const list = gates(metrics);
  return (
    <ol className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5 lg:gap-0">
      {list.map((gate, index) => {
        const hot = gate.value !== undefined && gate.value > 0;
        return (
          <li key={gate.key} className={cn("relative flex min-w-0 flex-col gap-1 rounded-lg border bg-ink-950/35 p-3.5 lg:rounded-none lg:border-y-0 lg:border-r-0 lg:bg-transparent lg:px-5 lg:py-1 lg:first:border-l-0",
            hot ? "border-red-400/35" : "border-line-soft")}>
            <div className="flex items-center justify-between gap-2">
              <p className="text-[13.5px] font-medium text-fg-1">{gate.name}</p>
              {index < list.length - 1 && <ArrowRight size={14} className="hidden shrink-0 text-line lg:block lg:translate-x-[34px]" aria-hidden />}
            </div>
            <p className="text-[12px] text-fg-3">{gate.stage}</p>
            <div className="mt-1 flex items-baseline gap-2">
              <AnimatedNumber value={gate.value} format={fmtInt} className={cn("mono text-[26px] font-semibold leading-none tracking-[-0.02em]", gate.value === undefined ? "text-fg-3" : hot ? "text-red-400" : "text-fg-1")} />
              <span className="text-[12px] text-fg-3">{gate.unit}</span>
            </div>
            <div className="mt-1 flex min-h-[18px] flex-wrap gap-x-3 text-[12px] text-fg-3">{gate.extra}</div>
          </li>
        );
      })}
    </ol>
  );
}
