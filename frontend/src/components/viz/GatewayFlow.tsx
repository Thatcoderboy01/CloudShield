import { Server, MonitorSmartphone } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "../../lib/cn";
import { LogoMark } from "../layout/Logo";
import { Chip } from "../ui/Primitives";
import type { Tone } from "../ui/Primitives";

export type LaneState = "active" | "unknown" | "down";

function Lane({ state, vertical, caption }: { state: LaneState; vertical: boolean; caption: string }) {
  const dir = vertical ? "lane-v" : "lane-h";
  const run = state === "active";
  const klass = state === "down" ? "is-down" : state === "unknown" ? "is-unknown" : "is-ok";
  return (
    <div className={cn("relative flex items-center justify-center", vertical ? "min-h-[84px] flex-col py-1" : "min-w-[96px] flex-col px-2")}>
      <p className="mono mb-2 max-w-full text-center text-[11px] leading-tight text-fg-3">{caption}</p>
      <div className={cn("flex w-full gap-3", vertical ? "min-h-[44px] flex-1 flex-row justify-center" : "flex-col")}>
        <div className={cn("lane", dir, klass, run && "run-fwd")}>
          {run && [0, 1.3].map((delay) => <span key={delay} className="pkt" style={{ animationDelay: `${delay}s` }} />)}
        </div>
        <div className={cn("lane", dir, state === "active" ? "is-return" : klass, run && "run-rev")}>
          {run && <span className="pkt rev" style={{ animationDelay: "0.65s" }} />}
        </div>
      </div>
    </div>
  );
}

function Node({ icon, title, sub, children, featured }: {
  icon: ReactNode; title: string; sub: string; children?: ReactNode; featured?: boolean;
}) {
  return (
    <div className={cn(
      "relative min-w-0 rounded-xl border p-4",
      featured ? "border-blue-400/60 bg-gradient-to-b from-blue-500/16 to-panel-2/70 shadow-[0_0_44px_-14px_rgba(38,139,255,0.65)]" : "border-line bg-panel-1/85",
    )}>
      <div className="flex items-center gap-3">
        <span className={cn("grid size-10 shrink-0 place-items-center rounded-lg border", featured ? "border-blue-400/40 bg-ink-950/50" : "border-line bg-ink-950/40 text-cyan-300")}>{icon}</span>
        <div className="min-w-0">
          <p className="text-[15px] font-semibold leading-tight text-fg-1">{title}</p>
          <p className="mt-0.5 break-words text-[12.5px] leading-snug text-fg-3">{sub}</p>
        </div>
      </div>
      {children && <div className="mt-3 space-y-1.5 border-t border-line-soft pt-3">{children}</div>}
    </div>
  );
}

function Row({ k, v, tone, wrap }: { k: string; v: ReactNode; tone?: string; wrap?: boolean }) {
  return (
    <div className="flex items-baseline justify-between gap-3 text-[12.5px]">
      <span className="text-fg-3">{k}</span>
      <span className={cn("mono min-w-0 text-right", wrap ? "break-words" : "whitespace-nowrap", tone ?? "text-fg-1")}>{v}</span>
    </div>
  );
}

export interface GatewayFlowProps {
  gatewayState: "up" | "down" | "unknown" | "checking";
  backendLane: LaneState;
  gatewayChip: { tone: Tone; label: string };
  healthLine: string;
  acceptedConnections: string;
  activeClients: string;
  backendSockets: string;
  backendEvidence: string;
  backendAddress: string;
  backendTone: string;
  listener?: string;
}

/** Original architecture visualization: Client -> CloudShield -> configured backend. */
export function GatewayFlow(props: GatewayFlowProps) {
  const clientLane: LaneState = props.gatewayState === "up" ? "active" : props.gatewayState === "down" ? "down" : "unknown";
  const backendLane: LaneState = props.gatewayState === "up" ? props.backendLane : props.gatewayState === "down" ? "down" : "unknown";

  const nodes = (vertical: boolean) => (
    <div className={cn("grid items-stretch", vertical ? "grid-cols-1" : "grid-cols-[minmax(0,1fr)_auto_minmax(0,1.15fr)_auto_minmax(0,1fr)]")}>
      <Node icon={<MonitorSmartphone size={20} strokeWidth={1.7} />} title="Client" sub="HTTP/1.0 and 1.1, plain TCP">
        <Row k="Accepted connections" v={props.acceptedConnections} />
        <Row k="Requests per connection" v="1" />
      </Node>
      <Lane state={clientLane} vertical={vertical} caption="request / response" />
      <Node featured icon={<LogoMark size={26} />} title="CloudShield Gateway" sub="epoll · single-threaded · IPv4">
        <div className="pb-0.5"><Chip tone={props.gatewayChip.tone} dot>{props.gatewayChip.label}</Chip></div>
        <Row k="GET /health" v={props.healthLine} />
        <Row k="Active clients" v={props.activeClients} />
        <Row k="Local routes" v="/ · /health" />
        {props.listener && <Row k="Listener" v={props.listener} />}
      </Node>
      <Lane state={backendLane} vertical={vertical} caption="/api/* reverse proxy" />
      <Node icon={<Server size={20} strokeWidth={1.7} />} title="Configured backend" sub={props.backendAddress}>
        <Row k="Backend sockets" v={props.backendSockets} />
        <Row k="Evidence" v={props.backendEvidence} tone={props.backendTone} wrap />
      </Node>
    </div>
  );

  return (
    <figure className="m-0" aria-label="Architecture: client to CloudShield gateway to configured backend">
      <div className="hidden min-[1180px]:block">{nodes(false)}</div>
      <div className="min-[1180px]:hidden">{nodes(true)}</div>
      <figcaption className="mt-3 text-[12.5px] text-fg-3">
        Architecture view. Lane animation indicates a reachable path, not packet capture or traffic volume.
      </figcaption>
    </figure>
  );
}
