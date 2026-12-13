import type { ReactNode } from "react";
import { cn } from "../../lib/cn";

export type Tone = "ok" | "warn" | "crit" | "info" | "cyan" | "neutral";

export const toneText: Record<Tone, string> = {
  ok: "text-ok",
  warn: "text-warn",
  crit: "text-red-400",
  info: "text-blue-300",
  cyan: "text-cyan-300",
  neutral: "text-fg-2",
};
const toneBg: Record<Tone, string> = {
  ok: "bg-ok",
  warn: "bg-warn",
  crit: "bg-red-400",
  info: "bg-blue-400",
  cyan: "bg-cyan-300",
  neutral: "bg-fg-3",
};
const toneChip: Record<Tone, string> = {
  ok: "border-ok/30 bg-ok/10 text-ok",
  warn: "border-warn/30 bg-warn/10 text-warn",
  crit: "border-red-400/35 bg-red-400/10 text-red-400",
  info: "border-blue-400/30 bg-blue-500/10 text-blue-300",
  cyan: "border-cyan-500/30 bg-cyan-500/10 text-cyan-300",
  neutral: "border-line bg-panel-2/60 text-fg-2",
};

export function Dot({ tone, live }: { tone: Tone; live?: boolean }) {
  return (
    <span
      aria-hidden
      className={cn("inline-block size-2 shrink-0 rounded-full", toneBg[tone], live && tone === "ok" && "status-dot-live")}
    />
  );
}

export function Chip({ tone = "neutral", dot, children, className, title }: {
  tone?: Tone; dot?: boolean; children: ReactNode; className?: string; title?: string;
}) {
  return (
    <span
      title={title}
      className={cn("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium leading-5", toneChip[tone], className)}
    >
      {dot && <Dot tone={tone} />}
      {children}
    </span>
  );
}

export type Provenance = "gateway" | "derived" | "session" | "operator" | "reference";

const provenanceCopy: Record<Provenance, { label: string; title: string; tone: Tone }> = {
  gateway: { label: "Gateway metric", title: "Read from the gateway's Prometheus endpoint on the latest scrape.", tone: "info" },
  derived: { label: "Derived", title: "Calculated in the browser from gateway metrics.", tone: "cyan" },
  session: { label: "Session-collected", title: "Samples collected by this browser tab since it opened. Not stored by the gateway and cleared on reload.", tone: "cyan" },
  operator: { label: "Operator-supplied", title: "Read from a deployment metadata file. Not read from the gateway and not live.", tone: "warn" },
  reference: { label: "Reference", title: "Static description of implemented gateway behaviour. Not a live reading.", tone: "neutral" },
};

export function ProvenanceTag({ kind }: { kind: Provenance }) {
  const copy = provenanceCopy[kind];
  return <Chip tone={copy.tone} title={copy.title}>{copy.label}</Chip>;
}

export function Panel({
  title, description, provenance, action, children, className, bodyClassName, flush,
}: {
  title?: ReactNode; description?: ReactNode; provenance?: Provenance | Provenance[];
  action?: ReactNode; children: ReactNode; className?: string; bodyClassName?: string; flush?: boolean;
}) {
  const tags = provenance === undefined ? [] : Array.isArray(provenance) ? provenance : [provenance];
  return (
    <section className={cn("panel flex min-w-0 flex-col", className)}>
      {(title || action) && (
        <header className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-5 pt-4 max-sm:px-3.5">
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold tracking-[-0.005em] text-fg-1">{title}</h2>
            {description && <p className="mt-0.5 max-w-[62ch] text-[13px] leading-snug text-fg-3">{description}</p>}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {tags.map((tag) => <ProvenanceTag key={tag} kind={tag} />)}
            {action}
          </div>
        </header>
      )}
      <div className={cn("flex-1", flush ? "" : "panel-pad", Boolean(title) && !flush && "pt-3.5", bodyClassName)}>{children}</div>
    </section>
  );
}

export function Notice({ tone = "neutral", icon, title, children, action, className }: {
  tone?: Tone; icon?: ReactNode; title: string; children?: ReactNode; action?: ReactNode; className?: string;
}) {
  const border: Record<Tone, string> = {
    ok: "border-ok/30", warn: "border-warn/35", crit: "border-red-400/40", info: "border-blue-400/35", cyan: "border-cyan-500/30", neutral: "border-line",
  };
  return (
    <div role="status" className={cn("flex flex-wrap items-start gap-3 rounded-lg border bg-panel-1/80 px-4 py-3", border[tone], className)}>
      {icon && <span className={cn("mt-0.5 shrink-0", toneText[tone])}>{icon}</span>}
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium text-fg-1">{title}</p>
        {children && <div className="mt-0.5 text-[13px] leading-relaxed text-fg-2">{children}</div>}
      </div>
      {action}
    </div>
  );
}

export function EmptyState({ icon, title, children, className }: {
  icon?: ReactNode; title: string; children?: ReactNode; className?: string;
}) {
  return (
    <div className={cn("flex min-h-40 flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-line px-6 py-8 text-center", className)}>
      {icon && <span className="text-fg-3">{icon}</span>}
      <p className="text-sm font-medium text-fg-1">{title}</p>
      {children && <p className="max-w-[52ch] text-[13px] leading-relaxed text-fg-3">{children}</p>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden className={cn("skeleton", className)} />;
}

export function PageHeader({ title, description, children }: { title: string; description: ReactNode; children?: ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
      <div className="min-w-0">
        <h1 className="text-[26px] font-semibold leading-tight tracking-[-0.02em] text-fg-1 max-sm:text-[22px]">{title}</h1>
        <p className="mt-1 max-w-[70ch] text-[14px] leading-relaxed text-fg-2">{description}</p>
      </div>
      {children}
    </div>
  );
}

export function KeyValue({ label, value, mono = true, hint }: { label: string; value: ReactNode; mono?: boolean; hint?: string }) {
  return (
    <div className="flex items-baseline justify-between gap-4 border-b border-line-soft py-2 last:border-b-0">
      <dt className="text-[13px] text-fg-3" title={hint}>{label}</dt>
      <dd className={cn("min-w-0 break-words text-right text-[13px] text-fg-1", mono && "mono")}>{value}</dd>
    </div>
  );
}
