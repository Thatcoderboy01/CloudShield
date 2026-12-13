import type { ReactNode } from "react";
import { cn } from "../../lib/cn";
import { fmtInt } from "../../lib/format";
import { AnimatedNumber } from "../viz/AnimatedNumber";

export function Counter({ label, value, unit, hint }: { label: string; value: number | undefined; unit?: string; hint?: string }) {
  const hot = value !== undefined && value > 0;
  return (
    <div className="min-w-0 rounded-lg border border-line-soft bg-ink-950/35 px-3.5 py-3" title={hint}>
      <p className="text-[12.5px] text-fg-3">{label}</p>
      <p className="mt-0.5 flex items-baseline gap-1.5">
        <AnimatedNumber value={value} format={fmtInt} className={cn("mono text-[24px] font-semibold leading-tight", value === undefined ? "text-fg-3" : hot ? "text-red-400" : "text-fg-1")} />
        {unit && value !== undefined && <span className="text-[12px] text-fg-3">{unit}</span>}
      </p>
    </div>
  );
}

export function Capability({ children, muted }: { children: ReactNode; muted?: boolean }) {
  return (
    <li className={cn("flex gap-2.5 text-[13.5px] leading-snug", muted ? "text-fg-3" : "text-fg-2")}>
      <span aria-hidden className={cn("mt-[7px] size-1.5 shrink-0 rounded-full", muted ? "bg-line" : "bg-blue-400")} />
      <span className="min-w-0">{children}</span>
    </li>
  );
}

export function Segmented<T extends string>({ value, options, onChange, label }: {
  value: T; options: readonly { value: T; label: string }[]; onChange: (value: T) => void; label: string;
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex rounded-lg border border-line bg-ink-950/50 p-0.5">
      {options.map((option) => (
        <button key={option.value} type="button" role="radio" aria-checked={value === option.value} onClick={() => onChange(option.value)}
          className={cn("h-8 rounded-md px-3 text-[13px] font-medium transition-colors", value === option.value ? "bg-blue-500/25 text-fg-1" : "text-fg-3 hover:text-fg-1")}>
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function Toggle({ checked, onChange, label }: { checked: boolean; onChange: (value: boolean) => void; label: string }) {
  return (
    <button type="button" role="switch" aria-checked={checked} aria-label={label} onClick={() => onChange(!checked)}
      className={cn("relative h-6 w-11 shrink-0 rounded-full border transition-colors", checked ? "border-blue-400 bg-blue-500" : "border-line bg-ink-950/60")}>
      <span className={cn("absolute top-0.5 size-4.5 rounded-full bg-fg-1 transition-all", checked ? "left-[22px]" : "left-0.5")} style={{ width: 18, height: 18 }} />
    </button>
  );
}

export function SettingRow({ title, description, children }: { title: string; description?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2.5 border-b border-line-soft py-3.5 last:border-b-0">
      <div className="min-w-0 max-w-[52ch] max-sm:w-full"><p className="text-[14px] font-medium text-fg-1">{title}</p>{description && <p className="mt-0.5 text-[13px] leading-snug text-fg-3">{description}</p>}</div>
      <div className="min-w-0 max-w-full">{children}</div>
    </div>
  );
}

export function MethodBadge({ method }: { method: string }) {
  return <span className="mono inline-block min-w-[3.4rem] rounded-md border border-blue-400/30 bg-blue-500/10 px-2 py-0.5 text-center text-[12px] font-medium text-blue-300">{method}</span>;
}
