import { motion } from "framer-motion";
import { fmtInt, fmtPercent } from "../../lib/format";

export interface Segment { key: string; label: string; value: number; color: string; note?: string }

export function DistributionBar({ segments, emptyLabel }: { segments: readonly Segment[]; emptyLabel: string }) {
  const total = segments.reduce((sum, s) => sum + s.value, 0);
  if (total <= 0) return <p className="text-[13px] text-fg-3">{emptyLabel}</p>;
  return (
    <div>
      <div className="flex h-2.5 w-full gap-[2px] overflow-hidden rounded-full bg-ink-950/60" role="img"
        aria-label={segments.map((s) => `${s.label} ${fmtPercent(s.value / total)}`).join(", ")}>
        {segments.filter((s) => s.value > 0).map((s) => (
          <motion.div key={s.key} className="h-full first:rounded-l-full last:rounded-r-full" style={{ background: s.color }}
            initial={{ width: 0 }} animate={{ width: `${(s.value / total) * 100}%` }} transition={{ duration: 0.8, ease: [0.22, 1, 0.36, 1] }} />
        ))}
      </div>
      <ul className="mt-3.5 divide-y divide-line-soft">
        {segments.map((s) => (
          <li key={s.key} className="flex items-center gap-3 py-1.5 text-[13px]">
            <span className="size-2.5 shrink-0 rounded-[3px]" style={{ background: s.color }} />
            <span className="min-w-0 flex-1 truncate text-fg-2" title={s.note}>{s.label}</span>
            <span className="mono text-fg-1">{fmtInt(s.value)}</span>
            <span className="mono w-14 text-right text-fg-3">{fmtPercent(s.value / total)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function Meter({ value, max, tone = "#38a3ff" }: { value: number; max: number; tone?: string }) {
  const fraction = max > 0 ? Math.min(1, value / max) : 0;
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-ink-950/70" role="meter" aria-valuenow={value} aria-valuemin={0} aria-valuemax={max}>
      <motion.div className="h-full rounded-full" style={{ background: tone }} initial={{ width: 0 }}
        animate={{ width: `${fraction * 100}%` }} transition={{ duration: 0.7, ease: [0.22, 1, 0.36, 1] }} />
    </div>
  );
}
