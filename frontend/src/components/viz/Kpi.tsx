import { motion } from "framer-motion";
import type { ReactNode } from "react";
import { cn } from "../../lib/cn";
import { AnimatedNumber } from "./AnimatedNumber";

export function Sparkline({ values, color = "#38a3ff", className }: { values: readonly (number | undefined)[]; color?: string; className?: string }) {
  const points = values.flatMap((v, i) => (v !== undefined && Number.isFinite(v) ? [{ i, v }] : []));
  if (points.length < 2) return <div className={cn("h-7", className)} aria-hidden />;
  const min = Math.min(...points.map((p) => p.v));
  const max = Math.max(...points.map((p) => p.v));
  const span = max - min || 1;
  const last = values.length - 1 || 1;
  const d = points
    .map((p, n) => `${n === 0 ? "M" : "L"}${((p.i / last) * 100).toFixed(2)} ${(26 - ((p.v - min) / span) * 22).toFixed(2)}`)
    .join(" ");
  return (
    <motion.div className={cn("h-7 w-full", className)} aria-hidden initial={{ clipPath: "inset(0 100% 0 0)" }}
      animate={{ clipPath: "inset(0 0% 0 0)" }} transition={{ duration: 0.9, ease: [0.22, 1, 0.36, 1] }}>
      <svg viewBox="0 0 100 28" preserveAspectRatio="none" className="h-full w-full overflow-visible">
        <path d={d} fill="none" stroke={color} strokeWidth={1.5} vectorEffect="non-scaling-stroke" strokeLinejoin="round" strokeLinecap="round" />
      </svg>
    </motion.div>
  );
}

export function Kpi({ label, value, format, unit, sub, spark, sparkColor, danger, tag }: {
  label: string; value: number | undefined; format: (n: number) => string; unit?: string;
  sub?: ReactNode; spark?: readonly (number | undefined)[]; sparkColor?: string;
  /** Highlights in red only when the real value is above zero. */
  danger?: boolean; tag?: ReactNode;
}) {
  const hot = danger && value !== undefined && value > 0;
  return (
    <div className="flex min-w-0 flex-col gap-1 bg-panel-1/95 p-4 max-sm:p-3.5">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[13px] leading-snug text-fg-3">{label}</p>
        {tag}
      </div>
      <div className="flex items-baseline gap-1.5">
        <AnimatedNumber value={value} format={format} className={cn("mono text-[28px] font-semibold leading-tight tracking-[-0.02em] max-sm:text-[24px]", hot ? "text-red-400" : "text-fg-1", value === undefined && "text-fg-3")} />
        {unit && value !== undefined && <span className="text-[12.5px] text-fg-3">{unit}</span>}
      </div>
      <p className="min-h-[18px] break-words text-[12.5px] leading-snug text-fg-3">{sub}</p>
      {spark !== undefined && <Sparkline values={spark} color={sparkColor ?? (hot ? "#ff334f" : "#38a3ff")} className="mt-1" />}
    </div>
  );
}

export function KpiStrip({ children, columns = "md:grid-cols-4 2xl:grid-cols-8" }: { children: ReactNode; columns?: string }) {
  return <div className={cn("panel grid grid-cols-2 gap-px overflow-hidden bg-line-soft p-0", columns)}>{children}</div>;
}
