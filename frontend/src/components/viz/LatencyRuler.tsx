import { motion } from "framer-motion";
import { useElementWidth } from "../../hooks/useElementWidth";
import { fmtInt, fmtMs } from "../../lib/format";
import type { HistogramSnapshot } from "../../services/gateway/gatewayTypes";
import { EmptyState } from "../ui/Primitives";

export interface RulerMarker { label: string; ms: number | undefined; color: string; lowerBound?: boolean }

const DOMAIN_MIN_MS = 0.5;
const DOMAIN_MAX_MS = 14_000;
const TICKS = [1, 10, 100, 1000, 10000];
const LOG_MIN = Math.log10(DOMAIN_MIN_MS);
const LOG_SPAN = Math.log10(DOMAIN_MAX_MS) - LOG_MIN;

/**
 * Log-scale latency axis showing the gateway's fixed histogram buckets with
 * approximate-quantile markers. Percentiles are bucket-interpolated estimates.
 */
export function LatencyRuler({ histogram, markers, barHeight = 120, idleLabel }: {
  histogram: HistogramSnapshot | undefined; markers: readonly RulerMarker[]; barHeight?: number; idleLabel: string;
}) {
  const [ref, width] = useElementWidth<HTMLDivElement>();
  if (!histogram) {
    return <EmptyState title="Histogram unavailable" className="min-h-32">The metrics endpoint did not return a valid histogram for this series.</EmptyState>;
  }
  if (histogram.count === 0) {
    return <EmptyState title={idleLabel} className="min-h-32">Distribution appears after the gateway records its first completed request.</EmptyState>;
  }

  const padL = 6;
  const padR = 6;
  const plot = Math.max(80, width - padL - padR);
  const x = (ms: number) => padL + ((Math.log10(Math.max(ms, DOMAIN_MIN_MS)) - LOG_MIN) / LOG_SPAN) * plot;

  const bars = histogram.buckets.map((bucket, index) => {
    const previous = index === 0 ? undefined : histogram.buckets[index - 1];
    const lowerMs = previous ? previous.upperBoundSeconds * 1000 : DOMAIN_MIN_MS;
    const upperMs = Number.isFinite(bucket.upperBoundSeconds) ? bucket.upperBoundSeconds * 1000 : DOMAIN_MAX_MS;
    return {
      count: bucket.cumulativeCount - (previous?.cumulativeCount ?? 0),
      lowerMs, upperMs, overflow: !Number.isFinite(bucket.upperBoundSeconds),
    };
  });
  const maxCount = Math.max(1, ...bars.map((b) => b.count));
  const labelBand = 58;
  const axisY = labelBand + barHeight;
  const height = axisY + 26;

  const placed = markers
    .filter((m): m is RulerMarker & { ms: number } => m.ms !== undefined && Number.isFinite(m.ms))
    .map((m) => ({ ...m, px: x(m.ms) }))
    .sort((a, b) => a.px - b.px);
  const levels: number[] = [];
  const lastEnd: number[] = [-999, -999, -999, -999];
  for (const marker of placed) {
    let level = lastEnd.findIndex((end) => marker.px - end > 34);
    if (level === -1) level = levels.length % lastEnd.length;
    lastEnd[level] = marker.px;
    levels.push(level);
  }

  return (
    <div ref={ref} className="w-full">
      {width > 0 && (
        <svg width={width} height={height} role="img" aria-label="Latency distribution on a logarithmic millisecond axis">
          {bars.map((bar, index) => {
            if (bar.count <= 0) return null;
            const left = x(bar.lowerMs) + 1;
            const w = Math.max(2, x(bar.upperMs) - x(bar.lowerMs) - 2);
            const h = Math.max(3, (bar.count / maxCount) * barHeight);
            return (
              <motion.rect key={index} x={left} width={w} rx={2} fill={bar.overflow ? "#ff334f" : "#1677ff"} fillOpacity={bar.overflow ? 0.75 : 0.55}
                initial={{ y: axisY, height: 0 }} animate={{ y: axisY - h, height: h }} transition={{ duration: 0.7, delay: index * 0.025, ease: [0.22, 1, 0.36, 1] }}>
                <title>{`${bar.overflow ? "> 10 s" : `${fmtMs(bar.lowerMs === DOMAIN_MIN_MS ? 0 : bar.lowerMs)} – ${fmtMs(bar.upperMs)}`}: ${fmtInt(bar.count)} requests`}</title>
              </motion.rect>
            );
          })}
          <line x1={padL} x2={padL + plot} y1={axisY} y2={axisY} stroke="#1c3557" />
          {histogram.buckets.filter((b) => Number.isFinite(b.upperBoundSeconds)).map((b) => (
            <line key={b.upperBoundSeconds} x1={x(b.upperBoundSeconds * 1000)} x2={x(b.upperBoundSeconds * 1000)} y1={axisY} y2={axisY + 4} stroke="#2a4a74" />
          ))}
          {TICKS.map((tick) => (
            <g key={tick}>
              <line x1={x(tick)} x2={x(tick)} y1={axisY} y2={axisY + 8} stroke="#4a6286" />
              <text x={x(tick)} y={axisY + 21} textAnchor="middle" className="mono" fontSize={11} fill="#7f94b3">{fmtMs(tick)}</text>
            </g>
          ))}
          {placed.map((marker, index) => (
            <g key={marker.label}>
              <line x1={marker.px} x2={marker.px} y1={12 + levels[index] * 13} y2={axisY} stroke={marker.color} strokeWidth={1.5} strokeDasharray="3 3" />
              <circle cx={marker.px} cy={axisY} r={3.5} fill={marker.color} />
              <text x={Math.min(Math.max(marker.px, 14), width - 14)} y={9 + levels[index] * 13} textAnchor="middle" className="mono" fontSize={11.5} fill={marker.color}>
                {marker.label}
              </text>
            </g>
          ))}
        </svg>
      )}
      <ul className="mt-2 flex flex-wrap gap-x-5 gap-y-1">
        {placed.map((marker) => (
          <li key={marker.label} className="mono flex items-center gap-1.5 text-[12px] text-fg-2">
            <span className="size-2 rounded-full" style={{ background: marker.color }} />
            {marker.label} <span className="text-fg-1">{marker.lowerBound ? "≥ " : ""}{fmtMs(marker.ms)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
