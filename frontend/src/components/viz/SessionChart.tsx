import { Area, CartesianGrid, ComposedChart, Line, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { usePreferences } from "../../hooks/Preferences";
import { fmtClock } from "../../lib/format";
import type { SessionSample } from "../../services/gateway/sessionSeries";

export interface ChartSeries {
  key: keyof SessionSample;
  label: string;
  color: string;
  /** Filled area under the line. */
  area?: boolean;
}

interface TooltipEntry { dataKey?: string | number; value?: number | string; color?: string; name?: string }

export function SessionChart({ samples, series, format, height = 260, id }: {
  samples: readonly SessionSample[]; series: readonly ChartSeries[]; format: (value: number) => string; height?: number | "fill"; id: string;
}) {
  const { preferences, reducedMotion } = usePreferences();
  const animate = preferences.chartAnimation && !reducedMotion;
  const data = samples as SessionSample[];

  return (
    <div className={height === "fill" ? "relative h-full min-h-[260px] w-full" : "w-full"} style={height === "fill" ? undefined : { height }} role="img" aria-label={`${series.map((s) => s.label).join(", ")} over this session`}>
      <div className={height === "fill" ? "absolute inset-0" : "h-full w-full"}>
      <ResponsiveContainer width="100%" height="100%">
        <ComposedChart data={data} margin={{ top: 8, right: 26, bottom: 0, left: 0 }}>
          <defs>
            {series.filter((s) => s.area).map((s) => (
              <linearGradient key={s.key} id={`${id}-${s.key}`} x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={s.color} stopOpacity={0.38} />
                <stop offset="100%" stopColor={s.color} stopOpacity={0} />
              </linearGradient>
            ))}
          </defs>
          <CartesianGrid stroke="#1c3557" strokeOpacity={0.45} vertical={false} />
          <XAxis dataKey="at" type="number" scale="time" domain={["dataMin", "dataMax"]} tickFormatter={(v: number) => fmtClock(v)}
            tickLine={false} axisLine={{ stroke: "#1c3557" }} minTickGap={56} />
          <YAxis tickFormatter={(v: number) => format(v)} tickLine={false} axisLine={false} width={52} />
          <Tooltip
            cursor={{ stroke: "#38a3ff", strokeOpacity: 0.5, strokeDasharray: "3 3" }}
            content={({ active, payload, label }) => {
              if (!active || !payload?.length) return null;
              return (
                <div className="rounded-lg border border-line bg-ink-900/95 px-3 py-2 shadow-xl backdrop-blur">
                  <p className="mono mb-1 text-[12px] text-fg-3">{fmtClock(label as number)}</p>
                  {(payload as unknown as TooltipEntry[]).map((entry) => (
                    <p key={String(entry.dataKey)} className="flex items-center gap-2 text-[12.5px]">
                      <span className="size-2 rounded-full" style={{ background: entry.color }} />
                      <span className="text-fg-2">{entry.name}</span>
                      <span className="mono ml-auto pl-4 text-fg-1">{typeof entry.value === "number" ? format(entry.value) : "—"}</span>
                    </p>
                  ))}
                </div>
              );
            }}
          />
          {series.map((s) =>
            s.area ? (
              <Area key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={2}
                fill={`url(#${id}-${s.key})`} connectNulls={false} dot={false} activeDot={{ r: 4, strokeWidth: 0 }}
                isAnimationActive={animate} animationDuration={800} animationEasing="ease-out" />
            ) : (
              <Line key={s.key} type="monotone" dataKey={s.key} name={s.label} stroke={s.color} strokeWidth={1.75}
                connectNulls={false} dot={false} activeDot={{ r: 4, strokeWidth: 0 }}
                isAnimationActive={animate} animationDuration={800} animationEasing="ease-out" />
            ),
          )}
        </ComposedChart>
      </ResponsiveContainer>
      </div>
    </div>
  );
}

export function ChartLegend({ series }: { series: readonly ChartSeries[] }) {
  return (
    <ul className="flex flex-wrap gap-x-5 gap-y-1.5">
      {series.map((s) => (
        <li key={s.key} className="flex items-center gap-2 text-[12.5px] text-fg-2">
          <span className="h-0.5 w-4 rounded-full" style={{ background: s.color }} />{s.label}
        </li>
      ))}
    </ul>
  );
}
