export const NA = "—";

const intFormat = new Intl.NumberFormat("en-US", { maximumFractionDigits: 0 });

export function fmtInt(value: number | undefined): string {
  return value === undefined || !Number.isFinite(value) ? NA : intFormat.format(Math.round(value));
}

export function fmtCompact(value: number | undefined): string {
  if (value === undefined || !Number.isFinite(value)) return NA;
  const abs = Math.abs(value);
  if (abs < 10_000) return intFormat.format(Math.round(value));
  if (abs < 1e6) return `${(value / 1e3).toFixed(abs < 1e5 ? 1 : 0)}k`;
  if (abs < 1e9) return `${(value / 1e6).toFixed(abs < 1e7 ? 2 : 1)}M`;
  return `${(value / 1e9).toFixed(2)}B`;
}

export function fmtRate(value: number | undefined): string {
  if (value === undefined || !Number.isFinite(value)) return NA;
  if (value === 0) return "0";
  if (value < 10) return value.toFixed(2);
  if (value < 100) return value.toFixed(1);
  return intFormat.format(Math.round(value));
}

export function fmtMs(ms: number | undefined): string {
  if (ms === undefined || !Number.isFinite(ms)) return NA;
  if (ms === 0) return "0 ms";
  if (ms < 1) return `${ms.toFixed(2)} ms`;
  if (ms < 100) return `${ms.toFixed(1)} ms`;
  if (ms < 1000) return `${Math.round(ms)} ms`;
  return `${(ms / 1000).toFixed(2)} s`;
}

/** Split into value and unit so the unit can be styled separately. */
export function splitMs(ms: number | undefined): { value: string; unit: string } {
  const text = fmtMs(ms);
  if (text === NA) return { value: NA, unit: "" };
  const [value, unit] = text.split(" ");
  return { value, unit };
}

export function fmtBytes(bytes: number | undefined): string {
  if (bytes === undefined || !Number.isFinite(bytes)) return NA;
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KiB", "MiB", "GiB"];
  let value = bytes / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value < 10 ? value.toFixed(2) : value < 100 ? value.toFixed(1) : Math.round(value)} ${units[unit]}`;
}

export function fmtPercent(fraction: number | undefined, digits = 1): string {
  if (fraction === undefined || !Number.isFinite(fraction)) return NA;
  const pct = fraction * 100;
  if (pct > 0 && pct < 0.01) return "<0.01%";
  return `${pct.toFixed(pct >= 100 ? 0 : digits)}%`;
}

export function fmtClock(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return NA;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return NA;
  return date.toLocaleTimeString("en-GB", { hour12: false });
}

export function fmtDurationMs(ms: number | undefined): string {
  if (ms === undefined || !Number.isFinite(ms)) return NA;
  if (ms < 1000) return `${ms} ms`;
  const seconds = ms / 1000;
  if (seconds < 120) return `${Number.isInteger(seconds) ? seconds : seconds.toFixed(1)} s`;
  const minutes = seconds / 60;
  return `${Number.isInteger(minutes) ? minutes : minutes.toFixed(1)} min`;
}

export function fmtSeconds(seconds: number | undefined): string {
  if (seconds === undefined || !Number.isFinite(seconds)) return NA;
  return fmtMs(seconds * 1000);
}
