import { createContext, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";

export interface Preferences {
  motion: "system" | "reduced" | "full";
  density: "comfortable" | "compact";
  ambientGrid: boolean;
  chartAnimation: boolean;
}

const STORAGE_KEY = "cloudshield.preferences.v1";
const defaults: Preferences = {
  motion: "system",
  density: "comfortable",
  ambientGrid: true,
  chartAnimation: true,
};

interface PreferencesContextValue {
  preferences: Preferences;
  /** True when animation should be suppressed (explicit or via OS setting). */
  reducedMotion: boolean;
  update: (changes: Partial<Preferences>) => void;
}

const PreferencesContext = createContext<PreferencesContextValue | null>(null);

function read(): Preferences {
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY);
    if (!raw) return defaults;
    const parsed = JSON.parse(raw) as Partial<Preferences>;
    return {
      motion: parsed.motion === "reduced" || parsed.motion === "full" ? parsed.motion : "system",
      density: parsed.density === "compact" ? "compact" : "comfortable",
      ambientGrid: parsed.ambientGrid !== false,
      chartAnimation: parsed.chartAnimation !== false,
    };
  } catch {
    return defaults;
  }
}

function systemPrefersReduced(): boolean {
  return typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [preferences, setPreferences] = useState<Preferences>(read);
  const [systemReduced, setSystemReduced] = useState(systemPrefersReduced);

  useEffect(() => {
    const query = window.matchMedia("(prefers-reduced-motion: reduce)");
    const onChange = () => setSystemReduced(query.matches);
    query.addEventListener("change", onChange);
    return () => query.removeEventListener("change", onChange);
  }, []);

  const reducedMotion =
    preferences.motion === "reduced" || (preferences.motion === "system" && systemReduced);

  useEffect(() => {
    document.documentElement.dataset.motion = reducedMotion ? "reduced" : "full";
    document.documentElement.dataset.density = preferences.density;
  }, [reducedMotion, preferences.density]);

  const value = useMemo<PreferencesContextValue>(
    () => ({
      preferences,
      reducedMotion,
      update: (changes) =>
        setPreferences((current) => {
          const next = { ...current, ...changes };
          try {
            window.localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
          } catch {
            /* preferences still apply for this session */
          }
          return next;
        }),
    }),
    [preferences, reducedMotion],
  );

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences() {
  const context = useContext(PreferencesContext);
  if (!context) throw new Error("usePreferences must be used within PreferencesProvider.");
  return context;
}
