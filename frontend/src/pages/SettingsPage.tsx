import { RotateCcw, Save } from "lucide-react";
import { useState } from "react";
import { Segmented, SettingRow, Toggle } from "../components/ui/Controls";
import { Notice, PageHeader, Panel } from "../components/ui/Primitives";
import { POLLING_INTERVALS, REQUEST_TIMEOUTS, useGateway } from "../hooks/GatewayIntegration";
import { usePreferences } from "../hooks/Preferences";
import { GatewayClientError } from "../services/gateway/gatewayTypes";

const secondsOptions = <T extends number>(values: readonly T[]) => values.map((v) => ({ value: String(v), label: `${v / 1000} s` }));

export default function SettingsPage() {
  const { settings, updateSettings, storageError } = useGateway();
  const { preferences, update } = usePreferences();
  const [baseUrl, setBaseUrl] = useState(settings.baseUrl);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const dirty = baseUrl.trim() !== settings.baseUrl;

  const applyUrl = () => {
    try {
      updateSettings({ baseUrl: baseUrl.trim() });
      setError(null);
      setSaved(true);
      window.setTimeout(() => setSaved(false), 2500);
    } catch (e) {
      setError(e instanceof GatewayClientError ? e.message : "The gateway URL is not valid.");
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader title="Settings" description="Preferences for this browser only. Nothing here changes the CloudShield gateway's configuration, and no credentials are collected." />
      {storageError && <Notice tone="warn" title="Preferences not persisted">{storageError}</Notice>}

      <Panel title="Connection" description="Where this console looks for the gateway, and how often.">
        <SettingRow title="Gateway or BFF base URL" description={<>A same-origin path such as <span className="mono text-fg-1">/__cloudshield</span> or an absolute http(s) URL without credentials. The default is the read-only development proxy.</>}>
          <div className="flex max-w-full flex-wrap items-center gap-2">
            <input aria-label="Gateway base URL" value={baseUrl} onChange={(e) => { setBaseUrl(e.target.value); setSaved(false); }} spellCheck={false} autoComplete="off"
              className="mono h-9 w-full min-w-0 sm:w-[320px] rounded-lg border border-line bg-ink-950/60 px-3 text-[13px] text-fg-1 outline-none focus:border-blue-400" />
            <button type="button" onClick={applyUrl} disabled={!dirty}
              className="inline-flex h-9 items-center gap-2 rounded-lg bg-blue-500 px-3.5 text-[13px] font-medium text-white transition-colors hover:bg-blue-400 disabled:cursor-not-allowed disabled:opacity-40">
              <Save size={15} />{saved ? "Applied" : "Apply to this browser"}
            </button>
          </div>
          {error && <p role="alert" className="mt-2 max-w-[44ch] text-[13px] text-red-400">{error}</p>}
        </SettingRow>
        <SettingRow title="Refresh automatically" description="Polls only while this tab is visible. Requests never overlap.">
          <Toggle checked={settings.autoRefresh} onChange={(v) => updateSettings({ autoRefresh: v })} label="Refresh automatically" />
        </SettingRow>
        <SettingRow title="Refresh interval">
          <Segmented label="Refresh interval" value={String(settings.pollingIntervalMs)} options={secondsOptions(POLLING_INTERVALS)} onChange={(v) => updateSettings({ pollingIntervalMs: Number(v) })} />
        </SettingRow>
        <SettingRow title="Request timeout" description="Applies to each health, metrics and metadata request.">
          <Segmented label="Request timeout" value={String(settings.requestTimeoutMs)} options={secondsOptions(REQUEST_TIMEOUTS)} onChange={(v) => updateSettings({ requestTimeoutMs: Number(v) })} />
        </SettingRow>
      </Panel>

      <Panel title="Appearance and visualization" description="Applied immediately.">
        <SettingRow title="Motion" description="System follows your operating system's reduced-motion setting.">
          <Segmented label="Motion" value={preferences.motion} options={[{ value: "system", label: "System" }, { value: "full", label: "Full" }, { value: "reduced", label: "Reduced" }]} onChange={(v) => update({ motion: v })} />
        </SettingRow>
        <SettingRow title="Density">
          <Segmented label="Density" value={preferences.density} options={[{ value: "comfortable", label: "Comfortable" }, { value: "compact", label: "Compact" }]} onChange={(v) => update({ density: v })} />
        </SettingRow>
        <SettingRow title="Drifting background grid"><Toggle checked={preferences.ambientGrid} onChange={(v) => update({ ambientGrid: v })} label="Drifting background grid" /></SettingRow>
        <SettingRow title="Animate chart updates"><Toggle checked={preferences.chartAnimation} onChange={(v) => update({ chartAnimation: v })} label="Animate chart updates" /></SettingRow>
      </Panel>

      <Panel title="Credentials">
        <p className="max-w-[72ch] text-[13.5px] leading-relaxed text-fg-2">This console has no fields for API keys or JWT secrets, by design. A metrics credential, when one is needed, belongs on the server running the proxy or BFF, supplied through an environment variable that is never exposed to the browser. Preferences above are stored in this browser's local storage and contain no secrets.</p>
        <button type="button" onClick={() => { window.localStorage.removeItem("cloudshield.connection.v2"); window.localStorage.removeItem("cloudshield.preferences.v1"); window.location.reload(); }}
          className="mt-4 inline-flex h-9 items-center gap-2 rounded-lg border border-line px-3.5 text-[13px] text-fg-2 hover:border-blue-400/60 hover:text-fg-1"><RotateCcw size={15} />Reset saved preferences</button>
      </Panel>
    </div>
  );
}
