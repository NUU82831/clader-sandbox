import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open, save } from "@tauri-apps/plugin-dialog";
import type { ResourceMetrics, ScanReport, TelemetryEvent } from "../types/telemetry";

export const isTauriRuntime = (): boolean =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export interface DetonateParams {
  target_path: string;
  additional_paths?: string[];
  entrypoint?: string | null;
  static_only?: boolean;
  timeout_sec?: number;
  network_mode?: "sinkhole" | "block";
  eco_mode?: boolean;
}

export async function detonateTarget(req: DetonateParams): Promise<ScanReport> {
  return invoke<ScanReport>("detonate_target", { req });
}

export async function shredSession(sessionId: string): Promise<boolean> {
  return invoke<boolean>("shred_session", { sessionId });
}

export async function exportSessionReport(
  sessionId: string,
  format: "json" | "markdown" | "sarif"
): Promise<string | null> {
  const ext = format === "markdown" ? "md" : format;
  const dest = await save({
    title: "Export Clader Sandbox Report",
    defaultPath: `clader-report-${sessionId.slice(0, 8)}.${ext}`,
    filters: [{ name: format.toUpperCase(), extensions: [ext] }],
  });
  if (!dest) return null;
  return invoke<string>("export_session_report", {
    sessionId,
    format,
    destPath: dest,
  });
}

export async function getHostMetrics(ecoMode: boolean): Promise<ResourceMetrics> {
  if (!isTauriRuntime()) {
    return {
      working_set_mb: 34.2,
      cpu_percent: 0.3,
      spinup_ms: 0,
      events_processed: 0,
      events_per_sec: 0,
      eco_mode: ecoMode,
      on_battery: false,
    };
  }
  return invoke<ResourceMetrics>("get_host_metrics", { ecoMode });
}

export async function pickFiles(): Promise<string[]> {
  const selected = await open({
    multiple: true,
    directory: false,
    title: "Select File(s) to Analyze in Clader Sandbox",
  });
  if (!selected) return [];
  return Array.isArray(selected) ? selected : [selected];
}

export async function pickFolder(): Promise<string | null> {
  const selected = await open({
    multiple: false,
    directory: true,
    title: "Select Folder to Analyze in Clader Sandbox",
  });
  if (!selected || Array.isArray(selected)) return null;
  return selected;
}

export async function subscribeTelemetry(
  onBatch: (events: TelemetryEvent[]) => void,
  onDropHover: (paths: string[]) => void,
  onDropLeave: () => void,
  onDropFiles: (paths: string[]) => void
): Promise<UnlistenFn[]> {
  if (!isTauriRuntime()) return [];
  const unlisteners: UnlistenFn[] = [];
  unlisteners.push(
    await listen<TelemetryEvent[]>("clader://telemetry-batch", (ev) => {
      onBatch(ev.payload);
    })
  );
  unlisteners.push(
    await listen<{ paths?: string[] }>("tauri://drag-enter", (ev) => {
      onDropHover(ev.payload?.paths ?? []);
    })
  );
  unlisteners.push(
    await listen("tauri://drag-leave", () => {
      onDropLeave();
    })
  );
  unlisteners.push(
    await listen<{ paths?: string[] }>("tauri://drag-drop", (ev) => {
      onDropFiles(ev.payload?.paths ?? []);
    })
  );
  return unlisteners;
}
