import React, { useCallback, useEffect, useMemo, useState } from "react";
import { FileUp, FolderUp, Loader2 } from "lucide-react";
import { BlackholeCanvas, extractOrbitNodes } from "./components/BlackholeCanvas";
import { TopBar } from "./components/TopBar";
import { SimpleVerdictView } from "./components/SimpleVerdictView";
import { AnalystWorkspace, type AnalystTab } from "./components/AnalystWorkspace";
import {
  detonateTarget,
  exportSessionReport,
  getHostMetrics,
  pickFiles,
  pickFolder,
  shredSession,
  subscribeTelemetry,
} from "./lib/tauri";
import type {
  BlackholePhase,
  ResourceMetrics,
  ScanReport,
  TelemetryEvent,
} from "./types/telemetry";

export const App: React.FC = () => {
  const [mode, setMode] = useState<"simple" | "analyst">("simple");
  const [ecoMode, setEcoMode] = useState(false);
  const [ultra8k, setUltra8k] = useState(true);
  const [isDragging, setIsDragging] = useState(false);
  const [hoverBadge, setHoverBadge] = useState<string | null>(null);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [report, setReport] = useState<ScanReport | null>(null);
  const [liveEvents, setLiveEvents] = useState<TelemetryEvent[]>([]);
  const [pulseIntensity, setPulseIntensity] = useState(0);
  const [fps, setFps] = useState(60);
  const [analystTab, setAnalystTab] = useState<AnalystTab>("overview");
  const [highlightedEventId, setHighlightedEventId] = useState<number | null>(null);
  const [metrics, setMetrics] = useState<ResourceMetrics>({
    working_set_mb: 34.0,
    cpu_percent: 0.2,
    spinup_ms: 0,
    events_processed: 0,
    events_per_sec: 0,
    eco_mode: false,
    on_battery: false,
  });

  useEffect(() => {
    let mounted = true;
    const poll = async () => {
      try {
        const m = await getHostMetrics(ecoMode);
        if (mounted) setMetrics(m);
      } catch {
        // ignore outside Tauri
      }
    };
    poll();
    const timer = setInterval(poll, 3000);
    return () => {
      mounted = false;
      clearInterval(timer);
    };
  }, [ecoMode]);

  const runAnalysis = useCallback(
    async (paths: string[], entrypoint?: string) => {
      if (paths.length === 0) return;
      setErrorMsg(null);
      setIsAnalyzing(true);
      setLiveEvents([]);
      setReport(null);
      setPulseIntensity(0.8);

      try {
        const res = await detonateTarget({
          target_path: paths[0],
          additional_paths: paths.slice(1),
          entrypoint: entrypoint ?? null,
          timeout_sec: 20,
          eco_mode: ecoMode,
        });
        setReport(res);
        setLiveEvents(res.events);
      } catch (err) {
        setErrorMsg(String(err));
      } finally {
        setIsAnalyzing(false);
        setPulseIntensity(0);
      }
    },
    [ecoMode]
  );

  useEffect(() => {
    let cleanup: (() => void)[] = [];
    subscribeTelemetry(
      (batch) => {
        setLiveEvents((prev) => [...prev.slice(-2000), ...batch]);
        const hasHot = batch.some(
          (e) => e.severity === "CRITICAL" || e.severity === "HIGH"
        );
        setPulseIntensity(hasHot ? 1.0 : 0.45);
        setTimeout(() => setPulseIntensity((p) => Math.max(0, p - 0.35)), 240);
      },
      (paths) => {
        setIsDragging(true);
        if (paths.length > 0) {
          setHoverBadge(
            paths.length === 1
              ? `TARGET LOCK: ${paths[0].split(/[\\/]/).pop()}`
              : `TARGET LOCK: ${paths.length} OBJECTS`
          );
        } else {
          setHoverBadge("RELEASE TO CONTAIN");
        }
      },
      () => {
        setIsDragging(false);
        setHoverBadge(null);
      },
      (paths) => {
        setIsDragging(false);
        setHoverBadge(null);
        runAnalysis(paths);
      }
    ).then((fns) => {
      cleanup = fns;
    });
    return () => cleanup.forEach((fn) => fn());
  }, [runAnalysis]);

  const phase: BlackholePhase = useMemo(() => {
    if (isAnalyzing) return "analyzing";
    if (isDragging) return "hover";
    if (!report) return "idle";
    if (report.verdict === "CLEAN") return "clean";
    if (report.verdict === "SUSPICIOUS") return "suspicious";
    return "malicious";
  }, [isAnalyzing, isDragging, report]);

  const orbitNodes = useMemo(() => {
    const src = report ? report.events : liveEvents;
    return extractOrbitNodes(src);
  }, [report, liveEvents]);

  const handleSelectOrbitNode = (eventId: number) => {
    setHighlightedEventId(eventId);
    setMode("analyst");
    setAnalystTab("feed");
  };

  const handleShred = async () => {
    if (!report) return;
    await shredSession(report.session_id);
    setReport({ ...report, shredded: true });
  };

  const handleExport = async (fmt: "json" | "markdown" | "sarif") => {
    if (!report) return;
    await exportSessionReport(report.session_id, fmt);
  };

  return (
    <div className="relative h-screen w-screen bg-[#040406] text-[#E6E8EC] overflow-hidden">
      {/* Minimal Floating Top HUD Rail */}
      <TopBar
        mode={mode}
        onModeChange={setMode}
        ecoMode={ecoMode}
        onEcoToggle={() => setEcoMode((e) => !e)}
        ultra8k={ultra8k}
        onUltraToggle={() => setUltra8k((u) => !u)}
        metrics={metrics}
        fps={fps}
        hasReport={report !== null}
      />

      {/* Full-Bleed Unobstructed 8K Geodesic Blackhole Canvas */}
      <div
        className={`absolute inset-0 transition-opacity duration-500 ${
          mode === "analyst" ? "opacity-25 pointer-events-none" : "opacity-100"
        }`}
      >
        <BlackholeCanvas
          phase={phase}
          ecoMode={ecoMode}
          ultra8k={ultra8k}
          pulseIntensity={pulseIntensity}
          orbitNodes={mode === "simple" ? orbitNodes : []}
          hoverBadge={hoverBadge}
          onSelectOrbitNode={handleSelectOrbitNode}
          onFpsSample={setFps}
        />
      </div>

      {/* Horizon Mode: Leave the center completely clear for Gargantua; anchor minimal dock at bottom */}
      {mode === "simple" && (
        <div className="relative z-20 h-full flex flex-col justify-end p-5 pointer-events-none">
          <div className="w-full pointer-events-auto">
            {isAnalyzing ? (
              <div className="max-w-md mx-auto hud-panel px-5 py-3.5 flex items-center justify-between gap-4">
                <div className="flex items-center gap-3 font-mono text-[11px] uppercase tracking-[0.14em] text-[#F4F6FA]">
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-[#F59E0B]" />
                  CONTAINMENT ACTIVE
                </div>
                <span className="font-mono text-[10px] text-[#8A909E] tabular-nums">
                  {liveEvents.length} EVENTS
                </span>
              </div>
            ) : report ? (
              <SimpleVerdictView
                report={report}
                onShred={handleShred}
                onReset={() => {
                  setReport(null);
                  setLiveEvents([]);
                }}
                onOpenAnalyst={() => {
                  setMode("analyst");
                  setAnalystTab("overview");
                }}
              />
            ) : (
              <div className="max-w-2xl mx-auto space-y-2">
                {errorMsg && (
                  <div className="px-4 py-2 hud-panel border-[#FF3B30]/50 font-mono text-[11px] text-[#FF554A]">
                    {errorMsg}
                  </div>
                )}
                <div className="hud-bar px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
                  <div className="flex items-center gap-3 font-mono text-[11px] tracking-[0.16em] text-[#A1A7B3] uppercase">
                    <span className="w-1.5 h-1.5 bg-[#F4F6FA]" />
                    DROP FILE OR FOLDER INTO HORIZON
                  </div>

                  <div className="flex items-center gap-2 font-mono text-[10px] tracking-[0.14em]">
                    <button
                      onClick={async () => {
                        const files = await pickFiles();
                        if (files.length > 0) runAnalysis(files);
                      }}
                      className="px-3 py-1.5 border border-white/15 hover:border-white/45 hover:bg-white/[0.06] text-[#F4F6FA] flex items-center gap-1.5 transition cursor-pointer"
                    >
                      <FileUp className="w-3 h-3" />
                      OPEN FILE
                    </button>
                    <button
                      onClick={async () => {
                        const dir = await pickFolder();
                        if (dir) runAnalysis([dir]);
                      }}
                      className="px-3 py-1.5 bg-[#F4F6FA] hover:bg-white text-[#050608] font-semibold flex items-center gap-1.5 transition cursor-pointer"
                    >
                      <FolderUp className="w-3 h-3" />
                      OPEN FOLDER
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Forensics Mode */}
      {mode === "analyst" && (
        <div className="relative z-20 h-full">
          <AnalystWorkspace
            report={report}
            liveEvents={liveEvents}
            activeTab={analystTab}
            onTabChange={setAnalystTab}
            highlightedEventId={highlightedEventId}
            onDetonateEntrypoint={(rel) => {
              if (report) runAnalysis([report.target_path], rel);
            }}
            onShred={handleShred}
            onExport={handleExport}
          />
        </div>
      )}
    </div>
  );
};
