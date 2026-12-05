import React from "react";
import type { ResourceMetrics } from "../types/telemetry";

interface TopBarProps {
  mode: "simple" | "analyst";
  onModeChange: (m: "simple" | "analyst") => void;
  ecoMode: boolean;
  onEcoToggle: () => void;
  ultra8k: boolean;
  onUltraToggle: () => void;
  metrics: ResourceMetrics;
  fps: number;
  hasReport: boolean;
}

export const TopBar: React.FC<TopBarProps> = ({
  mode,
  onModeChange,
  ecoMode,
  onEcoToggle,
  ultra8k,
  onUltraToggle,
  metrics,
  fps,
  hasReport,
}) => {
  return (
    <header className="pointer-events-none fixed top-0 left-0 right-0 z-30 h-12 px-5 flex items-center justify-between">
      {/* Left: minimal hardware brand mark + live containment indicator */}
      <div className="pointer-events-auto flex items-center gap-3 hud-bar px-3 py-1.5">
        <svg viewBox="0 0 512 512" className="w-5 h-5 shrink-0" fill="none">
          <rect x="12" y="12" width="488" height="488" rx="88" fill="#0B0C10" stroke="#2A2E39" strokeWidth="24" />
          <path d="M 382 154 A 164 164 0 1 0 382 358" stroke="#F4F6FA" strokeWidth="54" strokeLinecap="butt" />
          <path d="M 188 188 A 96 96 0 0 0 188 324" stroke="#525B6B" strokeWidth="24" strokeLinecap="butt" />
          <circle cx="256" cy="256" r="56" fill="#050608" stroke="#222733" strokeWidth="10" />
          <rect x="292" y="238" width="136" height="36" fill="#F4F6FA" />
          <circle cx="408" cy="108" r="26" fill="#FF3B30" />
        </svg>
        <span className="font-mono text-[11px] font-semibold tracking-[0.22em] text-[#F4F6FA]">
          CLADER
        </span>
        <span className="h-3 w-px bg-white/15" />
        <span className="flex items-center gap-1.5 font-mono text-[10px] tracking-[0.14em] text-[#8A909E]">
          <span className="w-1.5 h-1.5 rounded-full bg-[#22C55E]" />
          ISOLATED
        </span>
      </div>

      {/* Right: razor-sharp hairline telemetry + mode switches */}
      <div className="pointer-events-auto flex items-center gap-2">
        <div className="hidden sm:flex items-center gap-2.5 hud-bar px-3 py-1.5 font-mono text-[10px] tracking-[0.08em] text-[#8A909E] tabular-nums">
          <span>{metrics.working_set_mb.toFixed(1)} MB</span>
          <span className="text-white/15">/</span>
          <span>{fps} FPS</span>
          {metrics.on_battery && (
            <>
              <span className="text-white/15">/</span>
              <span className="text-[#F59E0B]">BAT</span>
            </>
          )}
        </div>

        {/* Simple / Analyst Switch */}
        <div className="flex items-center hud-bar p-0.5 font-mono text-[10px] tracking-[0.14em]">
          <button
            onClick={() => onModeChange("simple")}
            className={`px-2.5 py-1 transition cursor-pointer ${
              mode === "simple"
                ? "bg-[#F4F6FA] text-[#050608] font-semibold"
                : "text-[#8A909E] hover:text-white"
            }`}
          >
            HORIZON
          </button>
          <button
            onClick={() => onModeChange("analyst")}
            className={`px-2.5 py-1 transition cursor-pointer flex items-center gap-1.5 ${
              mode === "analyst"
                ? "bg-[#F4F6FA] text-[#050608] font-semibold"
                : "text-[#8A909E] hover:text-white"
            }`}
          >
            FORENSICS
            {hasReport && (
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  mode === "analyst" ? "bg-[#FF3B30]" : "bg-[#F4F6FA]"
                }`}
              />
            )}
          </button>
        </div>

        {/* 8K / Eco Quality Switch */}
        <div className="flex items-center hud-bar p-0.5 font-mono text-[10px] tracking-[0.14em]">
          <button
            onClick={() => {
              if (ecoMode) onEcoToggle();
              if (!ultra8k) onUltraToggle();
            }}
            title="Full native supersampled 3D geodesic raymarching"
            className={`px-2 py-1 transition cursor-pointer ${
              !ecoMode && ultra8k
                ? "bg-white/15 text-[#F4F6FA]"
                : "text-[#6B7280] hover:text-[#D1D5DB]"
            }`}
          >
            8K
          </button>
          <button
            onClick={onEcoToggle}
            title="Ultra-low-power 2D Canvas fallback"
            className={`px-2 py-1 transition cursor-pointer ${
              ecoMode
                ? "bg-[#22C55E]/20 text-[#86EFAC]"
                : "text-[#6B7280] hover:text-[#D1D5DB]"
            }`}
          >
            ECO
          </button>
        </div>
      </div>
    </header>
  );
};
