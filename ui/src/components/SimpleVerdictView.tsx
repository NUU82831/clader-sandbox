import React from "react";
import { ArrowUpRight, RotateCcw, Trash2 } from "lucide-react";
import type { ScanReport } from "../types/telemetry";

interface SimpleVerdictViewProps {
  report: ScanReport;
  onShred: () => void;
  onReset: () => void;
  onOpenAnalyst: () => void;
}

export const SimpleVerdictView: React.FC<SimpleVerdictViewProps> = ({
  report,
  onShred,
  onReset,
  onOpenAnalyst,
}) => {
  const isClean = report.verdict === "CLEAN";
  const isSuspicious = report.verdict === "SUSPICIOUS";

  const stripeColor = isClean
    ? "bg-[#22C55E]"
    : isSuspicious
    ? "bg-[#F59E0B]"
    : "bg-[#FF3B30]";

  const verdictTextColor = isClean
    ? "text-[#4ADE80]"
    : isSuspicious
    ? "text-[#FBBF24]"
    : "text-[#FF554A]";

  const verdictLabel =
    report.verdict === "CLEAN"
      ? "CLEAN"
      : report.verdict === "SUSPICIOUS"
      ? "SUSPICIOUS"
      : report.verdict === "LIKELY_MALICIOUS"
      ? "LIKELY MALICIOUS"
      : "CONFIRMED MALICIOUS";

  const flaggedFiles = report.files.filter((f) => f.file_score >= 20);

  return (
    <div className="w-full max-w-2xl mx-auto hud-panel relative overflow-hidden">
      {/* Sharp 2px surgical verdict stripe along top edge */}
      <div className={`h-0.5 w-full ${stripeColor}`} />

      <div className="p-6 space-y-5">
        {/* Header row: Verdict + Score */}
        <div className="flex items-start justify-between gap-6">
          <div className="space-y-1 min-w-0">
            <div className="flex items-center gap-2.5">
              <span className={`w-2 h-2 rounded-full ${stripeColor}`} />
              <span className={`font-mono text-xs font-semibold tracking-[0.18em] ${verdictTextColor}`}>
                {verdictLabel}
              </span>
              {report.categories.length > 0 && (
                <span className="font-mono text-[10px] tracking-[0.1em] text-[#8A909E] uppercase">
                  — {report.categories.slice(0, 3).join(" · ")}
                </span>
              )}
            </div>
            <div className="font-mono text-xs text-[#A1A7B3] truncate" title={report.target_path}>
              {report.target_path}
            </div>
          </div>

          <div className="text-right shrink-0">
            <div className={`font-mono text-3xl font-semibold tabular-nums leading-none ${verdictTextColor}`}>
              {report.score}
              <span className="text-xs text-[#5A606E] ml-0.5">/100</span>
            </div>
            <div className="font-mono text-[10px] text-[#6E7482] mt-1 tabular-nums">
              {report.metrics.spinup_ms}MS · {report.total_files_scanned} FILE
              {report.total_files_scanned === 1 ? "" : "S"}
            </div>
          </div>
        </div>

        {/* Plain-English Verdict Statement */}
        <p className="text-[13px] leading-relaxed text-[#E6E8EC] border-l-2 border-white/15 pl-3.5 py-0.5">
          {report.plain_english_summary}
        </p>

        {/* Pinpointed Malicious Files */}
        {flaggedFiles.length > 0 && (
          <div className="space-y-1.5">
            <div className="font-mono text-[10px] uppercase tracking-[0.16em] text-[#6E7482]">
              ATTRIBUTED FILES ({flaggedFiles.length})
            </div>
            <div className="max-h-32 overflow-y-auto border border-white/[0.07] divide-y divide-white/[0.06] bg-black/40">
              {flaggedFiles.slice(0, 6).map((f) => (
                <div
                  key={f.relative_path}
                  className="px-3 py-1.5 flex items-center justify-between gap-3 font-mono text-[11px]"
                >
                  <span className="text-[#E6E8EC] truncate">{f.relative_path}</span>
                  <span className="text-[#FF554A] shrink-0 tabular-nums">
                    {f.file_score}/100 · {f.risk_badge}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Sharp Hardware Action Row */}
        <div className="flex items-center justify-between gap-3 pt-3 border-t border-white/[0.08]">
          <div className="flex items-center gap-2">
            <button
              onClick={onShred}
              disabled={report.shredded}
              className={`px-3.5 py-2 font-mono text-[11px] uppercase tracking-[0.12em] flex items-center gap-2 transition cursor-pointer ${
                report.shredded
                  ? "bg-white/[0.04] text-[#5A606E] border border-white/[0.06] cursor-not-allowed"
                  : "bg-[#FF3B30] hover:bg-[#FF5247] text-white font-semibold"
              }`}
            >
              <Trash2 className="w-3.5 h-3.5" />
              {report.shredded ? "PURGED" : "SHRED SANDBOX"}
            </button>

            <button
              onClick={onReset}
              className="px-3 py-2 font-mono text-[11px] uppercase tracking-[0.12em] border border-white/15 hover:border-white/35 text-[#D1D5DB] hover:text-white flex items-center gap-1.5 transition cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              NEW SCAN
            </button>
          </div>

          <button
            onClick={onOpenAnalyst}
            className="px-3.5 py-2 font-mono text-[11px] uppercase tracking-[0.12em] bg-[#F4F6FA] hover:bg-white text-[#050608] font-semibold flex items-center gap-1.5 transition cursor-pointer"
          >
            FORENSIC LOG
            <ArrowUpRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </div>
  );
};
