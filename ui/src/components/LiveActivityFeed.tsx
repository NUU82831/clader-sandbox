import React, { useMemo, useState } from "react";
import { Pause, Play, Search } from "lucide-react";
import type { EventCategory, Severity, TelemetryEvent } from "../types/telemetry";

interface LiveActivityFeedProps {
  events: TelemetryEvent[];
  highlightedEventId?: number | null;
}

const CATEGORIES: EventCategory[] = [
  "PROCESS",
  "FILE",
  "REGISTRY",
  "NETWORK",
  "POWERSHELL",
  "MEMORY",
  "CANARY",
  "INJECTION",
  "ROOTKIT",
  "SURVEILLANCE",
  "STATIC",
];

function severityStyle(sev: Severity): string {
  switch (sev) {
    case "CRITICAL":
      return "text-[#FF554A] border-[#FF3B30]/40 bg-[#FF3B30]/10";
    case "HIGH":
      return "text-[#FBBF24] border-[#F59E0B]/40 bg-[#F59E0B]/10";
    case "MEDIUM":
      return "text-[#E5E7EB] border-white/20 bg-white/[0.05]";
    case "LOW":
      return "text-[#9CA3AF] border-white/10";
    default:
      return "text-[#6B7280] border-white/[0.06]";
  }
}

export const LiveActivityFeed: React.FC<LiveActivityFeedProps> = ({
  events,
  highlightedEventId,
}) => {
  const [query, setQuery] = useState("");
  const [selectedCat, setSelectedCat] = useState<string>("ALL");
  const [minSev, setMinSev] = useState<Severity | "ALL">("ALL");
  const [frozen, setFrozen] = useState(false);

  const visibleEvents = useMemo(() => {
    const sevOrder: Record<Severity, number> = {
      INFO: 0,
      LOW: 1,
      MEDIUM: 2,
      HIGH: 3,
      CRITICAL: 4,
    };
    let regex: RegExp | null = null;
    if (query.trim()) {
      try {
        regex = new RegExp(query, "i");
      } catch {
        regex = null;
      }
    }
    return events.filter((ev) => {
      if (selectedCat !== "ALL" && ev.category !== selectedCat) return false;
      if (minSev !== "ALL" && sevOrder[ev.severity] < sevOrder[minSev]) return false;
      if (query.trim()) {
        const hay = `${ev.process_name} ${ev.api} ${ev.summary} ${ev.mitre_id ?? ""}`;
        if (regex ? !regex.test(hay) : !hay.toLowerCase().includes(query.toLowerCase())) {
          return false;
        }
      }
      return true;
    });
  }, [events, query, selectedCat, minSev]);

  const list = frozen ? visibleEvents.slice(0, 250) : visibleEvents.slice(-300);

  return (
    <div className="flex flex-col h-full gap-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="w-3.5 h-3.5 text-[#6E7482] absolute left-2.5 top-1/2 -translate-y-1/2" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter regex, API, MITRE, process..."
            className="w-full pl-8 pr-3 py-1.5 bg-[#090A0E] border border-white/10 text-[11px] font-mono text-[#E6E8EC] placeholder:text-[#5A606E] focus:outline-none focus:border-white/35"
          />
        </div>

        <select
          value={selectedCat}
          onChange={(e) => setSelectedCat(e.target.value)}
          className="px-2.5 py-1.5 bg-[#090A0E] border border-white/10 text-[11px] font-mono text-[#D1D5DB]"
        >
          <option value="ALL">ALL CATEGORIES</option>
          {CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>

        <select
          value={minSev}
          onChange={(e) => setMinSev(e.target.value as Severity | "ALL")}
          className="px-2.5 py-1.5 bg-[#090A0E] border border-white/10 text-[11px] font-mono text-[#D1D5DB]"
        >
          <option value="ALL">ALL SEVERITY</option>
          <option value="LOW">LOW+</option>
          <option value="MEDIUM">MEDIUM+</option>
          <option value="HIGH">HIGH+</option>
          <option value="CRITICAL">CRITICAL</option>
        </select>

        <button
          onClick={() => setFrozen((f) => !f)}
          className={`px-3 py-1.5 border text-[11px] font-mono uppercase tracking-wider flex items-center gap-1.5 cursor-pointer ${
            frozen
              ? "border-[#F59E0B]/50 text-[#FBBF24] bg-[#F59E0B]/10"
              : "border-white/10 text-[#9CA3AF] hover:text-white bg-[#090A0E]"
          }`}
        >
          {frozen ? <Play className="w-3 h-3" /> : <Pause className="w-3 h-3" />}
          {frozen ? "FROZEN" : "LIVE"}
        </button>

        <span className="text-[10px] font-mono text-[#6E7482] ml-auto tabular-nums">
          {visibleEvents.length} / {events.length}
        </span>
      </div>

      <div className="flex-1 overflow-y-auto border border-white/[0.08] bg-[#06070A] divide-y divide-white/[0.05]">
        {list.length === 0 ? (
          <div className="p-10 text-center text-[11px] font-mono text-[#5A606E] uppercase tracking-widest">
            NO TELEMETRY EVENTS MATCH FILTER
          </div>
        ) : (
          list.map((ev) => (
            <div
              key={ev.id}
              className={`px-3 py-2 text-[11px] font-mono flex items-start gap-2.5 hover:bg-white/[0.03] transition ${
                highlightedEventId === ev.id ? "bg-white/[0.08] ring-1 ring-inset ring-white/30" : ""
              }`}
            >
              <span className="text-[#5A606E] w-16 shrink-0 tabular-nums">
                +{ev.timestamp_ms}ms
              </span>
              <span className="px-1.5 py-0.5 bg-white/[0.05] text-[#D1D5DB] text-[10px] w-24 text-center shrink-0">
                {ev.category}
              </span>
              <span
                className={`px-1.5 py-0.5 border text-[10px] w-20 text-center shrink-0 ${severityStyle(
                  ev.severity
                )}`}
              >
                {ev.severity}
              </span>
              <span className="text-[#8A909E] w-28 truncate shrink-0" title={ev.process_name}>
                {ev.process_name}:{ev.pid}
              </span>
              <div className="flex-1 min-w-0">
                <div className="text-[#E6E8EC] break-words">
                  <span className="text-[#9CA3AF] mr-2">[{ev.api}]</span>
                  {ev.summary}
                </div>
                <div className="flex items-center gap-3 mt-0.5 text-[10px] text-[#6E7482]">
                  {ev.mitre_id && <span className="text-[#FBBF24]">MITRE {ev.mitre_id}</span>}
                  {ev.blocked && <span className="text-[#FF554A] font-semibold">BLOCKED</span>}
                  {ev.relative_file && <span>{ev.relative_file}</span>}
                </div>
              </div>
            </div>
          ))
        )}
      </div>
    </div>
  );
};
