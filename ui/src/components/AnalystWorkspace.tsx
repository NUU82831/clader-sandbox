import React, { useState } from "react";
import { Download, Play, Trash2 } from "lucide-react";
import type { ScanReport, TelemetryEvent } from "../types/telemetry";
import { LiveActivityFeed } from "./LiveActivityFeed";

export type AnalystTab =
  | "overview"
  | "feed"
  | "processes"
  | "network"
  | "files"
  | "memory";

interface AnalystWorkspaceProps {
  report: ScanReport | null;
  liveEvents: TelemetryEvent[];
  activeTab: AnalystTab;
  onTabChange: (t: AnalystTab) => void;
  highlightedEventId?: number | null;
  onDetonateEntrypoint: (relPath: string) => void;
  onShred: () => void;
  onExport: (fmt: "json" | "markdown" | "sarif") => void;
}

export const AnalystWorkspace: React.FC<AnalystWorkspaceProps> = ({
  report,
  liveEvents,
  activeTab,
  onTabChange,
  highlightedEventId,
  onDetonateEntrypoint,
  onShred,
  onExport,
}) => {
  const [selectedFileIdx, setSelectedFileIdx] = useState(0);
  const events = report ? report.events : liveEvents;

  const tabs: { id: AnalystTab; label: string; count?: number }[] = [
    { id: "overview", label: "OVERVIEW" },
    { id: "feed", label: "TELEMETRY", count: events.length },
    {
      id: "processes",
      label: "PROCESS & SCRIPTS",
      count: (report?.processes.length ?? 0) + (report?.scripts.length ?? 0),
    },
    { id: "network", label: "FAKENET", count: report?.network.length ?? 0 },
    {
      id: "files",
      label: "VFS & REGISTRY",
      count: (report?.vfs_changes.length ?? 0) + (report?.registry_changes.length ?? 0),
    },
    { id: "memory", label: "MEMORY", count: report?.memory_findings.length ?? 0 },
  ];

  return (
    <div className="flex flex-col h-full pt-14 px-5 pb-4 gap-3 bg-[#050608]/95 backdrop-blur-md overflow-hidden">
      {/* Hairline Tab Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] pb-2">
        <div className="flex items-center gap-1 overflow-x-auto font-mono text-[10px] tracking-[0.14em]">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              onClick={() => onTabChange(tab.id)}
              className={`px-3 py-1.5 transition whitespace-nowrap cursor-pointer flex items-center gap-2 ${
                activeTab === tab.id
                  ? "bg-[#F4F6FA] text-[#050608] font-semibold"
                  : "text-[#8A909E] hover:text-white hover:bg-white/[0.04]"
              }`}
            >
              {tab.label}
              {typeof tab.count === "number" && tab.count > 0 && (
                <span
                  className={`tabular-nums ${
                    activeTab === tab.id ? "text-[#050608]/70" : "text-[#5A606E]"
                  }`}
                >
                  [{tab.count}]
                </span>
              )}
            </button>
          ))}
        </div>

        {report && (
          <div className="flex items-center gap-1.5 font-mono text-[10px] tracking-[0.12em]">
            {(["json", "markdown", "sarif"] as const).map((fmt) => (
              <button
                key={fmt}
                onClick={() => onExport(fmt)}
                className="px-2.5 py-1.5 border border-white/10 hover:border-white/30 text-[#A1A7B3] hover:text-white flex items-center gap-1 cursor-pointer uppercase"
              >
                <Download className="w-3 h-3" />
                {fmt}
              </button>
            ))}
            <button
              onClick={onShred}
              disabled={report.shredded}
              className="px-2.5 py-1.5 bg-[#FF3B30] hover:bg-[#FF5247] disabled:bg-white/[0.05] disabled:text-[#5A606E] text-white font-semibold flex items-center gap-1 cursor-pointer uppercase"
            >
              <Trash2 className="w-3 h-3" />
              {report.shredded ? "PURGED" : "SHRED"}
            </button>
          </div>
        )}
      </div>

      {/* Main Content */}
      <div className="flex-1 min-h-0 overflow-y-auto">
        {activeTab === "feed" && (
          <LiveActivityFeed events={events} highlightedEventId={highlightedEventId} />
        )}

        {activeTab === "overview" && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="lg:col-span-2 space-y-4">
              {report ? (
                <>
                  <div className="border border-white/[0.08] bg-[#08090D] p-4 space-y-3">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[10px] tracking-[0.16em] text-[#6E7482] uppercase">
                        VERDICT SUMMARY
                      </span>
                      <span
                        className={`font-mono text-sm font-semibold tabular-nums ${
                          report.score >= 50
                            ? "text-[#FF554A]"
                            : report.score >= 20
                            ? "text-[#FBBF24]"
                            : "text-[#4ADE80]"
                        }`}
                      >
                        {report.verdict} · {report.score}/100
                      </span>
                    </div>
                    <p className="text-[13px] text-[#E6E8EC] leading-relaxed">
                      {report.plain_english_summary}
                    </p>
                    {report.mitre_techniques.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 pt-1">
                        {report.mitre_techniques.map((t) => (
                          <span
                            key={t.id}
                            className="px-2 py-0.5 border border-white/10 bg-white/[0.03] text-[10px] font-mono text-[#D1D5DB]"
                          >
                            {t.id} · {t.name} ({t.evidence_count})
                          </span>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* Folder / File Tree */}
                  <div className="border border-white/[0.08] bg-[#08090D]">
                    <div className="px-4 py-2.5 border-b border-white/[0.07] font-mono text-[10px] tracking-[0.16em] text-[#8A909E] uppercase flex justify-between">
                      <span>SCANNED FILES ({report.files.length})</span>
                      <span>SELECT PLAY TO DETONATE ENTRYPOINT</span>
                    </div>
                    <div className="max-h-72 overflow-y-auto divide-y divide-white/[0.05]">
                      {report.files.map((f, idx) => (
                        <div
                          key={f.relative_path}
                          onClick={() => setSelectedFileIdx(idx)}
                          className={`px-4 py-2 flex items-center justify-between gap-2 text-[11px] font-mono cursor-pointer ${
                            selectedFileIdx === idx ? "bg-white/[0.06]" : "hover:bg-white/[0.03]"
                          }`}
                        >
                          <div className="min-w-0">
                            <div className="text-[#E6E8EC] truncate">{f.relative_path}</div>
                            <div className="text-[10px] text-[#6E7482]">
                              {f.detected_magic} · {(f.size_bytes / 1024).toFixed(1)} KB · ENT {f.entropy.toFixed(2)}
                            </div>
                          </div>
                          <div className="flex items-center gap-2 shrink-0">
                            <span
                              className={`px-2 py-0.5 text-[10px] tabular-nums border ${
                                f.file_score >= 50
                                  ? "border-[#FF3B30]/40 text-[#FF554A] bg-[#FF3B30]/10"
                                  : f.file_score >= 20
                                  ? "border-[#F59E0B]/40 text-[#FBBF24] bg-[#F59E0B]/10"
                                  : "border-white/10 text-[#8A909E]"
                              }`}
                            >
                              {f.file_score} · {f.risk_badge}
                            </span>
                            {f.is_entrypoint_candidate && (
                              <button
                                onClick={(e) => {
                                  e.stopPropagation();
                                  onDetonateEntrypoint(f.relative_path);
                                }}
                                title={`Detonate ${f.relative_path}`}
                                className="p-1 border border-white/15 hover:bg-[#F4F6FA] hover:text-[#050608] text-[#D1D5DB] transition cursor-pointer"
                              >
                                <Play className="w-3 h-3" />
                              </button>
                            )}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </>
              ) : (
                <div className="border border-white/[0.08] bg-[#08090D] p-12 text-center font-mono text-[11px] text-[#6E7482] uppercase tracking-[0.16em]">
                  NO ACTIVE SESSION — DROP ANY FILE OR FOLDER TO BEGIN ANALYSIS
                </div>
              )}
            </div>

            {/* Right IOC Column */}
            <div className="border border-white/[0.08] bg-[#08090D] p-4 space-y-3 font-mono text-[11px]">
              <div className="text-[10px] tracking-[0.16em] text-[#6E7482] uppercase border-b border-white/[0.06] pb-2">
                EXTRACTED IOCS
              </div>
              {report ? (
                <div className="space-y-3 text-[11px]">
                  <IocGroup title="YARA RULES" items={report.iocs.yara_rules} accent="text-[#FF554A]" />
                  <IocGroup title="CANARY TRIGGERS" items={report.iocs.canary_hits} accent="text-[#FF554A]" />
                  <IocGroup title="WEBHOOKS / EXFIL" items={report.iocs.webhooks} accent="text-[#FBBF24]" />
                  <IocGroup title="DOMAINS" items={report.iocs.domains} accent="text-[#E6E8EC]" />
                  <IocGroup title="PERSISTENCE KEYS" items={report.iocs.persistence_keys} accent="text-[#D1D5DB]" />
                  <IocGroup title="DROPPED FILES" items={report.iocs.dropped_files} accent="text-[#9CA3AF]" />
                </div>
              ) : (
                <div className="text-[#5A606E] text-[10px]">EMPTY</div>
              )}
            </div>
          </div>
        )}

        {activeTab === "processes" && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="border border-white/[0.08] bg-[#08090D] p-4 space-y-2">
              <div className="font-mono text-[10px] tracking-[0.16em] text-[#6E7482] uppercase">
                PROCESS LINEAGE
              </div>
              {(report?.processes ?? []).length === 0 ? (
                <div className="text-[11px] font-mono text-[#5A606E]">No processes spawned.</div>
              ) : (
                <div className="space-y-2">
                  {report!.processes.map((p, idx) => (
                    <div
                      key={p.pid}
                      style={{ marginLeft: `${Math.min(idx, 4) * 16}px` }}
                      className="p-2.5 bg-[#050608] border border-white/[0.08] text-[11px] font-mono"
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-[#F4F6FA] font-semibold">
                          {p.image_name} [PID {p.pid}]
                        </span>
                        <span className="text-[10px] text-[#6E7482]">{p.integrity_level}</span>
                      </div>
                      <div className="text-[10px] text-[#8A909E] break-all mt-1">{p.command_line}</div>
                      <div className="flex gap-1.5 mt-1.5">
                        {p.flags.map((fl) => (
                          <span key={fl} className="px-1.5 py-0.5 bg-white/[0.06] text-[#D1D5DB] text-[9px]">
                            {fl}
                          </span>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="border border-white/[0.08] bg-[#08090D] p-4 space-y-2">
              <div className="font-mono text-[10px] tracking-[0.16em] text-[#6E7482] uppercase">
                DEOBFUSCATED SCRIPTS / AMSI ({report?.scripts.length ?? 0})
              </div>
              {(report?.scripts ?? []).length === 0 ? (
                <div className="text-[11px] font-mono text-[#5A606E]">No obfuscated scripts captured.</div>
              ) : (
                <div className="space-y-3">
                  {report!.scripts.map((sc, idx) => (
                    <div key={idx} className="p-3 bg-[#050608] border border-white/[0.08] text-[11px] font-mono space-y-1.5">
                      <div className="flex items-center justify-between text-[10px]">
                        <span className="text-[#FBBF24]">
                          {sc.source_file ?? sc.kind} ({sc.passes} passes)
                        </span>
                        <span className="text-[#6E7482]">{sc.techniques.join(", ")}</span>
                      </div>
                      <pre className="p-2.5 bg-black text-[10px] text-[#E6E8EC] overflow-x-auto max-h-48 whitespace-pre-wrap break-all border border-white/[0.06]">
                        {sc.decoded_content}
                      </pre>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === "network" && (
          <div className="border border-white/[0.08] bg-[#08090D] p-4 space-y-3">
            <div className="flex items-center justify-between font-mono text-[10px] tracking-[0.14em] text-[#8A909E] uppercase">
              <span>FAKENET SINKHOLE CAPTURE (ZERO EXTERNAL LEAKAGE)</span>
              {report?.pcap_path && <span className="text-[#D1D5DB]">{report.pcap_path}</span>}
            </div>
            {(report?.network ?? []).length === 0 ? (
              <div className="text-[11px] font-mono text-[#5A606E]">No outbound traffic attempted.</div>
            ) : (
              <div className="divide-y divide-white/[0.06] text-[11px] font-mono">
                {report!.network.map((n, i) => (
                  <div key={i} className="py-2 flex items-start justify-between gap-4">
                    <div className="min-w-0">
                      <span className="text-[#9CA3AF] mr-2">[{n.protocol}]</span>
                      <span className="text-[#F4F6FA]">
                        {n.method ?? "CONN"} {n.domain ?? n.dst_ip}:{n.dst_port}
                        {n.uri ?? ""}
                      </span>
                      {n.payload_preview && (
                        <div className="text-[10px] text-[#6E7482] truncate mt-0.5">{n.payload_preview}</div>
                      )}
                    </div>
                    {n.exfil_tag && (
                      <span className="px-2 py-0.5 border border-[#FF3B30]/40 bg-[#FF3B30]/10 text-[#FF554A] text-[10px] shrink-0">
                        {n.exfil_tag}
                      </span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {activeTab === "files" && (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="border border-white/[0.08] bg-[#08090D] p-4 space-y-2 text-[11px] font-mono">
              <div className="text-[10px] tracking-[0.16em] text-[#6E7482] uppercase">
                VIRTUALIZED VFS ({report?.vfs_changes.length ?? 0})
              </div>
              {(report?.vfs_changes ?? []).map((v, i) => (
                <div key={i} className="p-2.5 bg-[#050608] border border-white/[0.07]">
                  <div className="flex justify-between text-[10px]">
                    <span className={v.is_canary ? "text-[#FF554A]" : "text-[#9CA3AF]"}>
                      {v.is_canary ? "CANARY TRAP" : v.operation}
                    </span>
                    {v.blocked && <span className="text-[#FF554A]">BLOCKED</span>}
                  </div>
                  <div className="text-[#E6E8EC] break-all mt-0.5">{v.virtual_path}</div>
                  {v.sha256 && <div className="text-[10px] text-[#5A606E]">sha256: {v.sha256}</div>}
                </div>
              ))}
            </div>

            <div className="border border-white/[0.08] bg-[#08090D] p-4 space-y-2 text-[11px] font-mono">
              <div className="text-[10px] tracking-[0.16em] text-[#6E7482] uppercase">
                EPHEMERAL REGISTRY HIVE ({report?.registry_changes.length ?? 0})
              </div>
              {(report?.registry_changes ?? []).map((r, i) => (
                <div key={i} className="p-2.5 bg-[#050608] border border-white/[0.07]">
                  <div className="flex justify-between text-[10px]">
                    <span className="text-[#9CA3AF]">{r.operation}</span>
                    {r.persistence_tag && <span className="text-[#FBBF24]">{r.persistence_tag}</span>}
                  </div>
                  <div className="text-[#E6E8EC] break-all mt-0.5">{r.key_path}</div>
                  {r.value_name && (
                    <div className="text-[10px] text-[#8A909E]">
                      {r.value_name} = {r.value_preview}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {activeTab === "memory" && (
          <div className="border border-white/[0.08] bg-[#08090D] p-4 space-y-3 text-[11px] font-mono">
            <div className="text-[10px] tracking-[0.16em] text-[#6E7482] uppercase">
              LIVE UNPACKED MEMORY REGIONS ({report?.memory_findings.length ?? 0})
            </div>
            {(report?.memory_findings ?? []).length === 0 ? (
              <div className="text-[#5A606E]">No unbacked RWX/unpacked executable regions captured.</div>
            ) : (
              report!.memory_findings.map((m, i) => (
                <div key={i} className="p-3 bg-[#050608] border border-white/[0.07] space-y-1.5">
                  <div className="flex justify-between">
                    <span className="text-[#FF554A]">
                      {m.process_name} [PID {m.pid}] @ {m.base_address} [{m.protection}]
                    </span>
                    <span className="text-[#6E7482]">
                      {(m.region_size / 1024).toFixed(1)} KB · {m.trigger}
                    </span>
                  </div>
                  {m.yara_hits.length > 0 && (
                    <div className="flex flex-wrap gap-1.5">
                      {m.yara_hits.map((h, j) => (
                        <span key={j} className="px-2 py-0.5 border border-[#FF3B30]/40 bg-[#FF3B30]/10 text-[#FF554A] text-[10px]">
                          YARA: {h.rule}
                        </span>
                      ))}
                    </div>
                  )}
                  {m.extracted_strings.length > 0 && (
                    <div className="text-[10px] text-[#D1D5DB] break-all">
                      {m.extracted_strings.join(" | ")}
                    </div>
                  )}
                </div>
              ))
            )}
          </div>
        )}
      </div>
    </div>
  );
};

const IocGroup: React.FC<{ title: string; items: string[]; accent: string }> = ({
  title,
  items,
  accent,
}) => {
  if (items.length === 0) return null;
  return (
    <div>
      <div className="text-[10px] text-[#6E7482] tracking-[0.14em] mb-1">{title}</div>
      <div className="space-y-1">
        {items.slice(0, 8).map((it, i) => (
          <div key={i} className={`${accent} break-all bg-[#050608] border border-white/[0.05] px-2 py-1`}>
            {it}
          </div>
        ))}
      </div>
    </div>
  );
};
