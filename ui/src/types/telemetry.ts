export type Severity = "INFO" | "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type EventCategory =
  | "PROCESS"
  | "FILE"
  | "REGISTRY"
  | "NETWORK"
  | "POWERSHELL"
  | "MEMORY"
  | "CANARY"
  | "INJECTION"
  | "ROOTKIT"
  | "SURVEILLANCE"
  | "STATIC"
  | "SYSTEM";

export type Verdict =
  | "CLEAN"
  | "SUSPICIOUS"
  | "LIKELY_MALICIOUS"
  | "CONFIRMED_MALICIOUS";

export interface TelemetryEvent {
  id: number;
  session_id: string;
  timestamp_ms: number;
  pid: number;
  ppid: number;
  process_name: string;
  category: EventCategory;
  severity: Severity;
  api: string;
  summary: string;
  mitre_id: string | null;
  relative_file: string | null;
  blocked: boolean;
  details: Record<string, unknown>;
}

export interface YaraHit {
  rule: string;
  category: string;
  severity: Severity;
  description: string;
  mitre_id: string | null;
  matched_strings: string[];
}

export interface DeobfuscatedScript {
  source_file: string | null;
  pid: number | null;
  kind: string;
  passes: number;
  techniques: string[];
  raw_preview: string;
  decoded_content: string;
  extracted_urls: string[];
  extracted_commands: string[];
}

export interface FileAnalysis {
  relative_path: string;
  absolute_path: string;
  size_bytes: number;
  sha256: string;
  detected_magic: string;
  extension_spoofed: boolean;
  entropy: number;
  is_entrypoint_candidate: boolean;
  entrypoint_rank: number;
  deduplicated_from: string | null;
  skipped_large_media: boolean;
  ads_streams: string[];
  archive_members: string[];
  yara_hits: YaraHit[];
  scripts: DeobfuscatedScript[];
  file_score: number;
  risk_badge: string;
  highlights: string[];
}

export interface ProcessNode {
  pid: number;
  ppid: number;
  image_name: string;
  command_line: string;
  integrity_level: string;
  started_ms: number;
  exited_ms: number | null;
  exit_code: number | null;
  flags: string[];
}

export interface NetworkActivity {
  timestamp_ms: number;
  pid: number;
  process_name: string;
  protocol: string;
  domain: string | null;
  dst_ip: string;
  dst_port: number;
  method: string | null;
  uri: string | null;
  tls_sni: string | null;
  ja3_hint: string | null;
  payload_preview: string | null;
  exfil_tag: string | null;
  sinkholed: boolean;
}

export interface VfsChange {
  timestamp_ms: number;
  pid: number;
  operation: string;
  virtual_path: string;
  overlay_path: string | null;
  sha256: string | null;
  size_bytes: number | null;
  blocked: boolean;
  is_canary: boolean;
}

export interface RegistryChange {
  timestamp_ms: number;
  pid: number;
  operation: string;
  key_path: string;
  value_name: string | null;
  value_preview: string | null;
  persistence_tag: string | null;
}

export interface MemoryFinding {
  timestamp_ms: number;
  pid: number;
  process_name: string;
  base_address: string;
  region_size: number;
  protection: string;
  trigger: string;
  yara_hits: YaraHit[];
  extracted_strings: string[];
  dump_path: string | null;
}

export interface MitreTechnique {
  id: string;
  tactic: string;
  name: string;
  evidence_count: number;
}

export interface ExtractedIocs {
  sha256_hashes: string[];
  domains: string[];
  ips: string[];
  urls: string[];
  webhooks: string[];
  mutexes: string[];
  persistence_keys: string[];
  dropped_files: string[];
  canary_hits: string[];
  yara_rules: string[];
}

export interface ResourceMetrics {
  working_set_mb: number;
  cpu_percent: number;
  spinup_ms: number;
  events_processed: number;
  events_per_sec: number;
  eco_mode: boolean;
  on_battery: boolean;
}

export interface ScanReport {
  schema_version: string;
  session_id: string;
  target_path: string;
  target_kind: "file" | "folder" | "multi";
  entrypoint: string | null;
  started_at: string;
  duration_ms: number;
  verdict: Verdict;
  score: number;
  categories: string[];
  plain_english_summary: string;
  total_files_scanned: number;
  malicious_file_count: number;
  files: FileAnalysis[];
  processes: ProcessNode[];
  scripts: DeobfuscatedScript[];
  network: NetworkActivity[];
  vfs_changes: VfsChange[];
  registry_changes: RegistryChange[];
  memory_findings: MemoryFinding[];
  events: TelemetryEvent[];
  mitre_techniques: MitreTechnique[];
  iocs: ExtractedIocs;
  metrics: ResourceMetrics;
  pcap_path: string | null;
  overlay_dir: string | null;
  shredded: boolean;
}

export type BlackholePhase =
  | "idle"
  | "hover"
  | "analyzing"
  | "clean"
  | "suspicious"
  | "malicious";
