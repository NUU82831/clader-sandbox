use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: &str = "1.0.0";

pub const CLI_ASCII_LOGO: &str = r#"
        .-====-.
      .'  .--.  '.      CLADER SANDBOX v1.0.0
     /  .'    '._ \     Zero-VM Windows Containment & Behavioral Analysis
    |  |   ()  /  |     [x64/WoW64 Monitor | CoW VFS | FakeNet | YARA-X]
     \  '._  .'  /
      '.  '--' .'
        '-====-'
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn weight(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 4,
            Severity::Medium => 12,
            Severity::High => 25,
            Severity::Critical => 45,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EventCategory {
    Process,
    File,
    Registry,
    Network,
    Powershell,
    Memory,
    Canary,
    Injection,
    Rootkit,
    Surveillance,
    Static,
    System,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Clean,
    Suspicious,
    LikelyMalicious,
    ConfirmedMalicious,
}

impl Verdict {
    pub fn from_score(score: u32) -> Self {
        match score {
            0..=19 => Verdict::Clean,
            20..=49 => Verdict::Suspicious,
            50..=79 => Verdict::LikelyMalicious,
            _ => Verdict::ConfirmedMalicious,
        }
    }

    pub fn exit_code(self) -> i32 {
        match self {
            Verdict::Clean => 0,
            Verdict::Suspicious => 10,
            Verdict::LikelyMalicious | Verdict::ConfirmedMalicious => 20,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Verdict::Clean => "Clean",
            Verdict::Suspicious => "Suspicious / PUA",
            Verdict::LikelyMalicious => "Likely Malicious",
            Verdict::ConfirmedMalicious => "Confirmed Malicious",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    Sinkhole,
    Block,
}

impl Default for NetworkMode {
    fn default() -> Self {
        Self::Sinkhole
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    File,
    Folder,
    Multi,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    pub target_path: String,
    pub additional_paths: Vec<String>,
    pub entrypoint: Option<String>,
    pub recursive: bool,
    pub static_only: bool,
    pub timeout_sec: u64,
    pub network_mode: NetworkMode,
    pub max_cpu_percent: u32,
    pub max_memory_mb: u64,
    pub max_processes: u32,
    pub max_static_file_mb: u64,
    pub enable_hidden_desktop: bool,
    pub enable_time_acceleration: bool,
    pub enable_canaries: bool,
    pub eco_mode: bool,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            target_path: String::new(),
            additional_paths: Vec::new(),
            entrypoint: None,
            recursive: true,
            static_only: false,
            timeout_sec: 30,
            network_mode: NetworkMode::Sinkhole,
            max_cpu_percent: 35,
            max_memory_mb: 512,
            max_processes: 32,
            max_static_file_mb: 128,
            enable_hidden_desktop: true,
            enable_time_acceleration: true,
            enable_canaries: true,
            eco_mode: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub id: u64,
    pub session_id: String,
    pub timestamp_ms: u64,
    pub pid: u32,
    pub ppid: u32,
    pub process_name: String,
    pub category: EventCategory,
    pub severity: Severity,
    pub api: String,
    pub summary: String,
    pub mitre_id: Option<String>,
    pub relative_file: Option<String>,
    pub blocked: bool,
    pub details: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraHit {
    pub rule: String,
    pub category: String,
    pub severity: Severity,
    pub description: String,
    pub mitre_id: Option<String>,
    pub matched_strings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapaMatch {
    pub name: String,
    pub namespace: String,
    pub mitre_id: Option<String>,
    pub severity: Severity,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSectionInfo {
    pub name: String,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub entropy: f64,
    pub characteristics: u32,
    pub is_rwx: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeMetadata {
    pub is_64bit: bool,
    pub is_dll: bool,
    pub is_dotnet: bool,
    pub imphash: Option<String>,
    pub rich_header_hash: Option<String>,
    pub tls_callbacks: usize,
    pub overlay_size: u64,
    pub max_entropy: f64,
    pub packer_hints: Vec<String>,
    pub authenticode_status: String,
    pub publisher: Option<String>,
    pub suspicious_imports: Vec<String>,
    pub sections: Vec<PeSectionInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeobfuscatedScript {
    pub source_file: Option<String>,
    pub pid: Option<u32>,
    pub kind: String,
    pub passes: usize,
    pub techniques: Vec<String>,
    pub raw_preview: String,
    pub decoded_content: String,
    pub extracted_urls: Vec<String>,
    pub extracted_commands: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileAnalysis {
    pub relative_path: String,
    pub absolute_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub detected_magic: String,
    pub extension_spoofed: bool,
    pub entropy: f64,
    pub is_entrypoint_candidate: bool,
    pub entrypoint_rank: u32,
    pub deduplicated_from: Option<String>,
    pub skipped_large_media: bool,
    pub ads_streams: Vec<String>,
    pub archive_members: Vec<String>,
    pub pe: Option<PeMetadata>,
    pub yara_hits: Vec<YaraHit>,
    pub capa_matches: Vec<CapaMatch>,
    pub scripts: Vec<DeobfuscatedScript>,
    pub file_score: u32,
    pub risk_badge: String,
    pub highlights: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessNode {
    pub pid: u32,
    pub ppid: u32,
    pub image_name: String,
    pub command_line: String,
    pub integrity_level: String,
    pub started_ms: u64,
    pub exited_ms: Option<u64>,
    pub exit_code: Option<i32>,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkActivity {
    pub timestamp_ms: u64,
    pub pid: u32,
    pub process_name: String,
    pub protocol: String,
    pub domain: Option<String>,
    pub dst_ip: String,
    pub dst_port: u16,
    pub method: Option<String>,
    pub uri: Option<String>,
    pub tls_sni: Option<String>,
    pub ja3_hint: Option<String>,
    pub payload_preview: Option<String>,
    pub exfil_tag: Option<String>,
    pub sinkholed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VfsChange {
    pub timestamp_ms: u64,
    pub pid: u32,
    pub operation: String,
    pub virtual_path: String,
    pub overlay_path: Option<String>,
    pub sha256: Option<String>,
    pub size_bytes: Option<u64>,
    pub blocked: bool,
    pub is_canary: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryChange {
    pub timestamp_ms: u64,
    pub pid: u32,
    pub operation: String,
    pub key_path: String,
    pub value_name: Option<String>,
    pub value_preview: Option<String>,
    pub persistence_tag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryFinding {
    pub timestamp_ms: u64,
    pub pid: u32,
    pub process_name: String,
    pub base_address: String,
    pub region_size: u64,
    pub protection: String,
    pub trigger: String,
    pub yara_hits: Vec<YaraHit>,
    pub extracted_strings: Vec<String>,
    pub dump_path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MitreTechnique {
    pub id: String,
    pub tactic: String,
    pub name: String,
    pub evidence_count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtractedIocs {
    pub sha256_hashes: Vec<String>,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub urls: Vec<String>,
    pub webhooks: Vec<String>,
    pub mutexes: Vec<String>,
    pub persistence_keys: Vec<String>,
    pub dropped_files: Vec<String>,
    pub canary_hits: Vec<String>,
    pub yara_rules: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceMetrics {
    pub working_set_mb: f64,
    pub cpu_percent: f64,
    pub spinup_ms: u64,
    pub events_processed: u64,
    pub events_per_sec: f64,
    pub eco_mode: bool,
    pub on_battery: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub session_id: String,
    pub target_path: String,
    pub target_kind: TargetKind,
    pub entrypoint: Option<String>,
    pub started_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub verdict: Verdict,
    pub score: u32,
    pub categories: Vec<String>,
    pub plain_english_summary: String,
    pub total_files_scanned: usize,
    pub malicious_file_count: usize,
    pub files: Vec<FileAnalysis>,
    pub processes: Vec<ProcessNode>,
    pub scripts: Vec<DeobfuscatedScript>,
    pub network: Vec<NetworkActivity>,
    pub vfs_changes: Vec<VfsChange>,
    pub registry_changes: Vec<RegistryChange>,
    pub memory_findings: Vec<MemoryFinding>,
    pub events: Vec<TelemetryEvent>,
    pub mitre_techniques: Vec<MitreTechnique>,
    pub iocs: ExtractedIocs,
    pub metrics: ResourceMetrics,
    pub pcap_path: Option<String>,
    pub overlay_dir: Option<String>,
    pub shredded: bool,
}

pub fn mitre_lookup(id: &str) -> (&'static str, &'static str) {
    match id {
        "T1059.001" => ("Execution", "PowerShell"),
        "T1059.003" => ("Execution", "Windows Command Shell"),
        "T1059.005" => ("Execution", "Visual Basic"),
        "T1059.007" => ("Execution", "JavaScript"),
        "T1055" => ("Defense Evasion / Privilege Escalation", "Process Injection"),
        "T1055.012" => ("Defense Evasion", "Process Hollowing"),
        "T1055.004" => ("Defense Evasion", "Asynchronous Procedure Call"),
        "T1574.002" => ("Persistence / Privilege Escalation", "DLL Side-Loading"),
        "T1547.001" => ("Persistence", "Registry Run Keys / Startup Folder"),
        "T1053.005" => ("Persistence", "Scheduled Task"),
        "T1543.003" => ("Persistence", "Windows Service"),
        "T1546.012" => ("Persistence", "Image File Execution Options Injection"),
        "T1555.003" => ("Credential Access", "Credentials from Web Browsers"),
        "T1528" => ("Credential Access", "Steal Application Access Token"),
        "T1115" => ("Collection", "Clipboard Data"),
        "T1056.001" => ("Collection", "Keylogging"),
        "T1113" => ("Collection", "Screen Capture"),
        "T1014" => ("Defense Evasion", "Rootkit / Kernel Driver Load"),
        "T1068" => ("Privilege Escalation", "Exploitation for Privilege Escalation (BYOVD)"),
        "T1562.001" => ("Defense Evasion", "Disable or Modify Tools (AMSI / Defender)"),
        "T1027" => ("Defense Evasion", "Obfuscated Files or Information"),
        "T1027.002" => ("Defense Evasion", "Software Packing"),
        "T1497.003" => ("Defense Evasion", "Time Based Evasion"),
        "T1490" => ("Impact", "Inhibit System Recovery (Shadow Copy)"),
        "T1105" => ("Command and Control", "Ingress Tool Transfer"),
        "T1071.001" => ("Command and Control", "Web Protocols"),
        "T1071.004" => ("Command and Control", "DNS"),
        "T1219" => ("Command and Control", "Remote Access Software"),
        "T1567" => ("Exfiltration", "Exfiltration Over Web Service"),
        "T1036.007" => ("Defense Evasion", "Double File Extension / Masquerading"),
        _ => ("Execution", "Suspicious Behavior"),
    }
}
