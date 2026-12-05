use anyhow::Result;
use clader_common::ScanReport;

pub fn export_json(report: &ScanReport) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

pub fn export_jsonl(report: &ScanReport) -> Result<String> {
    let mut lines = Vec::with_capacity(report.events.len() + 1);
    for ev in &report.events {
        lines.push(serde_json::to_string(ev)?);
    }
    lines.push(serde_json::to_string(&serde_json::json!({
        "type": "summary",
        "session_id": report.session_id,
        "verdict": report.verdict,
        "score": report.score,
        "categories": report.categories,
        "plain_english_summary": report.plain_english_summary
    }))?);
    Ok(lines.join("\n"))
}

pub fn export_markdown(report: &ScanReport) -> String {
    let mut md = String::new();
    md.push_str("# Clader Sandbox Analysis Report\n\n");
    md.push_str(&format!("- **Session ID**: `{}`\n", report.session_id));
    md.push_str(&format!("- **Target**: `{}` ({:?})\n", report.target_path, report.target_kind));
    md.push_str(&format!(
        "- **Verdict**: **{}** (`{}/100`)\n",
        report.verdict.label(),
        report.score
    ));
    if !report.categories.is_empty() {
        md.push_str(&format!("- **Classifications**: {}\n", report.categories.join(", ")));
    }
    md.push_str(&format!("- **Files Scanned**: {} ({} malicious)\n", report.total_files_scanned, report.malicious_file_count));
    md.push_str(&format!(
        "- **Performance**: spin-up `{}ms`, duration `{}ms`, RAM `{:.1} MB`\n\n",
        report.metrics.spinup_ms, report.duration_ms, report.metrics.working_set_mb
    ));

    md.push_str("## Plain-English Summary\n\n");
    md.push_str(&format!("{}\n\n", report.plain_english_summary));

    if !report.mitre_techniques.is_empty() {
        md.push_str("## MITRE ATT&CK Techniques\n\n| ID | Tactic | Technique | Evidence |\n|---|---|---|---|\n");
        for t in &report.mitre_techniques {
            md.push_str(&format!("| `{}` | {} | {} | {} |\n", t.id, t.tactic, t.name, t.evidence_count));
        }
        md.push('\n');
    }

    if !report.files.is_empty() {
        md.push_str("## File Breakdown\n\n| Relative Path | Score | Risk | Magic | Highlights |\n|---|---|---|---|---|\n");
        for f in report.files.iter().take(50) {
            let hi = f.highlights.iter().take(2).cloned().collect::<Vec<_>>().join("; ");
            md.push_str(&format!(
                "| `{}` | {} | `{}` | {} | {} |\n",
                f.relative_path, f.file_score, f.risk_badge, f.detected_magic, hi
            ));
        }
        md.push('\n');
    }

    if !report.events.is_empty() {
        md.push_str("## Top Telemetry Events\n\n");
        for ev in report.events.iter().take(40) {
            md.push_str(&format!(
                "- `[{}ms]` **{:?}** (`{:?}`) `{}`: {}\n",
                ev.timestamp_ms, ev.category, ev.severity, ev.api, ev.summary
            ));
        }
    }
    md
}

/// Generates a standards-compliant SARIF v2.1.0 report for CI/CD & GitHub Code Scanning.
pub fn export_sarif(report: &ScanReport) -> Result<String> {
    let mut results = Vec::new();
    for f in &report.files {
        if f.file_score >= 20 {
            let level = if f.file_score >= 50 { "error" } else { "warning" };
            results.push(serde_json::json!({
                "ruleId": f.yara_hits.first().map(|h| h.rule.as_str()).unwrap_or("CLADER-HEURISTIC"),
                "level": level,
                "message": {
                    "text": if f.highlights.is_empty() {
                        format!("Suspicious file detected (score {}/100)", f.file_score)
                    } else {
                        f.highlights.join("; ")
                    }
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.relative_path }
                    }
                }]
            }));
        }
    }
    for ev in &report.events {
        if matches!(ev.severity, clader_common::Severity::High | clader_common::Severity::Critical) {
            results.push(serde_json::json!({
                "ruleId": ev.mitre_id.as_deref().unwrap_or(&ev.api),
                "level": "error",
                "message": { "text": ev.summary },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": ev.relative_file.as_deref().unwrap_or(&report.target_path) }
                    }
                }]
            }));
        }
    }

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Clader Sandbox",
                    "version": "1.0.0",
                    "informationUri": "https://cladersandbox.local"
                }
            },
            "results": results
        }]
    });
    Ok(serde_json::to_string_pretty(&sarif)?)
}
