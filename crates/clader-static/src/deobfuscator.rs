use base64::Engine;
use clader_common::DeobfuscatedScript;
use regex::Regex;

/// Multi-pass static deobfuscator for PowerShell, Batch, VBS, JS, HTA, and command lines.
/// Handles backticks, caret escapes, -EncodedCommand (UTF-16LE Base64), FromBase64String,
/// and [char]/Chr/String.fromCharCode arrays.
pub fn deobfuscate_script(
    raw: &str,
    kind: &str,
    source_file: Option<String>,
    pid: Option<u32>,
) -> DeobfuscatedScript {
    let mut current = raw.to_string();
    let mut techniques = Vec::new();
    let mut passes = 0usize;

    // Pass 1: Strip PowerShell backtick obfuscation and Batch caret escapes
    if current.contains('`') || current.contains('^') {
        let cleaned = current.replace('`', "").replace('^', "");
        if cleaned != current {
            techniques.push("Tick/Caret Deobfuscation".to_string());
            current = cleaned;
            passes += 1;
        }
    }

    // Pass 2: PowerShell -EncodedCommand / -enc / -e <base64> (UTF-16LE)
    let enc_re = Regex::new(r"(?i)(?:-enc(?:odedcommand)?|-e)\s+([A-Za-z0-9+/=]{16,})").unwrap();
    let mut appended_decodes = Vec::new();
    for cap in enc_re.captures_iter(&current) {
        if let Some(b64) = cap.get(1) {
            if let Some(decoded) = decode_utf16le_or_utf8_b64(b64.as_str()) {
                appended_decodes.push(decoded);
                if !techniques.contains(&"PowerShell -EncodedCommand (UTF-16LE Base64)".to_string()) {
                    techniques.push("PowerShell -EncodedCommand (UTF-16LE Base64)".to_string());
                }
            }
        }
    }

    // Pass 3: [Convert]::FromBase64String('...') or atob('...')
    let b64_call_re = Regex::new(r#"(?i)(?:FromBase64String|atob)\s*\(\s*['"]([A-Za-z0-9+/=]{12,})['"]\s*\)"#).unwrap();
    for cap in b64_call_re.captures_iter(&current) {
        if let Some(b64) = cap.get(1) {
            if let Some(decoded) = decode_utf16le_or_utf8_b64(b64.as_str()) {
                appended_decodes.push(decoded);
                if !techniques.contains(&"FromBase64String / Base64 Decode".to_string()) {
                    techniques.push("FromBase64String / Base64 Decode".to_string());
                }
            }
        }
    }

    if !appended_decodes.is_empty() {
        passes += 1;
        for d in appended_decodes {
            current.push_str("\n--- [DECODED PAYLOAD] ---\n");
            current.push_str(&d);
        }
    }

    // Pass 4: Char-code arrays: [char]105+[char]101+[char]120 or String.fromCharCode(104,116,...)
    let charcode_re = Regex::new(r"(?i)(?:String\.fromCharCode\s*\(([0-9,\s]{6,})\))").unwrap();
    let mut char_decoded = Vec::new();
    for cap in charcode_re.captures_iter(&current) {
        if let Some(nums) = cap.get(1) {
            let s: String = nums
                .as_str()
                .split(',')
                .filter_map(|t| t.trim().parse::<u8>().ok())
                .map(|b| b as char)
                .collect();
            if s.len() >= 4 {
                char_decoded.push(s);
            }
        }
    }
    let ps_char_re = Regex::new(r"(?i)(?:\[char\]\s*(\d{2,3})\s*\+?\s*){4,}").unwrap();
    for m in ps_char_re.find_iter(&current) {
        let num_re = Regex::new(r"\d{2,3}").unwrap();
        let s: String = num_re
            .find_iter(m.as_str())
            .filter_map(|n| n.as_str().parse::<u8>().ok())
            .map(|b| b as char)
            .collect();
        if s.len() >= 4 {
            char_decoded.push(s);
        }
    }
    if !char_decoded.is_empty() {
        passes += 1;
        techniques.push("Char-Code Array Reconstruction".to_string());
        for s in char_decoded {
            current.push_str("\n--- [CHAR-DECODED] ---\n");
            current.push_str(&s);
        }
    }

    // Extract URLs and suspicious commands from deobfuscated text
    let url_re = Regex::new(r#"https?://[^\s'"<>)}\]]+"#).unwrap();
    let mut extracted_urls: Vec<String> = url_re
        .find_iter(&current)
        .map(|m| m.as_str().to_string())
        .collect();
    extracted_urls.sort();
    extracted_urls.dedup();

    let mut extracted_commands = Vec::new();
    let lower = current.to_ascii_lowercase();
    for kw in [
        "invoke-expression",
        "iex ",
        "downloadstring",
        "invoke-webrequest",
        "add-mppreference",
        "amsiinitfailed",
        "vssadmin",
        "schtasks",
        "certutil",
        "bitsadmin",
        "mshta",
        "rundll32",
        "reg add",
        "discord.com/api/webhooks",
        "api.telegram.org/bot",
        "login data",
    ] {
        if lower.contains(kw) {
            extracted_commands.push(kw.to_string());
        }
    }

    DeobfuscatedScript {
        source_file,
        pid,
        kind: kind.to_string(),
        passes,
        techniques,
        raw_preview: raw.chars().take(400).collect(),
        decoded_content: current.chars().take(8192).collect(),
        extracted_urls,
        extracted_commands,
    }
}

fn decode_utf16le_or_utf8_b64(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(trimmed))
        .ok()?;
    if bytes.is_empty() {
        return None;
    }
    // Heuristic: UTF-16LE has alternating zero high bytes for ASCII PowerShell scripts
    let looks_utf16 = bytes.len() >= 4
        && bytes.len() % 2 == 0
        && bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count() * 2 >= bytes.len() / 2;

    if looks_utf16 {
        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&u16s).ok()
    } else {
        let s = String::from_utf8_lossy(&bytes).to_string();
        if s.chars().filter(|c| !c.is_control() || c.is_whitespace()).count() * 10 >= s.len() * 7 {
            Some(s)
        } else {
            None
        }
    }
}
