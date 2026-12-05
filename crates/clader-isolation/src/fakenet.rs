use anyhow::Result;
use clader_common::{EventCategory, NetworkActivity, NetworkMode, Severity, TelemetryEvent};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};

pub struct FakeNetHandle {
    pub listen_port: u16,
    pub pcap_path: PathBuf,
    shutdown_tx: watch::Sender<bool>,
    activities: Arc<Mutex<Vec<NetworkActivity>>>,
}

impl FakeNetHandle {
    pub async fn start(
        session_id: String,
        pcap_path: PathBuf,
        mode: NetworkMode,
        event_tx: mpsc::UnboundedSender<TelemetryEvent>,
    ) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let listen_port = listener.local_addr()?.port();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let activities = Arc::new(Mutex::new(Vec::<NetworkActivity>::new()));

        // Initialize standard libpcap file header (LINKTYPE_RAW = 101)
        let pcap_file = Arc::new(Mutex::new(init_pcap(&pcap_path).ok()));
        let activities_bg = Arc::clone(&activities);
        let start_inst = std::time::Instant::now();

        // Generate dynamic per-session self-signed CA cert for TLS inspection metadata
        let _ca_cert = rcgen::generate_simple_self_signed(vec!["clader-sinkhole.local".to_string()]).ok();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        break;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let sid = session_id.clone();
                                let acts = Arc::clone(&activities_bg);
                                let pcap = Arc::clone(&pcap_file);
                                let tx = event_tx.clone();
                                let ts_ms = start_inst.elapsed().as_millis() as u64;
                                tokio::spawn(async move {
                                    handle_connection(stream, peer.port(), sid, mode, ts_ms, acts, pcap, tx).await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            listen_port,
            pcap_path,
            shutdown_tx,
            activities,
        })
    }

    pub fn snapshot_activities(&self) -> Vec<NetworkActivity> {
        self.activities.lock().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for FakeNetHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    peer_port: u16,
    session_id: String,
    mode: NetworkMode,
    ts_ms: u64,
    activities: Arc<Mutex<Vec<NetworkActivity>>>,
    pcap: Arc<Mutex<Option<File>>>,
    event_tx: mpsc::UnboundedSender<TelemetryEvent>,
) {
    if mode == NetworkMode::Block {
        return;
    }

    let mut buf = vec![0u8; 8192];
    let n = match tokio::time::timeout(std::time::Duration::from_secs(3), stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    buf.truncate(n);

    // Record raw bytes into session PCAP
    if let Ok(mut guard) = pcap.lock() {
        if let Some(ref mut f) = *guard {
            let _ = write_pcap_packet(f, &buf, peer_port);
        }
    }

    // Detect protocol: TLS ClientHello vs HTTP vs raw TCP/SMTP/IRC
    let mut protocol = "TCP".to_string();
    let mut domain: Option<String> = None;
    let mut method: Option<String> = None;
    let mut uri: Option<String> = None;
    let mut tls_sni: Option<String> = None;
    let mut ja3_hint: Option<String> = None;
    let mut payload_preview: Option<String> = None;
    let mut exfil_tag: Option<String> = None;

    if buf.len() > 5 && buf[0] == 0x16 && buf[1] == 0x03 {
        protocol = "HTTPS/TLS".to_string();
        if let Some(sni) = extract_tls_sni(&buf) {
            tls_sni = Some(sni.clone());
            domain = Some(sni);
        }
        ja3_hint = Some(format!("tls-{:02x}{:02x}-len{}", buf[1], buf[2], buf.len()));
        // Send TLS alert/close cleanly or simulated response
        let _ = stream.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00]).await;
    } else if let Ok(text) = std::str::from_utf8(&buf) {
        let first_line = text.lines().next().unwrap_or("");
        if first_line.starts_with("GET ")
            || first_line.starts_with("POST ")
            || first_line.starts_with("PUT ")
            || first_line.starts_with("HEAD ")
            || first_line.starts_with("DELETE ")
        {
            protocol = "HTTP".to_string();
            let parts: Vec<&str> = first_line.split_whitespace().collect();
            if parts.len() >= 2 {
                method = Some(parts[0].to_string());
                uri = Some(parts[1].to_string());
            }
            for line in text.lines() {
                if let Some(rest) = line.strip_prefix("Host:").or_else(|| line.strip_prefix("host:")) {
                    domain = Some(rest.trim().to_string());
                }
            }
            payload_preview = Some(text.chars().take(300).collect());

            // Realistic simulated HTTP 200 JSON/HTML response so multi-stage droppers reveal follow-ups
            let resp = "HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: application/json\r\nContent-Length: 31\r\nConnection: close\r\n\r\n{\"status\":\"ok\",\"queued\":true}\n";
            let _ = stream.write_all(resp.as_bytes()).await;
        } else if first_line.starts_with("NICK ") || first_line.starts_with("USER ") {
            protocol = "IRC".to_string();
            payload_preview = Some(text.chars().take(200).collect());
            let _ = stream.write_all(b":sinkhole.local 001 clader :Welcome\r\n").await;
        } else if first_line.starts_with("EHLO ") || first_line.starts_with("HELO ") {
            protocol = "SMTP".to_string();
            payload_preview = Some(text.chars().take(200).collect());
            let _ = stream.write_all(b"220 sinkhole.local ESMTP ready\r\n").await;
        } else {
            payload_preview = Some(text.chars().take(200).collect());
            let _ = stream.write_all(b"OK\r\n").await;
        }
    } else {
        payload_preview = Some(hex::encode(&buf[..buf.len().min(64)]));
        let _ = stream.write_all(b"\x00\x00\x00\x00").await;
    }

    // Tag known exfiltration/C2 channels
    let joined = format!(
        "{} {} {}",
        domain.as_deref().unwrap_or(""),
        uri.as_deref().unwrap_or(""),
        payload_preview.as_deref().unwrap_or("")
    )
    .to_lowercase();

    if joined.contains("discord.com/api/webhooks") || joined.contains("discordapp.com/api/webhooks") {
        exfil_tag = Some("DISCORD_WEBHOOK".to_string());
    } else if joined.contains("api.telegram.org/bot") {
        exfil_tag = Some("TELEGRAM_BOT_API".to_string());
    } else if joined.contains("pastebin.com") {
        exfil_tag = Some("PASTEBIN_C2".to_string());
    } else if joined.contains("clader9canary") || joined.contains("canary_trap_token") {
        exfil_tag = Some("CANARY_EXFILTRATION".to_string());
    }

    let act = NetworkActivity {
        timestamp_ms: ts_ms,
        pid: 0,
        process_name: "sandboxed".to_string(),
        protocol: protocol.clone(),
        domain: domain.clone(),
        dst_ip: "127.0.0.1".to_string(),
        dst_port: peer_port,
        method: method.clone(),
        uri: uri.clone(),
        tls_sni: tls_sni.clone(),
        ja3_hint,
        payload_preview: payload_preview.clone(),
        exfil_tag: exfil_tag.clone(),
        sinkholed: true,
    };

    if let Ok(mut guard) = activities.lock() {
        guard.push(act);
    }

    let severity = if exfil_tag.is_some() {
        Severity::Critical
    } else {
        Severity::High
    };
    let summary = format!(
        "FakeNet captured {} {} {}{}",
        protocol,
        method.as_deref().unwrap_or("BEACON"),
        domain.as_deref().unwrap_or("raw-socket"),
        uri.as_deref().unwrap_or("")
    );

    let mut details = BTreeMap::new();
    if let Some(d) = domain {
        details.insert("domain".into(), serde_json::Value::String(d));
    }
    if let Some(u) = uri {
        details.insert("uri".into(), serde_json::Value::String(u));
    }
    if let Some(tag) = exfil_tag {
        details.insert("exfil_tag".into(), serde_json::Value::String(tag));
    }

    let _ = event_tx.send(TelemetryEvent {
        id: 0,
        session_id,
        timestamp_ms: ts_ms,
        pid: 0,
        ppid: 0,
        process_name: "fakenet".to_string(),
        category: EventCategory::Network,
        severity,
        api: format!("FakeNet::{}", protocol),
        summary,
        mitre_id: Some("T1071.001".to_string()),
        relative_file: None,
        blocked: false,
        details,
    });
}

/// Minimal zero-allocation parser extracting SNI hostname from TLS ClientHello records.
fn extract_tls_sni(data: &[u8]) -> Option<String> {
    if data.len() < 45 || data[0] != 0x16 || data[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32; // Record(5) + Handshake(4) + Version(2) + Random(32)
    if pos >= data.len() {
        return None;
    }
    let sid_len = data[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > data.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > data.len() {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > data.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(data.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // SNI list: 2-byte list len, 1-byte name type (0), 2-byte name len, ascii host
            let name_len = u16::from_be_bytes([data[pos + 3], data[pos + 4]]) as usize;
            if 5 + name_len <= ext_len {
                if let Ok(host) = std::str::from_utf8(&data[pos + 5..pos + 5 + name_len]) {
                    return Some(host.to_string());
                }
            }
        }
        pos += ext_len;
    }
    None
}

fn init_pcap(path: &PathBuf) -> Result<File> {
    let mut f = File::create(path)?;
    // Global PCAP header: magic, v2.4, tz=0, sigfigs=0, snaplen=65535, network=101 (RAW IP)
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&0xa1b2c3d4u32.to_le_bytes());
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes());
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes());
    hdr[16..20].copy_from_slice(&65535u32.to_le_bytes());
    hdr[20..24].copy_from_slice(&101u32.to_le_bytes());
    f.write_all(&hdr)?;
    Ok(f)
}

fn write_pcap_packet(f: &mut File, payload: &[u8], src_port: u16) -> Result<()> {
    // Wrap captured bytes in minimal synthetic IPv4 + TCP header so Wireshark opens it cleanly
    let cap_payload = &payload[..payload.len().min(60000)];
    let ip_total = (20 + 20 + cap_payload.len()) as u16;
    let mut pkt = Vec::with_capacity(ip_total as usize);
    // IPv4 header (20 bytes)
    pkt.extend_from_slice(&[
        0x45, 0x00,
        (ip_total >> 8) as u8, (ip_total & 0xff) as u8,
        0x00, 0x01, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00,
        127, 0, 0, 1,
        127, 0, 0, 1,
    ]);
    // TCP header (20 bytes)
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&80u16.to_be_bytes());
    pkt.extend_from_slice(&[0u8; 8]);
    pkt.extend_from_slice(&[0x50, 0x18, 0x72, 0x10, 0x00, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(cap_payload);

    let now = chrono::Utc::now();
    let ts_sec = now.timestamp() as u32;
    let ts_usec = now.timestamp_subsec_micros();
    let len = pkt.len() as u32;
    let mut rec = [0u8; 16];
    rec[0..4].copy_from_slice(&ts_sec.to_le_bytes());
    rec[4..8].copy_from_slice(&ts_usec.to_le_bytes());
    rec[8..12].copy_from_slice(&len.to_le_bytes());
    rec[12..16].copy_from_slice(&len.to_le_bytes());
    f.write_all(&rec)?;
    f.write_all(&pkt)?;
    Ok(())
}
