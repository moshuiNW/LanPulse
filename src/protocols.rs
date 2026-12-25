use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Default)]
pub struct MulticastDiscovery {
    pub hostnames: HashMap<Ipv4Addr, String>,
    pub upnp_info: HashMap<Ipv4Addr, String>,
    pub services: HashMap<Ipv4Addr, Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct MulticastHit {
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub upnp_info: Option<String>,
    pub services: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct TlsCertInfo {
    pub subject: String,
    pub is_self_signed: bool,
    pub expired: bool,
    pub expires_soon: bool,
}

/// Decodes raw HTTP response bytes with UTF-8 / Windows GBK (CP936) fallback and panic-free header slicing.
pub fn extract_http_info_bytes(raw: &[u8]) -> (Option<String>, Option<String>) {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| p + 2))
        .unwrap_or(raw.len());

    let header_bytes = &raw[..header_end];
    let body_bytes = &raw[header_end..];

    let mut server = None;
    let mut is_gbk = false;
    for line in header_bytes.split(|&b| b == b'\n') {
        let trimmed = trim_ascii_bytes(line);
        if trimmed.is_empty() {
            break;
        }
        if trimmed
            .get(..7)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"server:"))
        {
            let val = String::from_utf8_lossy(trim_ascii_bytes(&trimmed[7..]))
                .trim()
                .to_string();
            if !val.is_empty() {
                server = Some(val);
            }
        } else if trimmed
            .get(..13)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"content-type:"))
        {
            let ct = String::from_utf8_lossy(&trimmed[13..]).to_ascii_lowercase();
            if ct.contains("gbk") || ct.contains("gb2312") || ct.contains("gb18030") {
                is_gbk = true;
            }
        }
    }

    if !is_gbk {
        let probe_len = body_bytes.len().min(1024);
        let probe = String::from_utf8_lossy(&body_bytes[..probe_len]).to_ascii_lowercase();
        if probe.contains("charset=gb")
            || probe.contains("charset=\"gb")
            || probe.contains("charset='gb")
        {
            is_gbk = true;
        }
    }

    let body_text = if is_gbk || std::str::from_utf8(body_bytes).is_err() {
        decode_gbk_or_lossy(body_bytes)
    } else {
        String::from_utf8_lossy(body_bytes).into_owned()
    };

    let title = extract_html_title(&body_text);
    (server, title)
}

#[allow(dead_code)]
pub fn extract_http_info(response: &str) -> (Option<String>, Option<String>) {
    extract_http_info_bytes(response.as_bytes())
}

fn trim_ascii_bytes(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[cfg(windows)]
pub fn decode_gbk_or_lossy(bytes: &[u8]) -> String {
    #[link(name = "kernel32")]
    extern "system" {
        fn MultiByteToWideChar(
            code_page: u32,
            dw_flags: u32,
            lp_multi_byte_str: *const u8,
            cb_multi_byte: i32,
            lp_wide_char_str: *mut u16,
            cch_wide_char: i32,
        ) -> i32;
    }

    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(valid) = std::str::from_utf8(bytes) {
        return valid.to_string();
    }
    unsafe {
        let len = MultiByteToWideChar(
            936,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if len > 0 {
            let mut wide = vec![0u16; len as usize];
            let written = MultiByteToWideChar(
                936,
                0,
                bytes.as_ptr(),
                bytes.len() as i32,
                wide.as_mut_ptr(),
                len,
            );
            if written > 0 {
                return String::from_utf16_lossy(&wide[..written as usize]);
            }
        }
    }
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(not(windows))]
pub fn decode_gbk_or_lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn extract_html_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start_tag = lower.find("<title")?;
    let after_tag = &html[start_tag..];
    let after_tag_low = &lower[start_tag..];
    let gt = after_tag_low.find('>')?;
    let content_start = gt + 1;
    let end_rel = after_tag_low[content_start..].find("</title>")?;
    let raw = &after_tag[content_start..content_start + end_rel];
    let unescaped = raw
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ");
    let cleaned: String = unescaped
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(72)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// Reads HTTP Server header and HTML `<title>` with a strict total wall-clock deadline
/// so slow-drip servers can never stall a worker thread.
pub fn read_http_info_from_stream(
    stream: &mut TcpStream,
    ip: Ipv4Addr,
    timeout: Duration,
) -> (Option<String>, Option<String>) {
    if stream.set_read_timeout(Some(timeout)).is_err()
        || stream.set_write_timeout(Some(timeout)).is_err()
    {
        return (None, None);
    }
    let req = format!(
        "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: LanPulse/2.0\r\nConnection: close\r\n\r\n",
        ip
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return (None, None);
    }
    let mut buf = [0u8; 6144];
    let mut total = 0usize;
    let deadline = Instant::now() + timeout;
    while total < buf.len() {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remain));
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                // Early exit once </title> is already captured
                if buf[..total]
                    .windows(8)
                    .any(|w| w.eq_ignore_ascii_case(b"</title>"))
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if total == 0 {
        return (None, None);
    }
    extract_http_info_bytes(&buf[..total])
}

/// Lightweight built-in LAN Web/Service fingerprint matcher (zero external dependencies).
pub fn match_web_fingerprint(
    http_server: Option<&str>,
    http_title: Option<&str>,
    tls_subject: Option<&str>,
    upnp_info: Option<&str>,
    snmp_info: Option<&str>,
) -> Option<&'static str> {
    let combined = format!(
        "{} {} {} {} {}",
        http_server.unwrap_or(""),
        http_title.unwrap_or(""),
        tls_subject.unwrap_or(""),
        upnp_info.unwrap_or(""),
        snmp_info.unwrap_or(""),
    )
    .to_ascii_lowercase();
    if combined.trim().is_empty() {
        return None;
    }

    const RULES: &[(&[&str], &str)] = &[
        (&["immortalwrt"], "ImmortalWrt"),
        (&["openwrt", "luci", "uhttpd"], "OpenWrt / LuCI"),
        (&["ikuai", "爱快"], "iKuai 爱快路由"),
        (&["synology", "diskstation", "dsm"], "Synology DSM NAS"),
        (&["qnap", "qts", "quts"], "QNAP NAS"),
        (&["truenas", "freenas"], "TrueNAS"),
        (&["unraid"], "Unraid NAS"),
        (&["fnos", "飞牛"], "飞牛 fnOS NAS"),
        (&["proxmox", "pve"], "Proxmox VE"),
        (&["esxi", "vmware"], "VMware ESXi"),
        (&["mikrotik", "routeros"], "MikroTik RouterOS"),
        (&["unifi", "ubnt", "ubiquiti"], "Ubiquiti UniFi"),
        (&["opnsense"], "OPNsense 防火墙"),
        (&["pfsense"], "pfSense 防火墙"),
        (&["hikvision", "dnvrs", "app-webs"], "海康威视摄像头/NVR"),
        (&["dahua", "大华"], "大华安防设备"),
        (&["onvif"], "ONVIF 摄像头"),
        (&["asuswrt", "rt-ax", "rt-ac"], "ASUS 华硕路由"),
        (&["tp-link", "tplink", "tl-"], "TP-Link 路由/交换机"),
        (&["home assistant"], "Home Assistant"),
        (&["adguard home"], "AdGuard Home"),
        (&["pi-hole", "pihole"], "Pi-hole DNS"),
        (&["portainer"], "Portainer Docker UI"),
        (&["grafana"], "Grafana 监控"),
        (&["jellyfin"], "Jellyfin 媒体服"),
        (&["plex"], "Plex 媒体服"),
        (&["gitea"], "Gitea Git"),
        (&["gitlab"], "GitLab"),
        (&["cockpit"], "Linux Cockpit"),
        (&["microsoft-iis"], "Windows IIS"),
        (&["cups", "laserjet", "epson", "brother", "hp officejet"], "网络打印机 WebUI"),
    ];

    for (keywords, label) in RULES {
        if keywords.iter().any(|kw| combined.contains(kw)) {
            return Some(label);
        }
    }
    None
}

/// Reads a single-line service banner (SSH / FTP / SMTP / RTSP).
pub fn read_service_banner(
    stream: &mut TcpStream,
    port: u16,
    timeout: Duration,
) -> Option<String> {
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;

    if port == 554 {
        let _ = stream.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n");
    }

    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    let line = text
        .lines()
        .find(|l| !l.trim().is_empty())?
        .trim();
    match port {
        22 => {
            if line.starts_with("SSH-") {
                Some(line.chars().take(80).collect())
            } else {
                None
            }
        }
        21 | 25 => {
            if line.starts_with("220") {
                Some(line.chars().take(80).collect())
            } else {
                None
            }
        }
        554 => {
            if line.starts_with("RTSP/") {
                for l in text.lines() {
                    let lt = l.trim();
                    if lt
                        .as_bytes()
                        .get(..7)
                        .is_some_and(|b| b.eq_ignore_ascii_case(b"server:"))
                    {
                        let val = lt[7..].trim();
                        if !val.is_empty() {
                            return Some(format!(
                                "RTSP ({})",
                                val.chars().take(60).collect::<String>()
                            ));
                        }
                    }
                }
                Some(line.chars().take(60).collect())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Probes HTTPS (443/8443) with a minimal TLS 1.2 ClientHello (sending real SNI hostname when known)
/// and extracts X.509 Subject CN/O, self-signed status, and certificate expiration flags.
pub fn probe_tls_cert_info(
    stream: &mut TcpStream,
    sni_host: Option<&str>,
    ip: Ipv4Addr,
    timeout: Duration,
) -> Option<TlsCertInfo> {
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;

    let sni = sni_host
        .map(str::trim)
        .filter(|h| !h.is_empty() && h.parse::<Ipv4Addr>().is_err())
        .unwrap_or("");
    let _ = ip;
    let hello = build_tls_client_hello(sni);
    stream.write_all(&hello).ok()?;

    let mut raw = Vec::with_capacity(8192);
    let mut chunk = [0u8; 2048];
    let deadline = Instant::now() + timeout;
    while raw.len() < 16384 {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remain));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(info) = parse_tls_server_cert_details(&raw) {
                    return Some(info);
                }
            }
            Err(_) => break,
        }
    }
    parse_tls_server_cert_details(&raw)
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x4C, 0x50, 0x02, 0x00, 0x03, 0x04, 0x05, 0x06]);
    body.extend_from_slice(&[0x11; 24]);
    body.push(0x00);
    let ciphers: &[u16] = &[
        0xC02F, 0xC030, 0xC02B, 0xCCA8, 0x009C, 0x002F, 0x0035,
    ];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for &c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[0x01, 0x00]);

    let mut exts = Vec::new();
    exts.extend_from_slice(&[0x00, 0x0A, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18]);
    exts.extend_from_slice(&[0x00, 0x0B, 0x00, 0x02, 0x01, 0x00]);
    exts.extend_from_slice(&[
        0x00, 0x0D, 0x00, 0x0C, 0x00, 0x0A, 0x04, 0x03, 0x04, 0x01, 0x05, 0x01, 0x02, 0x01, 0x08,
        0x04,
    ]);
    if !sni.is_empty() && sni.parse::<Ipv4Addr>().is_err() && sni.len() <= 253 {
        let name = sni.as_bytes();
        let list_len = (name.len() + 3) as u16;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(name.len() as u16).to_be_bytes());
        exts.extend_from_slice(name);
    }

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(hs_len + 4);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(hs.len() + 5);
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Extracts the leaf X.509 certificate from TLS Handshake records and parses Subject, self-signed & expiry.
pub fn parse_tls_server_cert_details(raw: &[u8]) -> Option<TlsCertInfo> {
    let mut hs_buf = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= raw.len() {
        let content_type = raw[pos];
        let rec_len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
        pos += 5;
        if pos + rec_len > raw.len() {
            if content_type == 0x16 {
                hs_buf.extend_from_slice(&raw[pos..]);
            }
            break;
        }
        if content_type == 0x16 {
            hs_buf.extend_from_slice(&raw[pos..pos + rec_len]);
        }
        pos += rec_len;
    }

    let mut hpos = 0usize;
    while hpos + 4 <= hs_buf.len() {
        let msg_type = hs_buf[hpos];
        let msg_len = ((hs_buf[hpos + 1] as usize) << 16)
            | ((hs_buf[hpos + 2] as usize) << 8)
            | (hs_buf[hpos + 3] as usize);
        hpos += 4;
        if msg_type == 0x0B {
            if hpos + 6 > hs_buf.len() {
                return None;
            }
            let cert_len = ((hs_buf[hpos + 3] as usize) << 16)
                | ((hs_buf[hpos + 4] as usize) << 8)
                | (hs_buf[hpos + 5] as usize);
            let cert_start = hpos + 6;
            if cert_start + cert_len > hs_buf.len() {
                return None;
            }
            let der = &hs_buf[cert_start..cert_start + cert_len];
            return extract_x509_details(der);
        }
        if hpos + msg_len > hs_buf.len() {
            break;
        }
        hpos += msg_len;
    }
    None
}

fn extract_x509_details(der: &[u8]) -> Option<TlsCertInfo> {
    let cns = find_all_oid_strings(der, &[0x06, 0x03, 0x55, 0x04, 0x03]);
    let orgs = find_all_oid_strings(der, &[0x06, 0x03, 0x55, 0x04, 0x0A]);
    let subj_cn = cns.last().cloned();
    let subj_org = orgs.last().cloned();
    let is_self_signed = cns.len() >= 2 && cns.first() == cns.last();

    let subject = match (subj_cn, subj_org) {
        (Some(c), Some(o)) if !c.eq_ignore_ascii_case(&o) => format!("{} ({})", c, o),
        (Some(c), _) => c,
        (None, Some(o)) => o,
        (None, None) => return None,
    };

    let (expired, expires_soon) = check_x509_validity(der);
    Some(TlsCertInfo {
        subject,
        is_self_signed,
        expired,
        expires_soon,
    })
}

fn find_all_oid_strings(der: &[u8], oid_tlv: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + oid_tlv.len() + 2 <= der.len() {
        if &der[i..i + oid_tlv.len()] == oid_tlv {
            let val_pos = i + oid_tlv.len();
            let tag = der[val_pos];
            if matches!(tag, 0x0C | 0x13 | 0x14 | 0x16) {
                if let Some((len, hdr_len)) = read_asn1_len(&der[val_pos + 1..]) {
                    let s_start = val_pos + 1 + hdr_len;
                    if len > 0 && len <= 128 && s_start + len <= der.len() {
                        let s = String::from_utf8_lossy(&der[s_start..s_start + len])
                            .trim()
                            .to_string();
                        if !s.is_empty() && s.chars().all(|c| !c.is_control()) {
                            out.push(s);
                        }
                    }
                }
            }
            i += oid_tlv.len();
        } else {
            i += 1;
        }
    }
    out
}

/// Scans ASN.1 DER for the Validity SEQUENCE (`0x30 len [UTCTime/GeneralizedTime, UTCTime/GeneralizedTime]`)
/// and checks whether `notAfter` is already expired or expiring within 30 days.
fn check_x509_validity(der: &[u8]) -> (bool, bool) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if now_secs <= 0 {
        return (false, false);
    }

    let mut i = 0usize;
    while i + 20 < der.len() {
        if der[i] == 0x30 {
            if let Some((seq_len, hdr_len)) = read_asn1_len(&der[i + 1..]) {
                let inner_start = i + 1 + hdr_len;
                if (24..=40).contains(&seq_len) && inner_start + seq_len <= der.len() {
                    let inner = &der[inner_start..inner_start + seq_len];
                    if let Some((_not_before, used)) = parse_asn1_time(inner) {
                        if let Some((not_after, _)) = parse_asn1_time(&inner[used..]) {
                            let expired = now_secs > not_after;
                            let expires_soon = !expired && (not_after - now_secs) < 30 * 86_400;
                            return (expired, expires_soon);
                        }
                    }
                }
            }
        }
        i += 1;
    }
    (false, false)
}

fn parse_asn1_time(buf: &[u8]) -> Option<(i64, usize)> {
    let tag = *buf.first()?;
    let (len, hdr_len) = read_asn1_len(buf.get(1..)?)?;
    let start = 1 + hdr_len;
    let slice = buf.get(start..start + len)?;
    let s = std::str::from_utf8(slice).ok()?;
    let (year, rest) = match tag {
        0x17 if len >= 13 && s.ends_with('Z') => {
            let yy: i64 = s.get(0..2)?.parse().ok()?;
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (y, &s[2..])
        }
        0x18 if len >= 15 && s.ends_with('Z') => {
            let y: i64 = s.get(0..4)?.parse().ok()?;
            (y, &s[4..])
        }
        _ => return None,
    };
    let month: i64 = rest.get(0..2)?.parse().ok()?;
    let day: i64 = rest.get(2..4)?.parse().ok()?;
    let hour: i64 = rest.get(4..6)?.parse().ok()?;
    let min: i64 = rest.get(6..8)?.parse().ok()?;
    let sec: i64 = rest.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let unix = days * 86_400 + hour * 3600 + min * 60 + sec;
    Some((unix, start + len))
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn read_asn1_len(buf: &[u8]) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    if first < 0x80 {
        Some((first as usize, 1))
    } else if first == 0x81 && buf.len() >= 2 {
        Some((buf[1] as usize, 2))
    } else if first == 0x82 && buf.len() >= 3 {
        Some((u16::from_be_bytes([buf[1], buf[2]]) as usize, 3))
    } else {
        None
    }
}

/// Probes SMB2 (port 445) with NTLMSSP Negotiate to extract Windows NetBIOS/DNS computer name
/// and domain name from the NTLM Type 2 Challenge (works even when NetBIOS UDP 137 is blocked).
pub fn probe_smb_ntlm_info(stream: &mut TcpStream, timeout: Duration) -> Option<String> {
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;

    let smb2_neg: [u8; 106] = [
        0x00, 0x00, 0x00, 0x66,
        0xFE, b'S', b'M', b'B',
        0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x24, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x02,
    ];
    stream.write_all(&smb2_neg).ok()?;
    let mut resp = [0u8; 2048];
    let n = stream.read(&mut resp).ok()?;
    if n < 68 || &resp[4..8] != b"\xFESMB" {
        return None;
    }

    let ntlm_type1: [u8; 32] = [
        b'N', b'T', b'L', b'M', b'S', b'S', b'P', 0x00,
        0x01, 0x00, 0x00, 0x00,
        0x07, 0x82, 0x08, 0xA2,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let spnego_blob = wrap_spnego_ntlm(&ntlm_type1);
    let body_len = 24 + spnego_blob.len();
    let smb_len = 64 + body_len;

    let mut pkt = Vec::with_capacity(4 + smb_len);
    pkt.extend_from_slice(&(smb_len as u32).to_be_bytes());
    pkt.extend_from_slice(b"\xFESMB");
    pkt.extend_from_slice(&64u16.to_le_bytes());
    pkt.extend_from_slice(&0u16.to_le_bytes());
    pkt.extend_from_slice(&0u32.to_le_bytes());
    pkt.extend_from_slice(&1u16.to_le_bytes());
    pkt.extend_from_slice(&1u16.to_le_bytes());
    pkt.extend_from_slice(&0u32.to_le_bytes());
    pkt.extend_from_slice(&0u32.to_le_bytes());
    pkt.extend_from_slice(&1u64.to_le_bytes());
    pkt.extend_from_slice(&0u32.to_le_bytes());
    pkt.extend_from_slice(&0u32.to_le_bytes());
    pkt.extend_from_slice(&0u64.to_le_bytes());
    pkt.extend_from_slice(&[0u8; 16]);
    pkt.extend_from_slice(&25u16.to_le_bytes());
    pkt.push(0x00);
    pkt.push(0x01);
    pkt.extend_from_slice(&0u32.to_le_bytes());
    pkt.extend_from_slice(&0u32.to_le_bytes());
    pkt.extend_from_slice(&(88u16).to_le_bytes());
    pkt.extend_from_slice(&(spnego_blob.len() as u16).to_le_bytes());
    pkt.extend_from_slice(&0u64.to_le_bytes());
    pkt.extend_from_slice(&spnego_blob);

    stream.write_all(&pkt).ok()?;
    let n2 = stream.read(&mut resp).ok()?;
    parse_ntlm_challenge_info(&resp[..n2])
}

fn wrap_spnego_ntlm(ntlm: &[u8]) -> Vec<u8> {
    let spnego_oid = [0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
    let ntlm_oid = [0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A];

    let mech_types = der_tlv(0xA0, &der_tlv(0x30, &ntlm_oid));
    let mech_token = der_tlv(0xA2, &der_tlv(0x04, ntlm));
    let mut seq = Vec::new();
    seq.extend_from_slice(&mech_types);
    seq.extend_from_slice(&mech_token);
    let neg_init = der_tlv(0xA0, &der_tlv(0x30, &seq));
    let mut app = Vec::new();
    app.extend_from_slice(&spnego_oid);
    app.extend_from_slice(&neg_init);
    der_tlv(0x60, &app)
}

fn der_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(tag);
    if payload.len() < 0x80 {
        out.push(payload.len() as u8);
    } else if payload.len() < 0x100 {
        out.push(0x81);
        out.push(payload.len() as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Parses NTLMSSP Type 2 Challenge embedded in an SMB2 Session Setup response.
pub fn parse_ntlm_challenge_info(buf: &[u8]) -> Option<String> {
    let start = buf.windows(8).position(|w| w == b"NTLMSSP\0")?;
    let ntlm = &buf[start..];
    if ntlm.len() < 48 {
        return None;
    }
    let msg_type = u32::from_le_bytes([ntlm[8], ntlm[9], ntlm[10], ntlm[11]]);
    if msg_type != 2 {
        return None;
    }
    let info_len = u16::from_le_bytes([ntlm[40], ntlm[41]]) as usize;
    let info_off = u32::from_le_bytes([ntlm[44], ntlm[45], ntlm[46], ntlm[47]]) as usize;
    if info_off + info_len > ntlm.len() || info_len < 4 {
        return None;
    }

    let mut nb_comp = None;
    let mut nb_dom = None;
    let mut dns_comp = None;
    let mut pos = info_off;
    let end = info_off + info_len;
    while pos + 4 <= end {
        let av_id = u16::from_le_bytes([ntlm[pos], ntlm[pos + 1]]);
        let av_len = u16::from_le_bytes([ntlm[pos + 2], ntlm[pos + 3]]) as usize;
        pos += 4;
        if av_id == 0 || pos + av_len > end {
            break;
        }
        let val = decode_utf16le(&ntlm[pos..pos + av_len]);
        match av_id {
            1 => nb_comp = Some(val),
            2 => nb_dom = Some(val),
            3 => dns_comp = Some(val),
            _ => {}
        }
        pos += av_len;
    }

    let name = dns_comp.or(nb_comp)?;
    if let Some(dom) = nb_dom {
        if !dom.is_empty() && !dom.eq_ignore_ascii_case(&name) {
            return Some(format!("{}\\{}", dom, name));
        }
    }
    Some(name)
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let u16s: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&u16s).trim().to_string()
}

/// Runs SSDP/UPnP, mDNS/DNS-SD, and WS-Discovery concurrently with Stage 1 (zero barrier!),
/// honoring `cancel` every ~60ms, binding explicit `IP_MULTICAST_IF` for multi-NIC Windows hosts,
/// fetching UPnP XMLs in parallel, and streaming every discovery hit immediately via `on_hit`.
pub fn run_multicast_streaming<F>(
    local_ip: Option<Ipv4Addr>,
    fetch_upnp_xml: bool,
    cancel: &AtomicBool,
    on_hit: F,
) where
    F: Fn(MulticastHit) + Sync,
{
    let on_hit_ref = &on_hit;
    std::thread::scope(|s| {
        s.spawn(move || discover_ssdp_upnp_streaming(local_ip, 650, fetch_upnp_xml, cancel, on_hit_ref));
        s.spawn(move || discover_mdns_streaming(local_ip, 700, cancel, on_hit_ref));
        s.spawn(move || discover_ws_discovery_streaming(local_ip, 600, cancel, on_hit_ref));
    });
}

fn bind_multicast_udp(local_ip: Option<Ipv4Addr>, group: Ipv4Addr) -> Option<UdpSocket> {
    let sock = if let Some(lip) = local_ip {
        UdpSocket::bind(SocketAddrV4::new(lip, 0)).or_else(|_| UdpSocket::bind("0.0.0.0:0"))
    } else {
        UdpSocket::bind("0.0.0.0:0")
    }
    .ok()?;

    let iface = local_ip.unwrap_or(Ipv4Addr::UNSPECIFIED);
    let _ = sock.join_multicast_v4(&group, &iface);
    set_multicast_outbound_if(&sock, local_ip);
    Some(sock)
}

#[cfg(windows)]
fn set_multicast_outbound_if(sock: &UdpSocket, local_ip: Option<Ipv4Addr>) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IP_MULTICAST_IF, SOCKET,
    };
    if let Some(lip) = local_ip {
        let addr_be: u32 = u32::from_ne_bytes(lip.octets());
        unsafe {
            setsockopt(
                sock.as_raw_socket() as SOCKET,
                IPPROTO_IP as i32,
                IP_MULTICAST_IF as i32,
                &addr_be as *const u32 as *const u8,
                std::mem::size_of::<u32>() as i32,
            );
        }
    }
}

#[cfg(not(windows))]
fn set_multicast_outbound_if(_sock: &UdpSocket, _local_ip: Option<Ipv4Addr>) {}

fn discover_ssdp_upnp_streaming<F>(
    local_ip: Option<Ipv4Addr>,
    window_ms: u64,
    fetch_xml: bool,
    cancel: &AtomicBool,
    on_hit: &F,
) where
    F: Fn(MulticastHit) + Sync,
{
    let group = Ipv4Addr::new(239, 255, 255, 250);
    let Some(sock) = bind_multicast_udp(local_ip, group) else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(60)));

    let req = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 1\r\n",
        "ST: ssdp:all\r\n\r\n"
    );
    let _ = sock.send_to(req.as_bytes(), "239.255.255.250:1900");

    let deadline = Instant::now() + Duration::from_millis(window_ms);
    let mut buf = [0u8; 2048];
    let mut seen_srv: HashSet<Ipv4Addr> = HashSet::new();
    let mut locations: HashMap<Ipv4Addr, String> = HashMap::new();

    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                let ip = *src.ip();
                let text = String::from_utf8_lossy(&buf[..n]);
                let mut srv = None;
                for line in text.lines() {
                    let t = line.trim();
                    if t.as_bytes()
                        .get(..7)
                        .is_some_and(|b| b.eq_ignore_ascii_case(b"server:"))
                    {
                        let v = t[7..].trim();
                        if !v.is_empty() {
                            srv = Some(v.chars().take(72).collect::<String>());
                        }
                    } else if t
                        .as_bytes()
                        .get(..9)
                        .is_some_and(|b| b.eq_ignore_ascii_case(b"location:"))
                    {
                        let loc = t[9..].trim();
                        if loc.starts_with("http://") {
                            locations.entry(ip).or_insert_with(|| loc.to_string());
                        }
                    }
                }
                if let Some(s) = srv {
                    if seen_srv.insert(ip) {
                        on_hit(MulticastHit {
                            ip,
                            hostname: None,
                            upnp_info: Some(s),
                            services: Vec::new(),
                        });
                    }
                }
            }
            _ => continue,
        }
    }

    // Fetch up to 12 UPnP XML descriptions IN PARALLEL (max 6 concurrent threads) instead of serially!
    if fetch_xml && !cancel.load(Ordering::Relaxed) && !locations.is_empty() {
        let items: Vec<(Ipv4Addr, String)> = locations.into_iter().take(12).collect();
        for batch in items.chunks(6) {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            std::thread::scope(|s| {
                for (ip, url) in batch {
                    let ip = *ip;
                    let url = url.as_str();
                    s.spawn(move || {
                        if cancel.load(Ordering::Relaxed) {
                            return;
                        }
                        if let Some(xml_info) = fetch_upnp_xml_summary(url) {
                            on_hit(MulticastHit {
                                ip,
                                hostname: None,
                                upnp_info: Some(xml_info),
                                services: Vec::new(),
                            });
                        }
                    });
                }
            });
        }
    }
}

fn fetch_upnp_xml_summary(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (ip_str, port) = match host_port.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (host_port, 80u16),
    };
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(200)).ok()?;
    let _ = stream.set_write_timeout(Some(Duration::from_millis(180)));
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, host_port
    );
    stream.write_all(req.as_bytes()).ok()?;

    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    let deadline = Instant::now() + Duration::from_millis(350);
    while total < buf.len() {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        let _ = stream.set_read_timeout(Some(remain));
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf[..total]);
    let friendly = extract_xml_tag(&text, "friendlyName");
    let model = extract_xml_tag(&text, "modelName");
    let mfr = extract_xml_tag(&text, "manufacturer");
    let mut parts = Vec::new();
    if let Some(f) = friendly {
        parts.push(f);
    }
    if let Some(m) = model {
        if !parts.iter().any(|p| p.contains(&m)) {
            parts.push(m);
        }
    }
    if parts.is_empty() {
        if let Some(mf) = mfr {
            parts.push(mf);
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" · "))
    }
}

/// Case-insensitive, namespace- and attribute-tolerant XML tag extractor.
pub fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let tag_low = tag.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&tag_low) {
        let pos = search_from + rel;
        search_from = pos + tag_low.len();
        if pos == 0 {
            continue;
        }
        let prev = lower.as_bytes()[pos - 1];
        // Match `<tag` or `<ns:tag`
        if prev != b'<' && prev != b':' {
            continue;
        }
        let after_idx = pos + tag_low.len();
        let next_b = lower.as_bytes().get(after_idx).copied().unwrap_or(0);
        if next_b != b'>' && !next_b.is_ascii_whitespace() {
            continue;
        }
        let gt_rel = lower[after_idx..].find('>')?;
        let val_start = after_idx + gt_rel + 1;
        let close_needle = format!("{}>", tag_low);
        // Find matching closing `</...tag>`
        let mut close_pos = val_start;
        while let Some(crel) = lower[close_pos..].find(&close_needle) {
            let cidx = close_pos + crel;
            if cidx >= 2 {
                let prefix = &lower[val_start..cidx];
                if let Some(lt) = prefix.rfind("</") {
                    let val = xml[val_start..val_start + lt].trim();
                    if !val.is_empty() {
                        return Some(val.chars().take(48).collect());
                    }
                    break;
                }
            }
            close_pos = cidx + close_needle.len();
        }
    }
    None
}

fn discover_mdns_streaming<F>(
    local_ip: Option<Ipv4Addr>,
    window_ms: u64,
    cancel: &AtomicBool,
    on_hit: &F,
) where
    F: Fn(MulticastHit) + Sync,
{
    let group = Ipv4Addr::new(224, 0, 0, 251);
    let Some(sock) = bind_multicast_udp(local_ip, group) else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(60)));

    let queries = [
        "_services._dns-sd._udp.local",
        "_http._tcp.local",
        "_ssh._tcp.local",
        "_smb._tcp.local",
        "_airplay._tcp.local",
        "_googlecast._tcp.local",
        "_printer._tcp.local",
    ];
    for qname in queries {
        let pkt = build_dns_query(qname, 12);
        let _ = sock.send_to(&pkt, "224.0.0.251:5353");
    }

    let deadline = Instant::now() + Duration::from_millis(window_ms);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                let ip = *src.ip();
                let (found_names, found_svcs) = parse_mdns_response_records(&buf[..n]);
                if !found_names.is_empty() || !found_svcs.is_empty() {
                    on_hit(MulticastHit {
                        ip,
                        hostname: found_names.into_iter().next(),
                        upnp_info: None,
                        services: found_svcs,
                    });
                }
            }
            _ => continue,
        }
    }
}

fn build_dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        if !label.is_empty() && label.len() <= 63 {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&0x8001u16.to_be_bytes());
    pkt
}

fn parse_mdns_response_records(buf: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut svcs = Vec::new();
    if buf.len() < 12 {
        return (names, svcs);
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let nscount = u16::from_be_bytes([buf[8], buf[9]]) as usize;
    let arcount = u16::from_be_bytes([buf[10], buf[11]]) as usize;
    let total_rr = ancount + nscount + arcount;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(buf, pos) else {
            return (names, svcs);
        };
        pos = next + 4;
        if pos > buf.len() {
            return (names, svcs);
        }
    }

    for _ in 0..total_rr {
        let Some(rr_name) = decode_dns_name(buf, pos, 0) else {
            break;
        };
        let Some(next) = skip_dns_name(buf, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > buf.len() {
            break;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            break;
        }
        match rtype {
            1 => {
                let cleaned = rr_name
                    .trim_end_matches(".local")
                    .trim_end_matches('.')
                    .to_string();
                if !cleaned.is_empty() && !cleaned.starts_with('_') {
                    names.push(cleaned);
                }
            }
            12 => {
                if let Some(target) = decode_dns_name(buf, pos, 0) {
                    if let Some(short) = target.split('.').next() {
                        if !short.is_empty() && !short.starts_with('_') {
                            svcs.push(short.to_string());
                        }
                    }
                }
            }
            33 => {
                if rdlen > 6 {
                    if let Some(target) = decode_dns_name(buf, pos + 6, 0) {
                        let cleaned = target
                            .trim_end_matches(".local")
                            .trim_end_matches('.')
                            .to_string();
                        if !cleaned.is_empty() && !cleaned.starts_with('_') {
                            names.push(cleaned);
                        }
                    }
                }
            }
            _ => {}
        }
        pos += rdlen;
    }

    (names, svcs)
}

fn discover_ws_discovery_streaming<F>(
    local_ip: Option<Ipv4Addr>,
    window_ms: u64,
    cancel: &AtomicBool,
    on_hit: &F,
) where
    F: Fn(MulticastHit) + Sync,
{
    let group = Ipv4Addr::new(239, 255, 255, 250);
    let Some(sock) = bind_multicast_udp(local_ip, group) else {
        return;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(60)));

    let probe = concat!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
        "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" ",
        "xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" ",
        "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">",
        "<e:Header><w:MessageID>uuid:12345678-1234-1234-1234-123456789abc</w:MessageID>",
        "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>",
        "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action></e:Header>",
        "<e:Body><d:Probe/></e:Body></e:Envelope>"
    );
    let _ = sock.send_to(probe.as_bytes(), "239.255.255.250:3702");

    let deadline = Instant::now() + Duration::from_millis(window_ms);
    let mut buf = [0u8; 4096];
    let mut seen: HashSet<Ipv4Addr> = HashSet::new();
    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                let ip = *src.ip();
                if !seen.insert(ip) {
                    continue;
                }
                let text = String::from_utf8_lossy(&buf[..n]);
                let lower = text.to_ascii_lowercase();
                let info = if lower.contains("onvif") || lower.contains("networkvideotransmitter") {
                    Some("ONVIF 安防摄像头 (WSD)".to_string())
                } else if lower.contains("printdevice") || lower.contains("printer") {
                    Some("WSD 网络打印机".to_string())
                } else if lower.contains("computer") || lower.contains("pub:computer") {
                    Some("Windows WSD 主机".to_string())
                } else {
                    None
                };
                if let Some(info) = info {
                    on_hit(MulticastHit {
                        ip,
                        hostname: None,
                        upnp_info: Some(info),
                        services: Vec::new(),
                    });
                }
            }
            _ => continue,
        }
    }
}

/// Optional read-only SNMP v2c GET for sysDescr (1.3.6.1.2.1.1.1.0) and sysName (1.3.6.1.2.1.1.5.0).
pub fn query_snmp_v2c(ip: Ipv4Addr, community: &str, timeout_ms: u64) -> Option<(String, String)> {
    let comm = community.trim();
    if comm.is_empty() {
        return None;
    }
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms.clamp(150, 800))))
        .ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(200))).ok()?;

    let pkt = build_snmp_v2c_get(comm, 0x1234);
    sock.send_to(&pkt, SocketAddrV4::new(ip, 161)).ok()?;
    let mut buf = [0u8; 1500];
    let n = sock.recv(&mut buf).ok()?;
    parse_snmp_v2c_strings(&buf[..n])
}

pub fn build_snmp_v2c_get(community: &str, req_id: u32) -> Vec<u8> {
    let oid_descr = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
    let oid_name = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00];
    let null_val = [0x05, 0x00];

    let mut vb1 = Vec::new();
    vb1.extend_from_slice(&oid_descr);
    vb1.extend_from_slice(&null_val);
    let vb1_seq = der_tlv(0x30, &vb1);

    let mut vb2 = Vec::new();
    vb2.extend_from_slice(&oid_name);
    vb2.extend_from_slice(&null_val);
    let vb2_seq = der_tlv(0x30, &vb2);

    let mut vbl = Vec::new();
    vbl.extend_from_slice(&vb1_seq);
    vbl.extend_from_slice(&vb2_seq);
    let vbl_seq = der_tlv(0x30, &vbl);

    let mut pdu = Vec::new();
    pdu.extend_from_slice(&der_tlv(0x02, &req_id.to_be_bytes()[2..4]));
    pdu.extend_from_slice(&[0x02, 0x01, 0x00]);
    pdu.extend_from_slice(&[0x02, 0x01, 0x00]);
    pdu.extend_from_slice(&vbl_seq);
    let get_pdu = der_tlv(0xA0, &pdu);

    let mut msg = Vec::new();
    msg.extend_from_slice(&[0x02, 0x01, 0x01]);
    msg.extend_from_slice(&der_tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&get_pdu);
    der_tlv(0x30, &msg)
}

pub fn parse_snmp_v2c_strings(buf: &[u8]) -> Option<(String, String)> {
    let oid_descr = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];
    let oid_name = [0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00];

    let descr = find_snmp_octet_after_oid(buf, &oid_descr).unwrap_or_default();
    let name = find_snmp_octet_after_oid(buf, &oid_name).unwrap_or_default();
    if descr.is_empty() && name.is_empty() {
        None
    } else {
        Some((name, descr))
    }
}

fn find_snmp_octet_after_oid(buf: &[u8], oid_tlv: &[u8]) -> Option<String> {
    let idx = buf.windows(oid_tlv.len()).position(|w| w == oid_tlv)?;
    let pos = idx + oid_tlv.len();
    if pos + 2 > buf.len() || buf[pos] != 0x04 {
        return None;
    }
    let (len, hdr_len) = read_asn1_len(&buf[pos + 1..])?;
    let start = pos + 1 + hdr_len;
    if start + len > buf.len() {
        return None;
    }
    let s = String::from_utf8_lossy(&buf[start..start + len])
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if s.is_empty() {
        None
    } else {
        Some(s.chars().take(120).collect())
    }
}

/// Detects transparent proxy / antivirus port interception by probing RFC 5737 TEST-NET-1 (192.0.2.1).
/// Includes high canary ports (54321, 61234) to catch full-port transparent proxies even when scanning >16 ports.
/// Returns `(intercepted_ports, tun_vpn_detected)`.
/// If both high canary ports (54321, 61234) connect on RFC 5737 `192.0.2.1`, a full-port VPN/TUN
/// adapter is intercepting public TEST-NET traffic — we do NOT exclude LAN ports in that case.
pub fn detect_intercepted_ports(
    ports: &[u16],
    timeout_ms: u64,
    cancel: &AtomicBool,
) -> (HashSet<u16>, bool) {
    let mut intercepted = HashSet::new();
    if ports.is_empty() || cancel.load(Ordering::Relaxed) {
        return (intercepted, false);
    }
    let test_ip = Ipv4Addr::new(192, 0, 2, 1);
    const CANARY_A: u16 = 54321;
    const CANARY_B: u16 = 61234;

    let mut probe_ports: Vec<u16> = ports.iter().copied().take(32).collect();
    if !probe_ports.contains(&CANARY_A) {
        probe_ports.push(CANARY_A);
    }
    if !probe_ports.contains(&CANARY_B) {
        probe_ports.push(CANARY_B);
    }

    let timeout = Duration::from_millis(timeout_ms.clamp(60, 140));
    let found = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for p in probe_ports {
            let found_ref = &found;
            s.spawn(move || {
                if cancel.load(Ordering::Relaxed) {
                    return;
                }
                let addr = SocketAddr::V4(SocketAddrV4::new(test_ip, p));
                if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                    if let Ok(mut g) = found_ref.lock() {
                        g.push(p);
                    }
                }
            });
        }
    });

    let mut tun_detected = false;
    if let Ok(list) = found.into_inner() {
        let canary_hit = list.contains(&CANARY_A) && list.contains(&CANARY_B);
        if canary_hit {
            // Full-port TUN/VPN (e.g. Clash/Sing-box) intercepting public TEST-NET 192.0.2.1:
            // do not nuke LAN port scans!
            tun_detected = true;
        } else {
            for p in list {
                if ports.contains(&p) {
                    intercepted.insert(p);
                }
            }
        }
    }
    (intercepted, tun_detected)
}

pub fn skip_dns_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if pos + 2 <= buf.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos += 1 + len as usize;
    }
    None
}

pub fn decode_dns_name(buf: &[u8], mut pos: usize, depth: u8) -> Option<String> {
    if depth > 8 {
        return None;
    }
    let mut labels = Vec::new();
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
            if let Some(rest) = decode_dns_name(buf, ptr, depth + 1) {
                if !rest.is_empty() {
                    labels.push(rest);
                }
            }
            break;
        }
        let start = pos + 1;
        let end = start + len as usize;
        if end > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[start..end]).into_owned());
        pos = end;
    }
    Some(labels.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_header_multibyte_utf8_no_panic() {
        let malformed = "HTTP/1.1 200 OK\r\n中文头测试: value\r\nSERVER: nginx/1.24\r\n\r\n<title>Router &amp; NAS</title>";
        let (srv, title) = extract_http_info(malformed);
        assert_eq!(srv.as_deref(), Some("nginx/1.24"));
        assert_eq!(title.as_deref(), Some("Router & NAS"));
    }

    #[test]
    fn test_x509_subject_self_signed_and_expiry() {
        let mut fake_der = Vec::new();
        // Issuer CN = "nas.local"
        fake_der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x09]);
        fake_der.extend_from_slice(b"nas.local");
        // Validity SEQUENCE: notBefore=2020-01-01, notAfter=2022-01-01 (expired)
        let nb = b"200101000000Z";
        let na = b"220101000000Z";
        let mut val_seq = Vec::new();
        val_seq.push(0x17);
        val_seq.push(nb.len() as u8);
        val_seq.extend_from_slice(nb);
        val_seq.push(0x17);
        val_seq.push(na.len() as u8);
        val_seq.extend_from_slice(na);
        fake_der.extend_from_slice(&der_tlv(0x30, &val_seq));
        // Subject CN = "nas.local", O = "Synology Inc."
        fake_der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x09]);
        fake_der.extend_from_slice(b"nas.local");
        fake_der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x0D]);
        fake_der.extend_from_slice(b"Synology Inc.");

        let info = extract_x509_details(&fake_der).unwrap();
        assert_eq!(info.subject, "nas.local (Synology Inc.)");
        assert!(info.is_self_signed);
        assert!(info.expired);
    }

    #[test]
    fn test_extract_xml_tag_with_namespace_and_attributes() {
        let xml = r#"<root><ns:FriendlyName xml:lang="zh">LivingRoom Router</ns:FriendlyName><modelName>AX6000</modelName></root>"#;
        assert_eq!(extract_xml_tag(xml, "friendlyName").as_deref(), Some("LivingRoom Router"));
        assert_eq!(extract_xml_tag(xml, "modelName").as_deref(), Some("AX6000"));
    }

    #[test]
    fn test_match_web_fingerprint() {
        assert_eq!(
            match_web_fingerprint(Some("uhttpd"), Some("LuCI - OpenWrt"), None, None, None),
            Some("OpenWrt / LuCI")
        );
        assert_eq!(
            match_web_fingerprint(None, Some("Proxmox Virtual Environment"), None, None, None),
            Some("Proxmox VE")
        );
    }

    #[test]
    fn test_ntlm_challenge_target_info_parse() {
        let mut ntlm = vec![0u8; 48];
        ntlm[0..8].copy_from_slice(b"NTLMSSP\0");
        ntlm[8..12].copy_from_slice(&2u32.to_le_bytes());

        let mut av = Vec::new();
        let comp: Vec<u8> = "WIN-SRV".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        av.extend_from_slice(&1u16.to_le_bytes());
        av.extend_from_slice(&(comp.len() as u16).to_le_bytes());
        av.extend_from_slice(&comp);
        let dom: Vec<u8> = "CORP".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        av.extend_from_slice(&2u16.to_le_bytes());
        av.extend_from_slice(&(dom.len() as u16).to_le_bytes());
        av.extend_from_slice(&dom);
        av.extend_from_slice(&[0, 0, 0, 0]);

        ntlm[40..42].copy_from_slice(&(av.len() as u16).to_le_bytes());
        ntlm[44..48].copy_from_slice(&48u32.to_le_bytes());
        ntlm.extend_from_slice(&av);

        assert_eq!(parse_ntlm_challenge_info(&ntlm).as_deref(), Some("CORP\\WIN-SRV"));
    }

    #[test]
    fn test_snmp_v2c_parse() {
        let mut resp = Vec::new();
        resp.extend_from_slice(&[0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00]);
        resp.extend_from_slice(&der_tlv(0x04, b"Cisco IOS Software C2960"));
        resp.extend_from_slice(&[0x06, 0x08, 0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x05, 0x00]);
        resp.extend_from_slice(&der_tlv(0x04, b"CoreSwitch-01"));

        let parsed = parse_snmp_v2c_strings(&resp).unwrap();
        assert_eq!(parsed.0, "CoreSwitch-01");
        assert_eq!(parsed.1, "Cisco IOS Software C2960");
    }
}
