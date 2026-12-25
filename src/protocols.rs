use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default)]
pub struct MulticastDiscovery {
    pub hostnames: HashMap<Ipv4Addr, String>,
    pub upnp_info: HashMap<Ipv4Addr, String>,
    pub services: HashMap<Ipv4Addr, Vec<String>>,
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
        // Safe byte-slice check (fixes UTF-8 char-boundary panic on malformed non-ASCII headers)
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

    // Check HTML meta charset if header didn't specify GBK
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

/// Convenience wrapper for string inputs (used in unit tests).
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
fn decode_gbk_or_lossy(bytes: &[u8]) -> String {
    // Use Win32 MultiByteToWideChar with Code Page 936 (GBK) — zero extra crate overhead!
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
    // If valid UTF-8, prefer UTF-8 directly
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
fn decode_gbk_or_lossy(bytes: &[u8]) -> String {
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
        "GET / HTTP/1.0\r\nHost: {}\r\nUser-Agent: LanPulse/1.2\r\nConnection: close\r\n\r\n",
        ip
    );
    if stream.write_all(req.as_bytes()).is_err() {
        return (None, None);
    }
    let mut buf = [0u8; 6144];
    let mut total = 0usize;
    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(_) => break,
        }
    }
    if total == 0 {
        return (None, None);
    }
    extract_http_info_bytes(&buf[..total])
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
                // Also try to grab Server header from RTSP response
                for l in text.lines() {
                    let lt = l.trim();
                    if lt
                        .as_bytes()
                        .get(..7)
                        .is_some_and(|b| b.eq_ignore_ascii_case(b"server:"))
                    {
                        let val = lt[7..].trim();
                        if !val.is_empty() {
                            return Some(format!("RTSP ({})", val.chars().take(60).collect::<String>()));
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

/// Probes HTTPS (443/8443) with a minimal TLS 1.2 ClientHello and extracts the server X.509
/// certificate Subject CN / O / SAN without requiring OpenSSL or rustls.
pub fn probe_tls_cert_subject(
    stream: &mut TcpStream,
    ip: Ipv4Addr,
    timeout: Duration,
) -> Option<String> {
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;

    let hello = build_tls_client_hello(&ip.to_string());
    stream.write_all(&hello).ok()?;

    let mut raw = Vec::with_capacity(8192);
    let mut chunk = [0u8; 2048];
    let deadline = Instant::now() + timeout;
    while raw.len() < 16384 && Instant::now() < deadline {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&chunk[..n]);
                if let Some(info) = parse_tls_server_cert_info(&raw) {
                    return Some(info);
                }
            }
            Err(_) => break,
        }
    }
    parse_tls_server_cert_info(&raw)
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    // Client version: TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random
    body.extend_from_slice(&[0x4C, 0x50, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
    body.extend_from_slice(&[0x11; 24]);
    // Session ID length = 0
    body.push(0x00);
    // Cipher suites (broad compatibility for embedded/enterprise devices)
    let ciphers: &[u16] = &[
        0xC02F, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC030, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xC02B, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xCCA8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0x009C, // TLS_RSA_WITH_AES_128_GCM_SHA256
        0x002F, // TLS_RSA_WITH_AES_128_CBC_SHA
        0x0035, // TLS_RSA_WITH_AES_256_CBC_SHA
    ];
    body.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for &c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    // Compression methods: null only
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions: supported_groups + ec_point_formats + signature_algorithms (+ SNI if non-IP)
    let mut exts = Vec::new();
    // supported_groups (0x000a): x25519, secp256r1, secp384r1
    exts.extend_from_slice(&[0x00, 0x0A, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18]);
    // ec_point_formats (0x000b): uncompressed
    exts.extend_from_slice(&[0x00, 0x0B, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0D, 0x00, 0x0C, 0x00, 0x0A, 0x04, 0x03, 0x04, 0x01, 0x05, 0x01, 0x02, 0x01, 0x08,
        0x04,
    ]);
    if !sni.is_empty() && sni.parse::<Ipv4Addr>().is_err() {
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

    // Handshake header: type=1 (ClientHello), 24-bit length
    let hs_len = body.len();
    let mut hs = Vec::with_capacity(hs_len + 4);
    hs.push(0x01);
    hs.push(((hs_len >> 16) & 0xFF) as u8);
    hs.push(((hs_len >> 8) & 0xFF) as u8);
    hs.push((hs_len & 0xFF) as u8);
    hs.extend_from_slice(&body);

    // TLS Record header: content_type=22 (Handshake), version=TLS 1.0 (0x0301)
    let mut rec = Vec::with_capacity(hs.len() + 5);
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Extracts the leaf X.509 certificate from TLS Handshake records and parses CN / O.
pub fn parse_tls_server_cert_info(raw: &[u8]) -> Option<String> {
    // Reassemble handshake payloads from TLS record layer
    let mut hs_buf = Vec::new();
    let mut pos = 0usize;
    while pos + 5 <= raw.len() {
        let content_type = raw[pos];
        let rec_len = u16::from_be_bytes([raw[pos + 3], raw[pos + 4]]) as usize;
        pos += 5;
        if pos + rec_len > raw.len() {
            // Partial record: still inspect what we have if handshake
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

    // Walk handshake messages to find Certificate (type 11 = 0x0B)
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
            return extract_x509_subject_cn_org(der);
        }
        if hpos + msg_len > hs_buf.len() {
            break;
        }
        hpos += msg_len;
    }
    None
}

/// Lightweight ASN.1 DER scanner extracting CN (OID 2.5.4.3) and O (OID 2.5.4.10) from Subject.
/// Takes the LAST occurrence of CN/O in the cert (X.509 puts Issuer before Subject!).
fn extract_x509_subject_cn_org(der: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (commonName): 06 03 55 04 03
    // OID 2.5.4.10 (organizationName): 06 03 55 04 0A
    let cn = find_last_oid_string(der, &[0x06, 0x03, 0x55, 0x04, 0x03]);
    let org = find_last_oid_string(der, &[0x06, 0x03, 0x55, 0x04, 0x0A]);
    match (cn, org) {
        (Some(c), Some(o)) if !c.eq_ignore_ascii_case(&o) => Some(format!("{} ({})", c, o)),
        (Some(c), _) => Some(c),
        (None, Some(o)) => Some(o),
        (None, None) => None,
    }
}

fn find_last_oid_string(der: &[u8], oid_tlv: &[u8]) -> Option<String> {
    let mut last: Option<String> = None;
    let mut i = 0usize;
    while i + oid_tlv.len() + 2 <= der.len() {
        if &der[i..i + oid_tlv.len()] == oid_tlv {
            let val_pos = i + oid_tlv.len();
            let tag = der[val_pos];
            // UTF8String (0x0C), PrintableString (0x13), IA5String (0x16), T61String (0x14)
            if matches!(tag, 0x0C | 0x13 | 0x14 | 0x16) {
                if let Some((len, hdr_len)) = read_asn1_len(&der[val_pos + 1..]) {
                    let s_start = val_pos + 1 + hdr_len;
                    if len > 0 && len <= 128 && s_start + len <= der.len() {
                        let s = String::from_utf8_lossy(&der[s_start..s_start + len])
                            .trim()
                            .to_string();
                        if !s.is_empty() && s.chars().all(|c| !c.is_control()) {
                            last = Some(s);
                        }
                    }
                }
            }
            i += oid_tlv.len();
        } else {
            i += 1;
        }
    }
    last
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

    // 1. Minimal SMB2 Negotiate Request (dialects: 0x0202, 0x0210, 0x0300)
    let smb2_neg: [u8; 106] = [
        0x00, 0x00, 0x00, 0x66, // NetBIOS session length = 102
        0xFE, b'S', b'M', b'B', // SMB2 magic
        0x40, 0x00, // StructureSize = 64
        0x00, 0x00, // CreditCharge
        0x00, 0x00, 0x00, 0x00, // Status
        0x00, 0x00, // Command = Negotiate (0)
        0x01, 0x00, // CreditRequest
        0x00, 0x00, 0x00, 0x00, // Flags
        0x00, 0x00, 0x00, 0x00, // NextCommand
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // MessageId = 0
        0x00, 0x00, 0x00, 0x00, // Reserved
        0x00, 0x00, 0x00, 0x00, // TreeId
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // SessionId
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Signature (16 bytes)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // Negotiate body (36 + 6 = 42 bytes? Wait: 64 + 38 = 102)
        0x24, 0x00, // StructureSize = 36
        0x01, 0x00, // DialectCount = 1 (0x0202)
        0x01, 0x00, // SecurityMode = signing enabled
        0x00, 0x00, // Reserved
        0x00, 0x00, 0x00, 0x00, // Capabilities
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, // ClientGuid (16 bytes)
        0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // ClientStartTime
        0x02, 0x02, // Dialect: SMB 2.0.2
    ];
    stream.write_all(&smb2_neg).ok()?;
    let mut resp = [0u8; 2048];
    let n = stream.read(&mut resp).ok()?;
    if n < 68 || &resp[4..8] != b"\xFESMB" {
        return None;
    }

    // 2. SMB2 Session Setup Request carrying raw NTLMSSP Negotiate (Type 1)
    let ntlm_type1: [u8; 32] = [
        b'N', b'T', b'L', b'M', b'S', b'S', b'P', 0x00, // Signature
        0x01, 0x00, 0x00, 0x00, // MessageType = 1 (Negotiate)
        0x07, 0x82, 0x08, 0xA2, // Flags: Unicode + OEM + RequestTarget + NTLM + TargetInfo + Extended
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // DomainNameFields
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // WorkstationFields
    ];

    // Wrap NTLMSSP in minimal SPNEGO NegTokenInit
    let spnego_blob = wrap_spnego_ntlm(&ntlm_type1);
    let body_len = 24 + spnego_blob.len();
    let smb_len = 64 + body_len;

    let mut pkt = Vec::with_capacity(4 + smb_len);
    pkt.extend_from_slice(&(smb_len as u32).to_be_bytes());
    pkt.extend_from_slice(b"\xFESMB");
    pkt.extend_from_slice(&64u16.to_le_bytes()); // StructureSize
    pkt.extend_from_slice(&0u16.to_le_bytes()); // CreditCharge
    pkt.extend_from_slice(&0u32.to_le_bytes()); // Status
    pkt.extend_from_slice(&1u16.to_le_bytes()); // Command = SessionSetup (1)
    pkt.extend_from_slice(&1u16.to_le_bytes()); // CreditRequest
    pkt.extend_from_slice(&0u32.to_le_bytes()); // Flags
    pkt.extend_from_slice(&0u32.to_le_bytes()); // NextCommand
    pkt.extend_from_slice(&1u64.to_le_bytes()); // MessageId = 1
    pkt.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    pkt.extend_from_slice(&0u32.to_le_bytes()); // TreeId
    pkt.extend_from_slice(&0u64.to_le_bytes()); // SessionId
    pkt.extend_from_slice(&[0u8; 16]); // Signature
    // Session Setup body (24 bytes fixed + security buffer)
    pkt.extend_from_slice(&25u16.to_le_bytes()); // StructureSize = 25
    pkt.push(0x00); // Flags
    pkt.push(0x01); // SecurityMode
    pkt.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    pkt.extend_from_slice(&0u32.to_le_bytes()); // Channel
    pkt.extend_from_slice(&(88u16).to_le_bytes()); // SecurityBufferOffset (64 + 24)
    pkt.extend_from_slice(&(spnego_blob.len() as u16).to_le_bytes()); // SecurityBufferLength
    pkt.extend_from_slice(&0u64.to_le_bytes()); // PreviousSessionId
    pkt.extend_from_slice(&spnego_blob);

    stream.write_all(&pkt).ok()?;
    let n2 = stream.read(&mut resp).ok()?;
    parse_ntlm_challenge_info(&resp[..n2])
}

fn wrap_spnego_ntlm(ntlm: &[u8]) -> Vec<u8> {
    // Minimal ASN.1 GSS-API + SPNEGO NegTokenInit wrapping NTLMSSP OID (1.3.6.1.4.1.311.2.2.10)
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

/// Runs a brief parallel multicast discovery burst (SSDP/UPnP + mDNS/DNS-SD + WS-Discovery)
/// at the start of a scan (~750ms) to enrich routers, NAS, Apple, IoT, and ONVIF devices.
pub fn run_multicast_discovery(local_ip: Option<Ipv4Addr>) -> MulticastDiscovery {
    let mut merged = MulticastDiscovery::default();
    let (ssdp, mdns, wsd) = std::thread::scope(|s| {
        let h1 = s.spawn(move || discover_ssdp_upnp(local_ip, 650));
        let h2 = s.spawn(move || discover_mdns_multicast(local_ip, 700));
        let h3 = s.spawn(move || discover_ws_discovery(local_ip, 600));
        (
            h1.join().unwrap_or_default(),
            h2.join().unwrap_or_default(),
            h3.join().unwrap_or_default(),
        )
    });

    for (ip, info) in ssdp {
        merged.upnp_info.entry(ip).or_insert(info);
    }
    for (ip, name) in mdns.0 {
        merged.hostnames.entry(ip).or_insert(name);
    }
    for (ip, svcs) in mdns.1 {
        let entry = merged.services.entry(ip).or_default();
        for svc in svcs {
            if !entry.contains(&svc) {
                entry.push(svc);
            }
        }
    }
    for (ip, info) in wsd {
        merged
            .upnp_info
            .entry(ip)
            .and_modify(|existing| {
                if !existing.contains(&info) {
                    existing.push_str(" | ");
                    existing.push_str(&info);
                }
            })
            .or_insert(info);
    }

    merged
}

fn bind_udp_for_local(local_ip: Option<Ipv4Addr>) -> Option<UdpSocket> {
    if let Some(lip) = local_ip {
        if let Ok(s) = UdpSocket::bind(SocketAddrV4::new(lip, 0)) {
            return Some(s);
        }
    }
    UdpSocket::bind("0.0.0.0:0").ok()
}

fn discover_ssdp_upnp(local_ip: Option<Ipv4Addr>, window_ms: u64) -> HashMap<Ipv4Addr, String> {
    let mut results = HashMap::new();
    let Some(sock) = bind_udp_for_local(local_ip) else {
        return results;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));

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
    let mut locations: HashMap<Ipv4Addr, String> = HashMap::new();

    while Instant::now() < deadline {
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
                    results.entry(ip).or_insert(s);
                }
            }
            _ => continue,
        }
    }

    // Fetch up to 12 UPnP device XML descriptions quickly for friendlyName / modelName
    for (ip, url) in locations.into_iter().take(12) {
        if let Some(xml_info) = fetch_upnp_xml_summary(&url) {
            results.insert(ip, xml_info);
        }
    }

    results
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
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(220)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n",
        path, host_port
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    while total < buf.len() {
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

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)?;
    let val = xml[s..s + e].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.chars().take(48).collect())
    }
}

fn discover_mdns_multicast(
    local_ip: Option<Ipv4Addr>,
    window_ms: u64,
) -> (HashMap<Ipv4Addr, String>, HashMap<Ipv4Addr, Vec<String>>) {
    let mut hostnames: HashMap<Ipv4Addr, String> = HashMap::new();
    let mut services: HashMap<Ipv4Addr, Vec<String>> = HashMap::new();
    let Some(sock) = bind_udp_for_local(local_ip) else {
        return (hostnames, services);
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));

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
        let pkt = build_dns_query(qname, 12); // PTR
        let _ = sock.send_to(&pkt, "224.0.0.251:5353");
    }

    let deadline = Instant::now() + Duration::from_millis(window_ms);
    let mut buf = [0u8; 2048];
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                let ip = *src.ip();
                let (found_names, found_svcs) = parse_mdns_response_records(&buf[..n]);
                for name in found_names {
                    hostnames.entry(ip).or_insert(name);
                }
                for svc in found_svcs {
                    let list = services.entry(ip).or_default();
                    if !list.contains(&svc) && list.len() < 6 {
                        list.push(svc);
                    }
                }
            }
            _ => continue,
        }
    }

    (hostnames, services)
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
    pkt.extend_from_slice(&0x8001u16.to_be_bytes()); // IN | QU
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
                // A record: rr_name is hostname.local
                let cleaned = rr_name
                    .trim_end_matches(".local")
                    .trim_end_matches('.')
                    .to_string();
                if !cleaned.is_empty() && !cleaned.starts_with('_') {
                    names.push(cleaned);
                }
            }
            12 => {
                // PTR record: service instance name
                if let Some(target) = decode_dns_name(buf, pos, 0) {
                    if let Some(short) = target.split('.').next() {
                        if !short.is_empty() && !short.starts_with('_') {
                            svcs.push(short.to_string());
                        }
                    }
                }
            }
            33 => {
                // SRV record: target hostname at offset +6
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

fn discover_ws_discovery(local_ip: Option<Ipv4Addr>, window_ms: u64) -> HashMap<Ipv4Addr, String> {
    let mut results = HashMap::new();
    let Some(sock) = bind_udp_for_local(local_ip) else {
        return results;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(120)));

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
    while Instant::now() < deadline {
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                let ip = *src.ip();
                let text = String::from_utf8_lossy(&buf[..n]);
                let lower = text.to_ascii_lowercase();
                if lower.contains("onvif") || lower.contains("networkvideotransmitter") {
                    results.entry(ip).or_insert_with(|| "ONVIF 安防摄像头 (WSD)".to_string());
                } else if lower.contains("printdevice") || lower.contains("printer") {
                    results.entry(ip).or_insert_with(|| "WSD 网络打印机".to_string());
                } else if lower.contains("computer") || lower.contains("pub:computer") {
                    results.entry(ip).or_insert_with(|| "Windows WSD 主机".to_string());
                }
            }
            _ => continue,
        }
    }
    results
}

/// Optional read-only SNMP v2c GET for sysDescr (1.3.6.1.2.1.1.1.0) and sysName (1.3.6.1.2.1.1.5.0).
/// Only runs when the user explicitly provides a community string (never guessed).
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
    // OID 1.3.6.1.2.1.1.1.0 (sysDescr) & 1.3.6.1.2.1.1.5.0 (sysName)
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
    pdu.extend_from_slice(&der_tlv(0x02, &req_id.to_be_bytes()[2..4])); // request-id
    pdu.extend_from_slice(&[0x02, 0x01, 0x00]); // error-status = 0
    pdu.extend_from_slice(&[0x02, 0x01, 0x00]); // error-index = 0
    pdu.extend_from_slice(&vbl_seq);
    let get_pdu = der_tlv(0xA0, &pdu);

    let mut msg = Vec::new();
    msg.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1 (SNMPv2c)
    msg.extend_from_slice(&der_tlv(0x04, community.as_bytes()));
    msg.extend_from_slice(&get_pdu);
    der_tlv(0x30, &msg)
}

pub fn parse_snmp_v2c_strings(buf: &[u8]) -> Option<(String, String)> {
    // Locate sysDescr and sysName OIDs in GetResponse varbinds and read following OCTET STRING (0x04)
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
/// Any port that "connects" to an unroutable TEST-NET address is being intercepted locally.
pub fn detect_intercepted_ports(ports: &[u16], timeout_ms: u64) -> HashSet<u16> {
    let mut intercepted = HashSet::new();
    if ports.is_empty() {
        return intercepted;
    }
    let test_ip = Ipv4Addr::new(192, 0, 2, 1);
    let probe_ports: Vec<u16> = ports.iter().copied().take(16).collect();
    let timeout = Duration::from_millis(timeout_ms.clamp(60, 150));

    let found = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for p in probe_ports {
            let found_ref = &found;
            s.spawn(move || {
                let addr = SocketAddr::V4(SocketAddrV4::new(test_ip, p));
                if TcpStream::connect_timeout(&addr, timeout).is_ok() {
                    if let Ok(mut g) = found_ref.lock() {
                        g.push(p);
                    }
                }
            });
        }
    });
    if let Ok(list) = found.into_inner() {
        for p in list {
            intercepted.insert(p);
        }
    }
    intercepted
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
        // Multi-byte UTF-8 characters spanning byte index 7 would panic under naive &trimmed[..7]
        let malformed = "HTTP/1.1 200 OK\r\n中文头测试: value\r\nSERVER: nginx/1.24\r\n\r\n<title>Router &amp; NAS</title>";
        let (srv, title) = extract_http_info(malformed);
        assert_eq!(srv.as_deref(), Some("nginx/1.24"));
        assert_eq!(title.as_deref(), Some("Router & NAS"));
    }

    #[test]
    fn test_x509_subject_extraction_prefers_subject_over_issuer() {
        let mut fake_der = Vec::new();
        // Issuer CN = "Root CA"
        fake_der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x07]);
        fake_der.extend_from_slice(b"Root CA");
        // Subject CN = "nas.local", O = "Synology Inc."
        fake_der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x09]);
        fake_der.extend_from_slice(b"nas.local");
        fake_der.extend_from_slice(&[0x06, 0x03, 0x55, 0x04, 0x0A, 0x13, 0x0D]);
        fake_der.extend_from_slice(b"Synology Inc.");

        assert_eq!(
            extract_x509_subject_cn_org(&fake_der).as_deref(),
            Some("nas.local (Synology Inc.)")
        );
    }

    #[test]
    fn test_ntlm_challenge_target_info_parse() {
        let mut ntlm = vec![0u8; 48];
        ntlm[0..8].copy_from_slice(b"NTLMSSP\0");
        ntlm[8..12].copy_from_slice(&2u32.to_le_bytes()); // Type 2

        let mut av = Vec::new();
        // MsvAvNbComputerName (1) = "WIN-SRV"
        let comp: Vec<u8> = "WIN-SRV".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        av.extend_from_slice(&1u16.to_le_bytes());
        av.extend_from_slice(&(comp.len() as u16).to_le_bytes());
        av.extend_from_slice(&comp);
        // MsvAvNbDomainName (2) = "CORP"
        let dom: Vec<u8> = "CORP".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        av.extend_from_slice(&2u16.to_le_bytes());
        av.extend_from_slice(&(dom.len() as u16).to_le_bytes());
        av.extend_from_slice(&dom);
        av.extend_from_slice(&[0, 0, 0, 0]); // MsvAvEOL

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
