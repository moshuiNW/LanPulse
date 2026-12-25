use crate::scanner::{HostEntry, HostStatus};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::PathBuf;
#[cfg(windows)]
use std::process::Command;

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BaselineSnapshot {
    pub version: String,
    pub saved_at_unix: u64,
    pub scope: String,
    pub hosts: Vec<HostEntry>,
}

/// Plays a subtle system notification chime for Watch Mode alerts.
pub fn play_alert_beep() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::MessageBeep;
        MessageBeep(0x0000_0040); // MB_ICONASTERISK
    }
}

/// Opens an HTTP/HTTPS URL directly via Win32 ShellExecuteW (no cmd.exe shell injection/overhead).
pub fn open_url(url: &str) {
    #[cfg(windows)]
    {
        use std::ffi::OsStr;
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let op: Vec<u16> = OsStr::new("open")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let target: Vec<u16> = OsStr::new(url)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            );
        }
    }
    #[cfg(not(windows))]
    {
        let _ = url;
    }
}

pub fn open_smb(ip: Ipv4Addr) {
    #[cfg(windows)]
    {
        let share = format!("\\\\{}", ip);
        let _ = Command::new("explorer.exe").arg(share).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
    }
}

pub fn launch_rdp(ip: Ipv4Addr) {
    #[cfg(windows)]
    {
        let _ = Command::new("mstsc.exe")
            .arg(format!("/v:{}", ip))
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = ip;
    }
}

pub fn launch_terminal_command(template: &str, ip: Ipv4Addr, mac: &str) {
    let resolved = template
        .replace("{ip}", &ip.to_string())
        .replace("{mac}", mac);

    #[cfg(windows)]
    {
        // Escape `;` for Windows Terminal so wt.exe does not split the command into sub-commands.
        let wt_safe = resolved.replace(';', r"\;");
        let wt = Command::new("wt.exe")
            .args(["--", "cmd", "/K", &wt_safe])
            .spawn();
        if wt.is_err() {
            let _ = Command::new("cmd.exe")
                .args(["/C", "start", "", "cmd", "/K", &resolved])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = resolved;
    }
}

/// Parses a formatted MAC string (`AA:BB:CC:DD:EE:FF` or `AA-BB-CC-DD-EE-FF`) into 6 bytes.
pub fn parse_mac_bytes(mac: &str) -> Option<[u8; 6]> {
    let cleaned = mac.trim();
    let parts: Vec<&str> = cleaned.split(|c| c == ':' || c == '-').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(part, 16).ok()?;
    }
    if out == [0u8; 6] {
        return None;
    }
    Some(out)
}

/// Sends a Wake-on-LAN (WoL) magic packet (6x 0xFF + 16x MAC) via UDP broadcast port 9.
pub fn send_wol(mac: &str, subnet_broadcast: Option<Ipv4Addr>) -> Result<(), String> {
    let mac_bytes =
        parse_mac_bytes(mac).ok_or_else(|| "无效的 MAC 地址，无法发送 WoL".to_string())?;
    let mut packet = [0u8; 102];
    packet[0..6].fill(0xFF);
    for i in 0..16 {
        let off = 6 + i * 6;
        packet[off..off + 6].copy_from_slice(&mac_bytes);
    }

    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| format!("创建 UDP 套接字失败: {}", e))?;
    sock.set_broadcast(true)
        .map_err(|e| format!("开启广播权限失败: {}", e))?;

    let mut sent = false;
    if let Some(bcast) = subnet_broadcast {
        if sock.send_to(&packet, (bcast, 9)).is_ok() {
            sent = true;
        }
    }
    if sock.send_to(&packet, (Ipv4Addr::BROADCAST, 9)).is_ok() {
        sent = true;
    }
    if sent {
        Ok(())
    } else {
        Err("发送 WoL 魔术包失败".to_string())
    }
}

/// Exports hosts as UTF-8 with BOM CSV (Excel-safe on Chinese Windows) with formula-injection protection.
pub fn hosts_to_csv(hosts: &[&HostEntry]) -> String {
    let mut out = String::from(
        "\u{FEFF}Status,IP,Gateway,RTT_ms,TTL,OS,Hostname,MAC,Vendor,IPv6,OpenPorts,HttpTitle,TLS_Subject,SMB,UPnP,SNMP,MacChangedFrom,PortDiff,Via,Note\n",
    );
    for h in hosts {
        let status = match h.status {
            HostStatus::Online => "Online",
            HostStatus::New => "New",
            HostStatus::Offline => "Offline",
        };
        let gw = if h.is_gateway { "GW" } else { "" };
        let rtt = h.rtt_ms.map(|v| v.to_string()).unwrap_or_default();
        let ttl = h.ttl.map(|v| v.to_string()).unwrap_or_default();
        let ports = h
            .open_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let ipv6 = h.ipv6_addrs.join(" ");
        let mac_changed = h.mac_changed_from.as_deref().unwrap_or("");
        let mut p_diff = Vec::new();
        for p in &h.added_ports {
            p_diff.push(format!("+{}", p));
        }
        for p in &h.removed_ports {
            p_diff.push(format!("-{}", p));
        }
        let port_diff = p_diff.join(" ");

        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            status,
            h.ip,
            gw,
            rtt,
            ttl,
            csv_escape(&h.os_name),
            csv_escape(&h.hostname),
            h.mac,
            csv_escape(&h.vendor),
            csv_escape(&ipv6),
            ports,
            csv_escape(&h.http_title),
            csv_escape(&h.tls_subject),
            csv_escape(&h.smb_info),
            csv_escape(&h.upnp_info),
            csv_escape(&h.snmp_info),
            csv_escape(mac_changed),
            csv_escape(&port_diff),
            csv_escape(&h.discovered_via),
            csv_escape(&h.note),
        ));
    }
    out
}

pub fn csv_escape(s: &str) -> String {
    let neutralized =
        if s.starts_with('=') || s.starts_with('+') || s.starts_with('-') || s.starts_with('@') {
            format!("'{}", s)
        } else {
            s.to_string()
        };

    if neutralized.contains(',')
        || neutralized.contains('"')
        || neutralized.contains('\n')
        || neutralized.contains('\r')
    {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

pub fn export_file(ext: &str, content: &str) -> Result<Option<PathBuf>, String> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let default_name = format!("LanPulse_export_{}.{}", ts, ext);
    export_file_named(&default_name, ext, content)
}

pub fn export_file_named(
    default_name: &str,
    #[allow(unused_variables)]
    ext: &str,
    content: &str,
) -> Result<Option<PathBuf>, String> {
    #[cfg(windows)]
    {
        if let Some(chosen) = windows_save_file_dialog(default_name, ext) {
            fs::write(&chosen, content).map_err(|e| format!("写入文件失败: {}", e))?;
            return Ok(Some(chosen));
        } else {
            return Ok(None);
        }
    }

    #[cfg(not(windows))]
    {
        let base_dir = default_export_dir();
        let path = base_dir.join(default_name);
        fs::write(&path, content).map_err(|e| format!("写入文件失败: {}", e))?;
        Ok(Some(path))
    }
}

pub fn load_baseline_dialog() -> Result<Option<(PathBuf, BaselineSnapshot)>, String> {
    #[cfg(windows)]
    {
        let Some(chosen) = windows_open_json_dialog() else {
            return Ok(None);
        };
        let raw = fs::read_to_string(&chosen).map_err(|e| format!("读取基线文件失败: {}", e))?;
        let snap: BaselineSnapshot =
            serde_json::from_str(&raw).map_err(|e| format!("解析基线 JSON 失败: {}", e))?;
        Ok(Some((chosen, snap)))
    }
    #[cfg(not(windows))]
    {
        Err("当前平台暂未提供原生打开文件弹窗".to_string())
    }
}

#[cfg(not(windows))]
fn default_export_dir() -> PathBuf {
    if let Some(home) = std::env::var_os("HOME") {
        let desktop = PathBuf::from(&home).join("Desktop");
        if desktop.is_dir() {
            return desktop;
        }
        return PathBuf::from(home);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

#[cfg(windows)]
fn windows_save_file_dialog(default_name: &str, ext: &str) -> Option<PathBuf> {
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetSaveFileNameW, OFN_NOCHANGEDIR, OFN_OVERWRITEPROMPT, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

    let mut file_buf = vec![0u16; 1024];
    let default_wide: Vec<u16> = OsStr::new(default_name).encode_wide().collect();
    let copy_len = default_wide.len().min(file_buf.len() - 1);
    file_buf[..copy_len].copy_from_slice(&default_wide[..copy_len]);

    let filter_str = match ext {
        "csv" => "CSV 表格 (*.csv)\0*.csv\0所有文件 (*.*)\0*.*\0\0",
        "json" => "JSON 文件 (*.json)\0*.json\0所有文件 (*.*)\0*.*\0\0",
        _ => "所有文件 (*.*)\0*.*\0\0",
    };
    let filter_wide: Vec<u16> = OsStr::new(filter_str).encode_wide().collect();
    let def_ext_wide: Vec<u16> = OsStr::new(ext)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = unsafe { GetForegroundWindow() };
    ofn.lpstrFilter = filter_wide.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.lpstrDefExt = def_ext_wide.as_ptr();
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetSaveFileNameW(&mut ofn) };
    if ok != 0 {
        let nul = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        let os = OsString::from_wide(&file_buf[..nul]);
        Some(PathBuf::from(os))
    } else {
        None
    }
}

#[cfg(windows)]
fn windows_open_json_dialog() -> Option<PathBuf> {
    use std::ffi::{OsStr, OsString};
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::UI::Controls::Dialogs::{
        GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

    let mut file_buf = vec![0u16; 1024];
    let filter_str = "LanPulse 基线快照 (*.json)\0*.json\0所有文件 (*.*)\0*.*\0\0";
    let filter_wide: Vec<u16> = OsStr::new(filter_str).encode_wide().collect();

    let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
    ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
    ofn.hwndOwner = unsafe { GetForegroundWindow() };
    ofn.lpstrFilter = filter_wide.as_ptr();
    ofn.lpstrFile = file_buf.as_mut_ptr();
    ofn.nMaxFile = file_buf.len() as u32;
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;

    let ok = unsafe { GetOpenFileNameW(&mut ofn) };
    if ok != 0 {
        let nul = file_buf
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(file_buf.len());
        let os = OsString::from_wide(&file_buf[..nul]);
        Some(PathBuf::from(os))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::OsCategory;

    #[test]
    fn test_csv_escape_and_formula_guard() {
        assert_eq!(csv_escape("normal"), "normal");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("line1\r\nline2"), "\"line1\r\nline2\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(csv_escape("+123"), "'+123");
    }

    #[test]
    fn test_hosts_to_csv_has_bom_and_new_fields() {
        let h = HostEntry {
            ip: Ipv4Addr::new(192, 168, 1, 1),
            status: HostStatus::Online,
            is_gateway: true,
            rtt_ms: Some(2),
            ttl: Some(64),
            os_category: OsCategory::Network,
            os_name: "OpenWrt 路由器".into(),
            os_evidence: "TTL=64".into(),
            http_title: "LuCI - OpenWrt".into(),
            tls_subject: "router.local".into(),
            hostname: "router".into(),
            mac: "AA:BB:CC:DD:EE:FF".into(),
            vendor: "TP-Link".into(),
            open_ports: vec![22, 80],
            added_ports: vec![443],
            note: "主路由".into(),
            discovered_via: "ARP+ICMP".into(),
            ..HostEntry::default()
        };
        let csv = hosts_to_csv(&[&h]);
        assert!(csv.starts_with('\u{FEFF}'));
        assert!(csv.contains("192.168.1.1,GW,2,64"));
        assert!(csv.contains("router.local"));
        assert!(csv.contains("'+443"));
    }

    #[test]
    fn test_parse_mac_bytes() {
        assert_eq!(
            parse_mac_bytes("AA:BB:CC:DD:EE:FF"),
            Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF])
        );
        assert_eq!(
            parse_mac_bytes("00-11-22-33-44-55"),
            Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        assert_eq!(parse_mac_bytes("00:00:00:00:00:00"), None);
        assert_eq!(parse_mac_bytes("invalid"), None);
    }
}
