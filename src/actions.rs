use crate::config::AppConfig;
use crate::scanner::{HostEntry, HostStatus};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::{Path, PathBuf};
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
    #[serde(default)]
    pub network_key: String,
    pub hosts: Vec<HostEntry>,
}

/// Returns the auto-baseline path scoped by `(Gateway MAC, Target Scope)`.
pub fn auto_baseline_path(network_key: &str) -> PathBuf {
    AppConfig::data_dir()
        .join("baselines")
        .join(format!("{}.json", network_key))
}

/// Loads the persisted auto-baseline for a specific network profile if present.
pub fn load_auto_baseline(network_key: &str) -> Option<BaselineSnapshot> {
    let path = auto_baseline_path(network_key);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Persists the auto-baseline snapshot for a specific network profile.
pub fn save_auto_baseline(network_key: &str, snap: &BaselineSnapshot) {
    let path = auto_baseline_path(network_key);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(snap) {
        let _ = fs::write(path, json);
    }
}

/// Loads a baseline snapshot from an explicit file path (used by CLI `--diff`).
pub fn load_baseline_from_path(path: &Path) -> Result<BaselineSnapshot, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("读取基线文件失败: {}", e))?;
    serde_json::from_str(&raw).map_err(|e| format!("解析基线 JSON 失败: {}", e))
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
        "\u{FEFF}Status,IP,Gateway,Stealth,RTT_ms,TTL,Role,OS,WebFingerprint,Hostname,MAC,Vendor,IPv6,OpenPorts,HttpTitle,TLS_Subject,SMB,UPnP,SNMP,HygieneFlags,MacChangedFrom,PortDiff,Via,Note\n",
    );
    for h in hosts {
        let status = match h.status {
            HostStatus::Online => "Online",
            HostStatus::New => "New",
            HostStatus::Offline => "Offline",
        };
        let gw = if h.is_gateway { "GW" } else { "" };
        let stealth = if h.is_stealth { "Stealth" } else { "" };
        let rtt = h.rtt_ms.map(|v| v.to_string()).unwrap_or_default();
        let ttl = h.ttl.map(|v| v.to_string()).unwrap_or_default();
        let ports = h
            .open_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        let ipv6 = h.ipv6_addrs.join(" ");
        let hygiene = h.hygiene_flags.join(" | ");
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
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
            status,
            h.ip,
            gw,
            stealth,
            rtt,
            ttl,
            csv_escape(&h.device_role),
            csv_escape(&h.os_name),
            csv_escape(&h.web_fingerprint),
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
            csv_escape(&hygiene),
            csv_escape(mac_changed),
            csv_escape(&port_diff),
            csv_escape(&h.discovered_via),
            csv_escape(&h.note),
        ));
    }
    out
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Exports a standalone, self-contained HTML5 LAN Audit & Baseline Diff report.
pub fn hosts_to_html_diff_report(
    hosts: &[&HostEntry],
    scope: &str,
    profile_label: &str,
    elapsed_secs: f64,
    baseline_label: Option<&str>,
) -> String {
    let mut online = 0usize;
    let mut new_cnt = 0usize;
    let mut offline = 0usize;
    let mut mac_chg = 0usize;
    let mut hygiene_cnt = 0usize;
    for h in hosts {
        match h.status {
            HostStatus::Online => online += 1,
            HostStatus::New => {
                online += 1;
                new_cnt += 1;
            }
            HostStatus::Offline => offline += 1,
        }
        if h.mac_changed_from.is_some() {
            mac_chg += 1;
        }
        if !h.hygiene_flags.is_empty() {
            hygiene_cnt += 1;
        }
    }

    let mut rows_html = String::with_capacity(hosts.len() * 512);
    for h in hosts {
        let (st_cls, st_txt) = match h.status {
            HostStatus::New => ("badge-new", "★ 新增"),
            HostStatus::Online => ("badge-ok", "● 在线"),
            HostStatus::Offline => ("badge-off", "○ 离线"),
        };
        let mut ip_badges = String::new();
        if h.is_gateway {
            ip_badges.push_str(r#" <span class="pill pill-amber">GW</span>"#);
        }
        if h.is_stealth {
            ip_badges.push_str(r#" <span class="pill pill-muted">禁Ping</span>"#);
        }
        if let Some(ref old) = h.mac_changed_from {
            ip_badges.push_str(&format!(
                r#" <span class="pill pill-red" title="原 MAC: {}">⚠ MAC变更</span>"#,
                html_escape(old)
            ));
        }

        let rtt = h
            .rtt_ms
            .map(|v| format!("{} ms", v))
            .unwrap_or_else(|| "-".into());

        let role_os = if !h.device_role.is_empty() && !h.os_name.is_empty() {
            format!("{} · {}", html_escape(&h.device_role), html_escape(&h.os_name))
        } else if !h.os_name.is_empty() {
            html_escape(&h.os_name)
        } else if !h.device_role.is_empty() {
            html_escape(&h.device_role)
        } else {
            "-".into()
        };

        let name_cell = if !h.hostname.is_empty() {
            html_escape(&h.hostname)
        } else if !h.web_fingerprint.is_empty() {
            format!("[{}]", html_escape(&h.web_fingerprint))
        } else if !h.http_title.is_empty() {
            format!("[{}]", html_escape(&h.http_title))
        } else {
            "-".into()
        };

        let mut ports_html = String::new();
        for p in &h.open_ports {
            let cls = if h.added_ports.contains(p) {
                "pill pill-green"
            } else {
                "pill pill-blue"
            };
            ports_html.push_str(&format!(r#"<span class="{}">{}</span> "#, cls, p));
        }
        for p in &h.removed_ports {
            ports_html.push_str(&format!(r#"<span class="pill pill-red">-{}</span> "#, p));
        }
        if ports_html.is_empty() {
            ports_html.push('-');
        }

        let mut hygiene_html = String::new();
        for f in &h.hygiene_flags {
            hygiene_html.push_str(&format!(
                r#"<span class="pill pill-amber">{}</span> "#,
                html_escape(f)
            ));
        }
        if !h.web_fingerprint.is_empty() {
            hygiene_html.push_str(&format!(
                r#"<span class="pill pill-violet">{}</span> "#,
                html_escape(&h.web_fingerprint)
            ));
        }
        if hygiene_html.is_empty() {
            hygiene_html.push('-');
        }

        rows_html.push_str(&format!(
            "<tr>\
             <td><span class=\"badge {st_cls}\">{st_txt}</span></td>\
             <td class=\"mono\">{ip}{ip_badges}</td>\
             <td class=\"mono\">{rtt}</td>\
             <td>{role_os}</td>\
             <td>{name}</td>\
             <td class=\"mono\">{mac}</td>\
             <td>{vendor}</td>\
             <td>{ports}</td>\
             <td>{hygiene}</td>\
             <td>{note}</td>\
             </tr>\n",
            st_cls = st_cls,
            st_txt = st_txt,
            ip = h.ip,
            ip_badges = ip_badges,
            rtt = rtt,
            role_os = role_os,
            name = name_cell,
            mac = if h.mac.is_empty() { "-" } else { &h.mac },
            vendor = if h.vendor.is_empty() {
                "-".into()
            } else {
                html_escape(&h.vendor)
            },
            ports = ports_html,
            hygiene = hygiene_html,
            note = if h.note.is_empty() {
                "-".into()
            } else {
                html_escape(&h.note)
            },
        ));
    }

    let baseline_meta = baseline_label
        .map(|b| format!(" · 基线: {}", html_escape(b)))
        .unwrap_or_default();

    format!(
        r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>LanPulse v{ver} 局域网资产与基线差异报告</title>
<style>
  :root {{
    --bg: #0f172a; --card: #1e293b; --border: #334155;
    --text: #f1f5f9; --muted: #94a3b8;
    --blue: #38bdf8; --green: #34d399; --amber: #fbbf24; --red: #f87171; --violet: #a78bfa;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 24px; background: var(--bg); color: var(--text); font-family: "Segoe UI", "Microsoft YaHei", system-ui, sans-serif; font-size: 14px; }}
  .wrap {{ max-width: 1440px; margin: 0 auto; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 12px; margin-bottom: 18px; }}
  h1 {{ margin: 0; font-size: 22px; letter-spacing: 0.3px; }}
  .meta {{ color: var(--muted); font-size: 13px; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 12px 16px; }}
  .kpi .k {{ color: var(--muted); font-size: 12px; }}
  .kpi .v {{ font-size: 24px; font-weight: 700; margin-top: 4px; }}
  .table-wrap {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: middle; }}
  th {{ color: var(--muted); font-size: 12px; font-weight: 600; background: rgba(15,23,42,0.45); position: sticky; top: 0; }}
  tr:hover td {{ background: rgba(56,189,248,0.06); }}
  .mono {{ font-family: ui-monospace, Consolas, Menlo, monospace; font-size: 13px; white-space: nowrap; }}
  .badge, .pill {{ display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 11.5px; font-weight: 600; line-height: 1.4; }}
  .badge-ok {{ background: rgba(52,211,153,0.16); color: var(--green); }}
  .badge-new {{ background: rgba(56,189,248,0.18); color: var(--blue); }}
  .badge-off {{ background: rgba(148,163,184,0.16); color: var(--muted); }}
  .pill-blue {{ background: rgba(56,189,248,0.16); color: var(--blue); }}
  .pill-green {{ background: rgba(52,211,153,0.16); color: var(--green); }}
  .pill-amber {{ background: rgba(251,191,36,0.16); color: var(--amber); }}
  .pill-red {{ background: rgba(248,113,113,0.18); color: var(--red); }}
  .pill-violet {{ background: rgba(167,139,250,0.16); color: var(--violet); }}
  .pill-muted {{ background: rgba(148,163,184,0.16); color: var(--muted); }}
  footer {{ margin-top: 16px; color: var(--muted); font-size: 12px; text-align: right; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>LanPulse v{ver} 局域网资产与基线差异报告</h1>
    <div class="meta">目标: {scope} · 预设: {profile} · 耗时: {elapsed:.2}s{baseline_meta}</div>
  </header>
  <section class="kpis">
    <div class="kpi"><div class="k">在线设备</div><div class="v" style="color:var(--green)">{online}</div></div>
    <div class="kpi"><div class="k">较基线新增</div><div class="v" style="color:var(--blue)">{new_cnt}</div></div>
    <div class="kpi"><div class="k">较基线离线</div><div class="v" style="color:var(--muted)">{offline}</div></div>
    <div class="kpi"><div class="k">MAC 变更告警</div><div class="v" style="color:var(--red)">{mac_chg}</div></div>
    <div class="kpi"><div class="k">安全卫生提示</div><div class="v" style="color:var(--amber)">{hygiene_cnt}</div></div>
  </section>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>状态</th><th>IP 地址</th><th>延迟</th><th>角色 / 系统</th><th>主机名</th>
          <th>MAC 地址</th><th>厂商 (OUI)</th><th>开放端口 / Diff</th><th>Web 指纹与安全提示</th><th>备注</th>
        </tr>
      </thead>
      <tbody>
        {rows}
      </tbody>
    </table>
  </div>
  <footer>Generated by LanPulse v{ver} (Zero-Driver Windows LAN Scanner)</footer>
</div>
</body>
</html>"#,
        ver = env!("CARGO_PKG_VERSION"),
        scope = html_escape(scope),
        profile = html_escape(profile_label),
        elapsed = elapsed_secs,
        baseline_meta = baseline_meta,
        online = online,
        new_cnt = new_cnt,
        offline = offline,
        mac_chg = mac_chg,
        hygiene_cnt = hygiene_cnt,
        rows = rows_html,
    )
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
    #[allow(unused_variables)] ext: &str,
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
        let snap = load_baseline_from_path(&chosen)?;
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
        "html" => "HTML 审计报告 (*.html)\0*.html\0所有文件 (*.*)\0*.*\0\0",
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
    fn test_hosts_to_csv_has_bom_and_v2_fields() {
        let h = HostEntry {
            ip: Ipv4Addr::new(192, 168, 1, 1),
            status: HostStatus::Online,
            is_gateway: true,
            is_stealth: true,
            rtt_ms: Some(2),
            ttl: Some(64),
            os_category: OsCategory::Network,
            os_name: "OpenWrt 路由器".into(),
            device_role: "网关/路由器".into(),
            web_fingerprint: "OpenWrt LuCI".into(),
            hygiene_flags: vec!["明文 Telnet (23)".into()],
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
        assert!(csv.contains("192.168.1.1,GW,Stealth,2,64"));
        assert!(csv.contains("OpenWrt LuCI"));
        assert!(csv.contains("明文 Telnet (23)"));
        assert!(csv.contains("'+443"));
    }

    #[test]
    fn test_html_report_escapes_script_tags() {
        let h = HostEntry {
            ip: Ipv4Addr::new(10, 0, 0, 5),
            status: HostStatus::New,
            hostname: "<script>alert(1)</script>".into(),
            device_role: "NAS / 存储".into(),
            web_fingerprint: "Synology DSM".into(),
            hygiene_flags: vec!["自签名 TLS 证书".into()],
            open_ports: vec![5000],
            added_ports: vec![5000],
            ..HostEntry::default()
        };
        let html = hosts_to_html_diff_report(&[&h], "10.0.0.0/24", "基础", 1.23, Some("base.json"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("Synology DSM"));
        assert!(html.contains("自签名 TLS 证书"));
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
