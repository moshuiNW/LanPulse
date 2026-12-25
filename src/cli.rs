use crate::actions;
use crate::network::{list_adapters, parse_targets};
use crate::scanner::{
    parse_ports, HostEntry, HostStatus, ScanConfig, ScanEngine, ScanEvent, ScanProfile,
    TOP_100_PORTS, TOP_20_LAN_PORTS, TOP_5_TRIAGE_PORTS,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

/// Runs LanPulse in headless CLI mode when command-line flags are provided.
/// Returns `Some(exit_code)` if CLI handled execution, or `None` to launch the GUI.
/// Exit codes: `0` = OK, `1` = runtime/input error, `2` = CLI usage error, `3` = `--diff` detected changes.
pub fn try_run_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    attach_parent_console();

    let mut target_arg: Option<String> = None;
    let mut profile = ScanProfile::Standard;
    let mut ports_override: Option<String> = None;
    let mut concurrency_override: Option<usize> = None;
    let mut max_pps_override: Option<u32> = None;
    let mut ping_timeout_override: Option<u32> = None;
    let mut tcp_timeout_override: Option<u64> = None;
    let mut snmp_community = String::new();
    let mut json_out: Option<String> = None;
    let mut csv_out: Option<String> = None;
    let mut html_out: Option<String> = None;
    let mut diff_baseline_path: Option<String> = None;
    let mut enable_multicast_override: Option<bool> = None;
    let mut enable_rdns_override: Option<bool> = None;
    let mut enable_banners_override: Option<bool> = None;
    let mut adaptive_rtt = true;
    let mut enable_proxy_check = true;
    let mut exclude_self = true;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Some(0);
            }
            "-V" | "--version" => {
                println!("LanPulse v{}", env!("CARGO_PKG_VERSION"));
                return Some(0);
            }
            "-t" | "--cidr" | "--target" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    target_arg = Some(v.clone());
                }
            }
            "--profile" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    if let Some(p) = ScanProfile::from_cli_str(v) {
                        profile = p;
                    } else {
                        eprintln!(
                            "未知预设: {} (可选: turbo | standard | deep | large | quiet)",
                            v
                        );
                        return Some(2);
                    }
                }
            }
            "-p" | "--ports" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    ports_override = Some(v.clone());
                }
            }
            "-c" | "--concurrency" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    concurrency_override = Some(v.clamp(8, 512));
                }
            }
            "--max-pps" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u32>().ok()) {
                    max_pps_override = Some(v);
                }
            }
            "--ping-timeout" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u32>().ok()) {
                    ping_timeout_override = Some(v.clamp(60, 2000));
                }
            }
            "--tcp-timeout" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    tcp_timeout_override = Some(v.clamp(50, 2000));
                }
            }
            "--snmp" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    snmp_community = v.clone();
                }
            }
            "--json" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    json_out = Some(v.clone());
                }
            }
            "--csv" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    csv_out = Some(v.clone());
                }
            }
            "--html" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    html_out = Some(v.clone());
                }
            }
            "--diff" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    diff_baseline_path = Some(v.clone());
                }
            }
            "--no-multicast" => enable_multicast_override = Some(false),
            "--no-rdns" => enable_rdns_override = Some(false),
            "--no-banners" => enable_banners_override = Some(false),
            "--no-adaptive-rtt" => adaptive_rtt = false,
            "--no-proxy-check" => enable_proxy_check = false,
            "--include-self" => exclude_self = false,
            other => {
                if !other.starts_with('-') && target_arg.is_none() {
                    target_arg = Some(other.to_string());
                } else {
                    eprintln!("未知参数: {} (使用 --help 查看用法)", other);
                    return Some(2);
                }
            }
        }
        i += 1;
    }

    let baseline_snap = if let Some(ref bpath) = diff_baseline_path {
        match actions::load_baseline_from_path(Path::new(bpath)) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("{}", e);
                return Some(1);
            }
        }
    } else {
        None
    };

    let adapters = list_adapters();
    let default_cidr = adapters
        .first()
        .map(|a| a.cidr())
        .unwrap_or_else(|| "192.168.1.0/24".to_string());
    let target_str = target_arg.unwrap_or(default_cidr);

    let mut targets = match parse_targets(&target_str) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("目标解析失败: {}", e);
            return Some(1);
        }
    };

    if exclude_self {
        let local_ips: HashSet<Ipv4Addr> = adapters.iter().map(|a| a.ip).collect();
        targets.retain(|ip| !local_ips.contains(ip));
    }

    let params = profile.params();
    let ports: Vec<u16> = if let Some(ref p_arg) = ports_override {
        match p_arg.to_ascii_lowercase().as_str() {
            "fast" | "none" | "0" => Vec::new(),
            "top5" => TOP_5_TRIAGE_PORTS.to_vec(),
            "common" | "top20" => TOP_20_LAN_PORTS.to_vec(),
            "top100" | "deep" => TOP_100_PORTS.to_vec(),
            custom => parse_ports(custom),
        }
    } else {
        params.ports.clone()
    };

    let concurrency = concurrency_override.unwrap_or(params.concurrency);
    let max_pps = max_pps_override.unwrap_or(params.max_pps);
    let ping_timeout_ms = ping_timeout_override.unwrap_or(params.icmp_timeout_ms);
    let tcp_timeout_ms = tcp_timeout_override.unwrap_or(params.tcp_timeout_ms as u64);
    let enable_multicast = enable_multicast_override.unwrap_or(params.enable_multicast_async);
    let resolve_hostname = enable_rdns_override.unwrap_or(params.enable_rdns);
    let enable_banners = enable_banners_override.unwrap_or(params.enable_banners);

    let primary = adapters.first();
    let gateways: HashSet<Ipv4Addr> = adapters
        .iter()
        .flat_map(|a| a.gateways.iter().copied())
        .collect();

    println!(
        "LanPulse v{} CLI [{}] — scanning {} targets ({} ports, {} workers)...",
        env!("CARGO_PKG_VERSION"),
        profile.label(),
        targets.len(),
        ports.len(),
        concurrency
    );

    let config = ScanConfig {
        scan_id: 1,
        profile,
        targets,
        local_ip: primary.map(|a| a.ip),
        local_prefix: primary.map(|a| a.prefix_len).unwrap_or(24),
        gateways,
        is_virtual_adapter: primary.map(|a| a.is_virtual).unwrap_or(false),
        is_wifi_adapter: primary.map(|a| a.is_wifi).unwrap_or(false),
        auto_wifi_throttle: true,
        adaptive_rtt,
        arp_fallback_threads: params.arp_fallback_threads,
        max_pps,
        skip_icmp_if_arp_alive: params.skip_icmp_if_arp_alive,
        icmp_retries: params.icmp_retries,
        arp_fallback_icmp: params.use_tcp_ping_fallback,
        enable_multicast_discovery: enable_multicast,
        fetch_upnp_xml: params.fetch_upnp_xml,
        enable_netbios_mdns_unicast: params.enable_netbios_mdns_unicast && resolve_hostname,
        enable_banners,
        enable_tls_smb_probe: params.enable_tls_smb && enable_banners,
        enable_proxy_check,
        snmp_community,
        ports,
        concurrency,
        ping_timeout_ms,
        tcp_timeout_ms,
        tcp_timeout_min_ms: params.tcp_timeout_min_ms as u64,
        tcp_timeout_max_ms: params.tcp_timeout_max_ms as u64,
        banner_timeout_ms: params.banner_timeout_ms as u64,
        rdns_timeout_ms: params.rdns_timeout_ms as u64,
        resolve_hostname,
        detect_os: true,
    };

    let mut engine = ScanEngine::new();
    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    engine.start_scan(config, tx, cancel, None);

    let mut hosts: HashMap<Ipv4Addr, HostEntry> = HashMap::new();
    let mut elapsed_ms = 0u128;

    while let Ok(ev) = rx.recv() {
        match ev {
            ScanEvent::ProxyWarning {
                intercepted_ports, ..
            } => {
                eprintln!(
                    "[WARN] 检测到透明代理/安全软件拦截端口 {:?}，已自动排除",
                    intercepted_ports
                );
            }
            ScanEvent::DiagnosticWarning { message, .. } => {
                eprintln!("[DIAG] {}", message);
            }
            ScanEvent::HostFound { entry, .. } | ScanEvent::HostUpdated { entry, .. } => {
                hosts.insert(entry.ip, entry);
            }
            ScanEvent::MulticastEnriched { hit, .. } => {
                if let Some(entry) = hosts.get_mut(&hit.ip) {
                    if entry.hostname.is_empty() {
                        if let Some(name) = hit.hostname {
                            entry.hostname = name;
                        }
                    }
                    if entry.upnp_info.is_empty() {
                        if let Some(upnp) = hit.upnp_info {
                            entry.upnp_info = upnp;
                        }
                    }
                    for s in hit.services {
                        if !entry.services.contains(&s) {
                            entry.services.push(s);
                        }
                    }
                }
            }
            ScanEvent::PostHarvestUpdate {
                mac_backfills,
                arp_conflicts,
                proxy_arp_ips,
                ..
            } => {
                for (ip, mac, vendor, ipv6s) in mac_backfills {
                    if let Some(entry) = hosts.get_mut(&ip) {
                        if entry.mac.is_empty() {
                            entry.mac = mac;
                        }
                        if entry.vendor.is_empty() {
                            entry.vendor = vendor;
                        }
                        for v6 in ipv6s {
                            if !entry.ipv6_addrs.contains(&v6) {
                                entry.ipv6_addrs.push(v6);
                            }
                        }
                    }
                }
                for ip in arp_conflicts {
                    if let Some(entry) = hosts.get_mut(&ip) {
                        entry.push_hygiene_flag("ARP 冲突 (同 IP 多 MAC)");
                    }
                }
                for ip in proxy_arp_ips {
                    if let Some(entry) = hosts.get_mut(&ip) {
                        entry.push_hygiene_flag("疑似 Proxy-ARP / 虚拟映射");
                    }
                }
            }
            ScanEvent::Finished {
                elapsed_ms: ms, ..
            } => {
                elapsed_ms = ms;
                break;
            }
            _ => {}
        }
    }

    // Apply --diff baseline comparison if requested
    let mut diff_changes = 0usize;
    if let Some(ref snap) = baseline_snap {
        let prev_map: HashMap<Ipv4Addr, &HostEntry> =
            snap.hosts.iter().map(|h| (h.ip, h)).collect();
        for entry in hosts.values_mut() {
            if let Some(prev) = prev_map.get(&entry.ip) {
                if !prev.mac.is_empty() && !entry.mac.is_empty() && prev.mac != entry.mac {
                    entry.mac_changed_from = Some(prev.mac.clone());
                    diff_changes += 1;
                }
                let prev_set: HashSet<u16> = prev.open_ports.iter().copied().collect();
                let curr_set: HashSet<u16> = entry.open_ports.iter().copied().collect();
                entry.added_ports = entry
                    .open_ports
                    .iter()
                    .copied()
                    .filter(|p| !prev_set.contains(p))
                    .collect();
                entry.removed_ports = prev
                    .open_ports
                    .iter()
                    .copied()
                    .filter(|p| !curr_set.contains(p))
                    .collect();
                if !entry.added_ports.is_empty() || !entry.removed_ports.is_empty() {
                    diff_changes += 1;
                }
            } else {
                entry.status = HostStatus::New;
                diff_changes += 1;
            }
        }
        for (ip, prev) in &prev_map {
            if !hosts.contains_key(ip) {
                let mut offline = (*prev).clone();
                offline.status = HostStatus::Offline;
                offline.rtt_ms = None;
                hosts.insert(*ip, offline);
                diff_changes += 1;
            }
        }
    }

    let mut sorted: Vec<&HostEntry> = hosts.values().collect();
    sorted.sort_by_key(|h| u32::from(h.ip));

    println!(
        "\n{:<5} {:<16} {:<6} {:<16} {:<19} {:<18} {}",
        "ST", "IP", "RTT", "Role/OS", "MAC", "Hostname", "Ports"
    );
    println!("{}", "-".repeat(104));
    for h in &sorted {
        let st = match h.status {
            HostStatus::New => "NEW",
            HostStatus::Online => "ON",
            HostStatus::Offline => "OFF",
        };
        let rtt = h
            .rtt_ms
            .map(|v| format!("{}ms", v))
            .unwrap_or_else(|| "-".into());
        let ports_s = h
            .open_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let ip_col = if h.is_gateway {
            format!("{}*", h.ip)
        } else {
            h.ip.to_string()
        };
        let os_col = if !h.os_name.is_empty() {
            &h.os_name
        } else if !h.device_role.is_empty() {
            &h.device_role
        } else {
            "-"
        };
        println!(
            "{:<5} {:<16} {:<6} {:<16} {:<19} {:<18} {}",
            st,
            ip_col,
            rtt,
            truncate_str(os_col, 15),
            if h.mac.is_empty() { "-" } else { &h.mac },
            truncate_str(
                if h.hostname.is_empty() {
                    "-"
                } else {
                    &h.hostname
                },
                17
            ),
            ports_s
        );
    }

    let online_cnt = sorted
        .iter()
        .filter(|h| h.status != HostStatus::Offline)
        .count();
    let elapsed_secs = elapsed_ms as f64 / 1000.0;
    println!(
        "\nDone: {} host(s) online in {:.2}s",
        online_cnt, elapsed_secs
    );
    if diff_baseline_path.is_some() {
        println!(
            "Baseline Diff: {} change(s) detected (exit code {})",
            diff_changes,
            if diff_changes > 0 { 3 } else { 0 }
        );
    }

    if let Some(path) = json_out {
        match serde_json::to_string_pretty(&sorted)
            .map_err(|e| e.to_string())
            .and_then(|s| fs::write(&path, s).map_err(|e| e.to_string()))
        {
            Ok(()) => println!("Saved JSON: {}", path),
            Err(e) => eprintln!("JSON 写入失败: {}", e),
        }
    }
    if let Some(path) = csv_out {
        let csv = actions::hosts_to_csv(&sorted);
        match fs::write(&path, csv) {
            Ok(()) => println!("Saved CSV: {}", path),
            Err(e) => eprintln!("CSV 写入失败: {}", e),
        }
    }
    if let Some(path) = html_out {
        let html = actions::hosts_to_html_diff_report(
            &sorted,
            &target_str,
            profile.label(),
            elapsed_secs,
            diff_baseline_path.as_deref(),
        );
        match fs::write(&path, html) {
            Ok(()) => println!("Saved HTML: {}", path),
            Err(e) => eprintln!("HTML 写入失败: {}", e),
        }
    }

    if diff_baseline_path.is_some() && diff_changes > 0 {
        Some(3)
    } else {
        Some(0)
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars && max_chars > 1 {
        out.pop();
        out.push('…');
    }
    out
}

fn print_help() {
    println!(
        r#"LanPulse v{} — Modern Single-File LAN IP Scanner (GUI + CLI)

Usage:
  LanPulse.exe                          Launch GUI
  LanPulse.exe [OPTIONS]                Run headless CLI scan

Options:
  -t, --cidr <TARGET>      CIDR / range / IP list (default: active adapter subnet)
      --profile <NAME>     Scan profile: turbo | standard | deep | large | quiet
  -p, --ports <PORTS>      none | top5 | common | top100 | custom list (e.g. 22,80,443)
  -c, --concurrency <N>    Worker concurrency 8..512 (default: from profile)
      --max-pps <N>        Rate limit in probes/sec (0 = unlimited)
      --ping-timeout <MS>  ICMP timeout in ms (60..2000)
      --tcp-timeout <MS>   Base TCP timeout in ms (50..2000)
      --snmp <COMMUNITY>   Optional read-only SNMP v2c community string
      --diff <FILE>        Compare against baseline JSON (exits with code 3 on drift)
      --json <FILE>        Export results to JSON file
      --csv <FILE>         Export results to UTF-8 BOM CSV file
      --html <FILE>        Export standalone HTML5 audit & diff report
      --no-multicast       Disable parallel SSDP/mDNS/WSD multicast discovery
      --no-rdns            Disable hostname/rDNS resolution
      --no-banners         Disable HTTP/TLS/SMB/SSH banner probing
      --no-adaptive-rtt    Disable SRTT/RTTVAR adaptive TCP timeout
      --no-proxy-check     Disable RFC 5737 transparent-proxy port check
      --include-self       Include local adapter IPs in scan targets
  -V, --version            Show version
  -h, --help               Show this help message"#,
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(windows)]
fn attach_parent_console() {
    use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};
    unsafe {
        let _ = AttachConsole(ATTACH_PARENT_PROCESS);
    }
}

#[cfg(not(windows))]
fn attach_parent_console() {}
