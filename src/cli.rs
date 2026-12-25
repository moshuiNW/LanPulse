use crate::actions;
use crate::network::{list_adapters, parse_targets};
use crate::scanner::{
    parse_ports, HostEntry, ScanConfig, ScanEngine, ScanEvent, ScanPreset, TOP_100_PORTS,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

/// Runs LanPulse in headless CLI mode when command-line flags are provided.
/// Returns `Some(exit_code)` if CLI handled execution, or `None` to launch the GUI.
pub fn try_run_cli() -> Option<i32> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        return None;
    }

    attach_parent_console();

    let mut target_arg: Option<String> = None;
    let mut ports_arg = "common".to_string();
    let mut concurrency: usize = 128;
    let mut snmp_community = String::new();
    let mut json_out: Option<String> = None;
    let mut csv_out: Option<String> = None;
    let mut enable_multicast = true;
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
            "-p" | "--ports" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    ports_arg = v.clone();
                }
            }
            "-c" | "--concurrency" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    concurrency = v.clamp(16, 256);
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
            "--no-multicast" => enable_multicast = false,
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

    let ports: Vec<u16> = match ports_arg.to_ascii_lowercase().as_str() {
        "fast" | "none" => Vec::new(),
        "common" => ScanPreset::CommonServices.default_ports().to_vec(),
        "devops" => ScanPreset::DevOps.default_ports().to_vec(),
        "top100" => TOP_100_PORTS.to_vec(),
        custom => parse_ports(custom),
    };

    let primary = adapters.first();
    let gateways: HashSet<Ipv4Addr> = adapters
        .iter()
        .flat_map(|a| a.gateways.iter().copied())
        .collect();

    println!(
        "LanPulse v{} CLI — scanning {} targets ({} ports, {} workers)...",
        env!("CARGO_PKG_VERSION"),
        targets.len(),
        ports.len(),
        concurrency
    );

    let config = ScanConfig {
        scan_id: 1,
        targets,
        local_ip: primary.map(|a| a.ip),
        local_prefix: primary.map(|a| a.prefix_len).unwrap_or(24),
        gateways,
        is_virtual_adapter: primary.map(|a| a.is_virtual).unwrap_or(false),
        arp_fallback_icmp: false,
        enable_multicast_discovery: enable_multicast,
        enable_tls_smb_probe: true,
        enable_proxy_check,
        snmp_community,
        ports,
        concurrency,
        ping_timeout_ms: 260,
        tcp_timeout_ms: 180,
        resolve_hostname: true,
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
            ScanEvent::HostFound { entry, .. } | ScanEvent::HostUpdated { entry, .. } => {
                hosts.insert(entry.ip, entry);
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

    let mut sorted: Vec<&HostEntry> = hosts.values().collect();
    sorted.sort_by_key(|h| u32::from(h.ip));

    println!(
        "\n{:<16} {:<6} {:<18} {:<19} {:<20} {}",
        "IP", "RTT", "OS", "MAC", "Hostname", "Ports"
    );
    println!("{}", "-".repeat(96));
    for h in &sorted {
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
        println!(
            "{:<16} {:<6} {:<18} {:<19} {:<20} {}",
            ip_col,
            rtt,
            truncate_str(&h.os_name, 17),
            if h.mac.is_empty() { "-" } else { &h.mac },
            truncate_str(
                if h.hostname.is_empty() {
                    "-"
                } else {
                    &h.hostname
                },
                19
            ),
            ports_s
        );
    }
    println!(
        "\nDone: {} host(s) online in {:.2}s",
        sorted.len(),
        elapsed_ms as f64 / 1000.0
    );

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

    Some(0)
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
  -p, --ports <PORTS>      fast | common | devops | top100 | custom list (e.g. 22,80,443)
  -c, --concurrency <N>    Worker concurrency 16..256 (default: 128)
      --snmp <COMMUNITY>   Optional read-only SNMP v2c community string
      --json <FILE>        Export results to JSON file
      --csv <FILE>         Export results to UTF-8 BOM CSV file
      --no-multicast       Disable SSDP/UPnP/mDNS/WSD multicast burst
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
