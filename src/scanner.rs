use crate::network::{is_same_subnet, permute_targets, read_neighbor_cache, NeighborCache};
use crate::oui::{format_mac, lookup_vendor, virtual_mac_hypervisor};
use crate::protocols::{
    decode_dns_name, decode_gbk_or_lossy, detect_intercepted_ports, match_web_fingerprint,
    probe_smb_ntlm_info, probe_tls_cert_info, query_snmp_v2c, read_http_info_from_stream,
    read_service_banner, run_multicast_streaming, skip_dns_name, MulticastDiscovery, MulticastHit,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
#[cfg(not(windows))]
use std::net::SocketAddr;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// Top 100 common TCP ports for deep inspection & Deep profile.
pub const TOP_100_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 67, 68, 69, 80, 81, 88, 110, 111, 123, 135, 137, 138, 139, 143, 161, 179,
    389, 443, 445, 465, 500, 502, 514, 515, 548, 554, 587, 631, 636, 873, 902, 993, 995, 1080,
    1194, 1433, 1521, 1723, 1883, 1900, 2049, 2181, 2375, 2376, 3000, 3128, 3306, 3389, 3690,
    4000, 4443, 4500, 5000, 5001, 5060, 5353, 5432, 5555, 5601, 5672, 5800, 5900, 5901, 5985,
    5986, 6379, 6443, 6667, 7000, 7001, 7080, 8000, 8001, 8006, 8008, 8080, 8081, 8088, 8090,
    8123, 8200, 8443, 8880, 8883, 8888, 9000, 9001, 9090, 9100, 9200, 9443, 10000, 11211, 27017,
    32400,
];

/// Top 20 common LAN service ports used by Standard (基础) profile.
pub const TOP_20_LAN_PORTS: &[u16] = &[
    21, 22, 23, 53, 80, 139, 443, 445, 554, 1883, 3306, 3389, 5000, 5432, 5555, 6379, 8000, 8080,
    8443, 9100,
];

/// Top 5 triage ports used by LargeSubnet (大网段) profile.
pub const TOP_5_TRIAGE_PORTS: &[u16] = &[22, 80, 443, 445, 3389];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostStatus {
    Online,
    New,
    Offline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OsCategory {
    Windows,
    Linux,
    Android,
    Apple,
    Network,
    Unknown,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct HostEntry {
    pub ip: Ipv4Addr,
    pub status: HostStatus,
    pub is_gateway: bool,
    pub is_stealth: bool,
    pub rtt_ms: Option<u32>,
    pub ttl: Option<u8>,
    pub os_category: OsCategory,
    pub os_name: String,
    pub os_evidence: String,
    pub device_role: String,
    pub web_fingerprint: String,
    pub hygiene_flags: Vec<String>,
    pub http_title: String,
    pub http_server: String,
    pub ssh_banner: String,
    pub tls_subject: String,
    pub smb_info: String,
    pub upnp_info: String,
    pub snmp_info: String,
    pub services: Vec<String>,
    pub hostname: String,
    pub mac: String,
    pub vendor: String,
    pub ipv6_addrs: Vec<String>,
    pub open_ports: Vec<u16>,
    pub note: String,
    pub discovered_via: String,
    /// Set when the same IP was previously observed with a different MAC address.
    pub mac_changed_from: Option<String>,
    /// Ports newly opened compared to previous scan / loaded baseline.
    pub added_ports: Vec<u16>,
    /// Ports closed compared to previous scan / loaded baseline.
    pub removed_ports: Vec<u16>,
    /// Recent RTT samples (ms) for sparkline visualization in the detail drawer.
    #[serde(skip)]
    pub rtt_history: Vec<u32>,
    #[serde(skip)]
    pub enriching: bool,
    #[serde(skip)]
    pub search_blob: String,
}

impl Default for HostEntry {
    fn default() -> Self {
        Self {
            ip: Ipv4Addr::UNSPECIFIED,
            status: HostStatus::Online,
            is_gateway: false,
            is_stealth: false,
            rtt_ms: None,
            ttl: None,
            os_category: OsCategory::Unknown,
            os_name: String::new(),
            os_evidence: String::new(),
            device_role: String::new(),
            web_fingerprint: String::new(),
            hygiene_flags: Vec::new(),
            http_title: String::new(),
            http_server: String::new(),
            ssh_banner: String::new(),
            tls_subject: String::new(),
            smb_info: String::new(),
            upnp_info: String::new(),
            snmp_info: String::new(),
            services: Vec::new(),
            hostname: String::new(),
            mac: String::new(),
            vendor: String::new(),
            ipv6_addrs: Vec::new(),
            open_ports: Vec::new(),
            note: String::new(),
            discovered_via: String::new(),
            mac_changed_from: None,
            added_ports: Vec::new(),
            removed_ports: Vec::new(),
            rtt_history: Vec::new(),
            enriching: false,
            search_blob: String::new(),
        }
    }
}

impl HostEntry {
    pub fn push_hygiene_flag(&mut self, flag: impl Into<String>) {
        let f = flag.into();
        if !f.is_empty() && !self.hygiene_flags.contains(&f) {
            self.hygiene_flags.push(f);
        }
    }

    /// Pre-computes a single lowercase search string so UI filtering never allocates per frame.
    pub fn rebuild_search_blob(&mut self) {
        let mut blob = String::with_capacity(240);
        blob.push_str(&self.ip.to_string());
        blob.push(' ');
        if self.is_gateway {
            blob.push_str("gw gateway 网关 ");
        }
        if self.is_stealth {
            blob.push_str("stealth 禁ping 隐身 ");
        }
        if self.mac_changed_from.is_some() {
            blob.push_str("mac变更 conflict spoof ");
        }
        for s in [
            &self.os_name,
            &self.device_role,
            &self.web_fingerprint,
            &self.hostname,
            &self.mac,
            &self.vendor,
            &self.http_title,
            &self.http_server,
            &self.ssh_banner,
            &self.tls_subject,
            &self.smb_info,
            &self.upnp_info,
            &self.snmp_info,
            &self.note,
        ] {
            if !s.is_empty() {
                blob.push_str(&s.to_lowercase());
                blob.push(' ');
            }
        }
        for flag in &self.hygiene_flags {
            blob.push_str(&flag.to_lowercase());
            blob.push(' ');
        }
        for v6 in &self.ipv6_addrs {
            blob.push_str(&v6.to_lowercase());
            blob.push(' ');
        }
        for p in &self.open_ports {
            blob.push_str(&p.to_string());
            blob.push(',');
        }
        self.search_blob = blob;
    }
}

/// Full-pipeline Scan Profiles linking discovery mode, concurrency, pacing, adaptive RTT,
/// port scope, and protocol enrichment depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanProfile {
    Turbo,
    Standard,
    Deep,
    LargeSubnet,
    Quiet,
    Custom,
}

impl Default for ScanProfile {
    fn default() -> Self {
        Self::Standard
    }
}

#[derive(Clone, Debug)]
pub struct ProfileParams {
    pub concurrency: usize,
    /// Max concurrent blocking SendARP fallback calls (0 = use GetIpNetTable2 pre/post harvest only).
    pub arp_fallback_threads: usize,
    /// Optional token-bucket rate limit in probes/sec (0 = unlimited).
    pub max_pps: u32,
    pub icmp_timeout_ms: u32,
    pub icmp_retries: u8,
    pub tcp_timeout_ms: u32,
    pub tcp_timeout_min_ms: u32,
    pub tcp_timeout_max_ms: u32,
    pub banner_timeout_ms: u32,
    pub rdns_timeout_ms: u32,
    pub skip_icmp_if_arp_alive: bool,
    pub use_tcp_ping_fallback: bool,
    pub enable_multicast_async: bool,
    pub fetch_upnp_xml: bool,
    pub enable_netbios_mdns_unicast: bool,
    pub enable_rdns: bool,
    pub enable_banners: bool,
    pub enable_tls_smb: bool,
    pub enable_snmp: bool,
    pub ports: Vec<u16>,
}

impl ScanProfile {
    pub fn all() -> [ScanProfile; 6] {
        [
            Self::Turbo,
            Self::Standard,
            Self::Deep,
            Self::LargeSubnet,
            Self::Quiet,
            Self::Custom,
        ]
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Turbo => "极速 (秒扫存活)",
            Self::Standard => "基础 (20端口·均衡)",
            Self::Deep => "全面 (Top100·深度)",
            Self::LargeSubnet => "大网段 (/22~/16)",
            Self::Quiet => "低干扰 (限速静默)",
            Self::Custom => "自定义",
        }
    }

    pub fn short_desc(self) -> &'static str {
        match self {
            Self::Turbo => "仅异步ICMP+邻居表+并行组播，无端口扫描，/24 约 0.5~1.2s",
            Self::Standard => "异步ICMP+ARP补漏+Top20端口+全协议指纹+自适应超时，/24 约 2.5~6s",
            Self::Deep => "Top100端口+ICMP重试+全Banner/TLS/SMB/UPnP/SNMP深度审计",
            Self::LargeSubnet => "禁用ARP/组播，高并发异步ICMP+Top5快速定性，适合跨网段大范围扫描",
            Self::Quiet => "限速 ≤20 pps + 被动组播优先，避免触发IDS告警或打挂脆弱设备",
            Self::Custom => "使用你在「设置」面板与自定义端口栏中的手动参数",
        }
    }

    pub fn from_cli_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "turbo" | "fast" | "ultra" => Some(Self::Turbo),
            "standard" | "basic" | "balanced" | "default" => Some(Self::Standard),
            "deep" | "full" | "all" | "comprehensive" => Some(Self::Deep),
            "large" | "largesubnet" | "subnet" | "cidr" => Some(Self::LargeSubnet),
            "quiet" | "stealth" | "polite" | "slow" => Some(Self::Quiet),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn params(self) -> ProfileParams {
        match self {
            Self::Turbo => ProfileParams {
                concurrency: 256,
                arp_fallback_threads: 0,
                max_pps: 0,
                icmp_timeout_ms: 120,
                icmp_retries: 0,
                tcp_timeout_ms: 120,
                tcp_timeout_min_ms: 50,
                tcp_timeout_max_ms: 250,
                banner_timeout_ms: 0,
                rdns_timeout_ms: 0,
                skip_icmp_if_arp_alive: true,
                use_tcp_ping_fallback: false,
                enable_multicast_async: true,
                fetch_upnp_xml: false,
                enable_netbios_mdns_unicast: false,
                enable_rdns: false,
                enable_banners: false,
                enable_tls_smb: false,
                enable_snmp: false,
                ports: Vec::new(),
            },
            Self::Standard => ProfileParams {
                concurrency: 128,
                arp_fallback_threads: 32,
                max_pps: 0,
                icmp_timeout_ms: 240,
                icmp_retries: 0,
                tcp_timeout_ms: 220,
                tcp_timeout_min_ms: 60,
                tcp_timeout_max_ms: 500,
                banner_timeout_ms: 220,
                rdns_timeout_ms: 350,
                skip_icmp_if_arp_alive: false,
                use_tcp_ping_fallback: true,
                enable_multicast_async: true,
                fetch_upnp_xml: true,
                enable_netbios_mdns_unicast: true,
                enable_rdns: true,
                enable_banners: true,
                enable_tls_smb: true,
                enable_snmp: false,
                ports: TOP_20_LAN_PORTS.to_vec(),
            },
            Self::Deep => ProfileParams {
                concurrency: 128,
                arp_fallback_threads: 32,
                max_pps: 400,
                icmp_timeout_ms: 500,
                icmp_retries: 1,
                tcp_timeout_ms: 450,
                tcp_timeout_min_ms: 80,
                tcp_timeout_max_ms: 1200,
                banner_timeout_ms: 400,
                rdns_timeout_ms: 600,
                skip_icmp_if_arp_alive: false,
                use_tcp_ping_fallback: true,
                enable_multicast_async: true,
                fetch_upnp_xml: true,
                enable_netbios_mdns_unicast: true,
                enable_rdns: true,
                enable_banners: true,
                enable_tls_smb: true,
                enable_snmp: true,
                ports: TOP_100_PORTS.to_vec(),
            },
            Self::LargeSubnet => ProfileParams {
                concurrency: 384,
                arp_fallback_threads: 0,
                max_pps: 1000,
                icmp_timeout_ms: 220,
                icmp_retries: 0,
                tcp_timeout_ms: 200,
                tcp_timeout_min_ms: 50,
                tcp_timeout_max_ms: 450,
                banner_timeout_ms: 200,
                rdns_timeout_ms: 250,
                skip_icmp_if_arp_alive: true,
                use_tcp_ping_fallback: false,
                enable_multicast_async: false,
                fetch_upnp_xml: false,
                enable_netbios_mdns_unicast: false,
                enable_rdns: true,
                enable_banners: true,
                enable_tls_smb: false,
                enable_snmp: false,
                ports: TOP_5_TRIAGE_PORTS.to_vec(),
            },
            Self::Quiet => ProfileParams {
                concurrency: 16,
                arp_fallback_threads: 4,
                max_pps: 20,
                icmp_timeout_ms: 800,
                icmp_retries: 0,
                tcp_timeout_ms: 800,
                tcp_timeout_min_ms: 200,
                tcp_timeout_max_ms: 1500,
                banner_timeout_ms: 800,
                rdns_timeout_ms: 800,
                skip_icmp_if_arp_alive: true,
                use_tcp_ping_fallback: false,
                enable_multicast_async: true,
                fetch_upnp_xml: false,
                enable_netbios_mdns_unicast: false,
                enable_rdns: true,
                enable_banners: false,
                enable_tls_smb: false,
                enable_snmp: false,
                ports: Vec::new(),
            },
            Self::Custom => Self::Standard.params(),
        }
    }
}

pub fn parse_ports(input: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for token in input.split(|c| c == ',' || c == ' ' || c == ';') {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((a, b)) = t.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                let (lo, hi) = if start <= end { (start, end) } else { (end, start) };
                for p in lo..=hi {
                    if p > 0 {
                        ports.push(p);
                    }
                    if ports.len() >= 1024 {
                        break;
                    }
                }
            }
        } else if let Ok(p) = t.parse::<u16>() {
            if p > 0 {
                ports.push(p);
            }
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub scan_id: u64,
    pub profile: ScanProfile,
    pub targets: Vec<Ipv4Addr>,
    pub local_ip: Option<Ipv4Addr>,
    pub local_prefix: u8,
    pub gateways: HashSet<Ipv4Addr>,
    pub is_virtual_adapter: bool,
    pub is_wifi_adapter: bool,
    pub auto_wifi_throttle: bool,
    pub adaptive_rtt: bool,
    pub arp_fallback_threads: usize,
    pub max_pps: u32,
    pub skip_icmp_if_arp_alive: bool,
    pub icmp_retries: u8,
    pub arp_fallback_icmp: bool,
    pub enable_multicast_discovery: bool,
    pub fetch_upnp_xml: bool,
    pub enable_netbios_mdns_unicast: bool,
    pub enable_banners: bool,
    pub enable_tls_smb_probe: bool,
    pub enable_proxy_check: bool,
    pub snmp_community: String,
    pub ports: Vec<u16>,
    pub concurrency: usize,
    pub ping_timeout_ms: u32,
    pub tcp_timeout_ms: u64,
    pub tcp_timeout_min_ms: u64,
    pub tcp_timeout_max_ms: u64,
    pub banner_timeout_ms: u64,
    pub rdns_timeout_ms: u64,
    pub resolve_hostname: bool,
    pub detect_os: bool,
}

pub enum ScanEvent {
    ProxyWarning {
        scan_id: u64,
        intercepted_ports: Vec<u16>,
    },
    DiagnosticWarning {
        scan_id: u64,
        message: String,
    },
    HostFound {
        scan_id: u64,
        entry: HostEntry,
    },
    HostUpdated {
        scan_id: u64,
        entry: HostEntry,
    },
    /// Streamed mDNS / SSDP / WSD hit arriving concurrently during Stage 1/2.
    MulticastEnriched {
        scan_id: u64,
        hit: MulticastHit,
    },
    /// Post-ICMP GetIpNetTable2 harvest backfilling MAC/IPv6 + ARP conflict/Proxy-ARP anomalies.
    PostHarvestUpdate {
        scan_id: u64,
        mac_backfills: Vec<(Ipv4Addr, String, String, Vec<String>)>,
        arp_conflicts: Vec<Ipv4Addr>,
        proxy_arp_ips: Vec<Ipv4Addr>,
    },
    Progress {
        scan_id: u64,
        done: usize,
        total: usize,
        enrich_done: usize,
        enrich_total: usize,
        active_workers: usize,
    },
    Finished {
        scan_id: u64,
        elapsed_ms: u128,
        cancelled: bool,
    },
    SingleHostRescanned {
        ip: Ipv4Addr,
        entry: Option<HostEntry>,
        deep_scan: bool,
    },
}

/// Nmap-style SRTT/RTTVAR adaptive timeout tracker (`timeout = clamp(srtt + 4*rttvar, min, max)`).
struct AdaptiveRtt {
    enabled: bool,
    min_ms: f64,
    max_ms: f64,
    state: Mutex<AdaptiveRttState>,
}

struct AdaptiveRttState {
    srtt: f64,
    rttvar: f64,
    samples: u32,
}

impl AdaptiveRtt {
    fn new(enabled: bool, initial_ms: u64, min_ms: u64, max_ms: u64) -> Self {
        let lo = min_ms.max(40) as f64;
        let hi = max_ms.max(min_ms + 40) as f64;
        let init = (initial_ms as f64).clamp(lo, hi);
        Self {
            enabled,
            min_ms: lo,
            max_ms: hi,
            state: Mutex::new(AdaptiveRttState {
                srtt: init * 0.5,
                rttvar: init * 0.15,
                samples: 0,
            }),
        }
    }

    fn observe(&self, rtt_ms: u32) {
        if !self.enabled {
            return;
        }
        let sample = (rtt_ms.max(1)) as f64;
        if let Ok(mut s) = self.state.lock() {
            if s.samples == 0 {
                s.srtt = sample;
                s.rttvar = (sample * 0.5).max(8.0);
            } else {
                let diff = (sample - s.srtt).abs();
                s.rttvar = 0.75 * s.rttvar + 0.25 * diff;
                s.srtt = 0.875 * s.srtt + 0.125 * sample;
            }
            s.samples = s.samples.saturating_add(1);
        }
    }

    fn current_timeout_ms(&self, fallback_ms: u64) -> u64 {
        if !self.enabled {
            return fallback_ms;
        }
        if let Ok(s) = self.state.lock() {
            if s.samples < 3 {
                return fallback_ms;
            }
            let est = (s.srtt + 4.0 * s.rttvar + 25.0).clamp(self.min_ms, self.max_ms);
            return est.round() as u64;
        }
        fallback_ms
    }
}

/// Lightweight token-bucket rate limiter for Quiet / Wi-Fi / LargeSubnet pacing.
struct RateLimiter {
    interval: Option<Duration>,
    next_slot: Mutex<Instant>,
}

impl RateLimiter {
    fn new(max_pps: u32) -> Self {
        let interval = if max_pps > 0 {
            Some(Duration::from_secs_f64(1.0 / max_pps as f64))
        } else {
            None
        };
        Self {
            interval,
            next_slot: Mutex::new(Instant::now()),
        }
    }

    fn acquire(&self, cancel: &AtomicBool) {
        let Some(step) = self.interval else { return };
        let wait_until = {
            let Ok(mut next) = self.next_slot.lock() else {
                return;
            };
            let now = Instant::now();
            if *next <= now {
                *next = now + step;
                return;
            }
            let target = *next;
            *next = target + step;
            target
        };
        while !cancel.load(Ordering::Relaxed) {
            let now = Instant::now();
            if now >= wait_until {
                break;
            }
            let sleep_for = (wait_until - now).min(Duration::from_millis(25));
            thread::sleep(sleep_for);
        }
    }
}

/// Bounded semaphore capping concurrent blocking `SendARP` calls so dead hosts never stall the whole pool.
struct Semaphore {
    limit: usize,
    in_use: Mutex<usize>,
    cv: Condvar,
}

impl Semaphore {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            in_use: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn try_acquire_guard<'a>(&'a self, cancel: &AtomicBool) -> Option<SemaphoreGuard<'a>> {
        if self.limit == 0 {
            return None;
        }
        let mut g = self.in_use.lock().ok()?;
        while *g >= self.limit {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            let (ng, _) = self.cv.wait_timeout(g, Duration::from_millis(30)).ok()?;
            g = ng;
        }
        *g += 1;
        Some(SemaphoreGuard { sem: self })
    }
}

struct SemaphoreGuard<'a> {
    sem: &'a Semaphore,
}

impl Drop for SemaphoreGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut g) = self.sem.in_use.lock() {
            *g = g.saturating_sub(1);
            self.sem.cv.notify_one();
        }
    }
}

struct ActiveScanCtx {
    scan_id: u64,
    config: Arc<ScanConfig>,
    effective_ports: Vec<u16>,
    tun_detected: bool,
    neighbor_cache: NeighborCache,
    multicast: Arc<Mutex<MulticastDiscovery>>,
    found_ips: Mutex<HashSet<Ipv4Addr>>,
    rtt: AdaptiveRtt,
    limiter: RateLimiter,
    arp_sem: Semaphore,
    tx: Sender<ScanEvent>,
    cancel_flag: Arc<AtomicBool>,
    egui_ctx: Option<eframe::egui::Context>,
    started: Instant,
    done_discovery: AtomicUsize,
    enrich_total: AtomicUsize,
    enrich_done: AtomicUsize,
    online_found: AtomicUsize,
    gateway_found: AtomicBool,
    pending_jobs: AtomicUsize,
    finished_sent: AtomicBool,
}

impl ActiveScanCtx {
    fn is_cancelled(&self) -> bool {
        self.cancel_flag.load(Ordering::Relaxed)
    }

    fn repaint(&self) {
        if let Some(ctx) = &self.egui_ctx {
            ctx.request_repaint();
        }
    }

    fn finish_one_job(&self) {
        let prev = self.pending_jobs.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 && !self.finished_sent.swap(true, Ordering::AcqRel) {
            let cancelled = self.is_cancelled();
            if !cancelled {
                self.run_post_harvest_and_diagnostics();
            }
            let _ = self.tx.send(ScanEvent::Finished {
                scan_id: self.scan_id,
                elapsed_ms: self.started.elapsed().as_millis(),
                cancelled,
            });
            self.repaint();
        }
    }

    /// Runs a single fast `GetIpNetTable2` post-harvest pass after all probes finish:
    /// 1. Backfills MAC/IPv6 for hosts discovered via ICMP/TCP when `SendARP` was skipped (Turbo/LargeSubnet).
    /// 2. Detects Duplicate IP / ARP Spoofing (`IP -> >1 MAC`) and Proxy-ARP (`1 MAC -> >=8 IPs`).
    /// 3. Detects probable Wi-Fi AP/Client Isolation (Wi-Fi + >=16 targets + only gateway found).
    fn run_post_harvest_and_diagnostics(&self) {
        let post_nbr = read_neighbor_cache();
        let target_set: HashSet<Ipv4Addr> = self.config.targets.iter().copied().collect();

        let mut mac_backfills = Vec::new();
        let mut arp_conflicts = Vec::new();
        let mut mac_to_ips: HashMap<[u8; 6], Vec<Ipv4Addr>> = HashMap::new();

        let already_found: HashSet<Ipv4Addr> = self
            .found_ips
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();

        for (ip, macs) in &post_nbr.ipv4_all_macs {
            if !target_set.contains(ip) {
                continue;
            }
            if macs.len() > 1 {
                arp_conflicts.push(*ip);
            }
            if let Some(&m) = macs.first() {
                mac_to_ips.entry(m).or_default().push(*ip);
                let v6 = post_nbr.ipv6_by_mac.get(&m).cloned().unwrap_or_default();
                mac_backfills.push((*ip, format_mac(m), lookup_vendor(m), v6.clone()));

                // If ICMP triggered an ARP reply from a firewalled/stealth same-subnet device
                // that wasn't in Reachable ARP before Stage 1, emit it now with zero SendARP stall!
                let is_local = self
                    .config
                    .local_ip
                    .map(|lip| is_same_subnet(lip, self.config.local_prefix, *ip))
                    .unwrap_or(false);
                if is_local && !already_found.contains(ip) {
                    let vendor = lookup_vendor(m);
                    let mut entry = HostEntry {
                        ip: *ip,
                        status: HostStatus::Online,
                        is_gateway: self.config.gateways.contains(ip),
                        is_stealth: true,
                        mac: format_mac(m),
                        vendor,
                        ipv6_addrs: v6,
                        discovered_via: "ARP".into(),
                        ..HostEntry::default()
                    };
                    if let Ok(mcast) = self.multicast.lock() {
                        if let Some(name) = mcast.hostnames.get(ip) {
                            entry.hostname = name.clone();
                        }
                        if let Some(upnp) = mcast.upnp_info.get(ip) {
                            entry.upnp_info = upnp.clone();
                        }
                        if let Some(svcs) = mcast.services.get(ip) {
                            entry.services = svcs.clone();
                        }
                    }
                    let (cat, name, ev) = score_os_fingerprint(
                        None,
                        &entry.open_ports,
                        &entry.hostname,
                        &entry.vendor,
                        Some(m),
                        None,
                        None,
                        None,
                        None,
                        None,
                        opt_str(&entry.upnp_info),
                        None,
                    );
                    entry.os_category = cat;
                    entry.os_name = name;
                    entry.os_evidence = ev;
                    entry.device_role = classify_device_role(&entry);
                    self.online_found.fetch_add(1, Ordering::Relaxed);
                    let _ = self.tx.send(ScanEvent::HostFound {
                        scan_id: self.scan_id,
                        entry,
                    });
                }
            }
        }

        let mut proxy_arp_ips = Vec::new();
        for (_mac, ips) in &mac_to_ips {
            if ips.len() >= 8 {
                proxy_arp_ips.extend(ips.iter().copied());
            }
        }

        if !mac_backfills.is_empty() || !arp_conflicts.is_empty() || !proxy_arp_ips.is_empty() {
            let _ = self.tx.send(ScanEvent::PostHarvestUpdate {
                scan_id: self.scan_id,
                mac_backfills,
                arp_conflicts: arp_conflicts.clone(),
                proxy_arp_ips: proxy_arp_ips.clone(),
            });
        }

        if !arp_conflicts.is_empty() {
            let _ = self.tx.send(ScanEvent::DiagnosticWarning {
                scan_id: self.scan_id,
                message: format!(
                    "⚠ 检测到 {} 个 IP 存在多 MAC 冲突（疑似 IP 冲突或 ARP 欺骗）",
                    arp_conflicts.len()
                ),
            });
        } else if !proxy_arp_ips.is_empty() {
            let _ = self.tx.send(ScanEvent::DiagnosticWarning {
                scan_id: self.scan_id,
                message: format!(
                    "提示：检测到同一 MAC 映射 {} 个 IP（疑似路由器 Proxy-ARP 代答）",
                    proxy_arp_ips.len()
                ),
            });
        }

        // Wi-Fi AP/Client Isolation detection
        let online = self.online_found.load(Ordering::Relaxed);
        if self.config.is_wifi_adapter
            && self.config.targets.len() >= 16
            && online == 1
            && self.gateway_found.load(Ordering::Relaxed)
        {
            let _ = self.tx.send(ScanEvent::DiagnosticWarning {
                scan_id: self.scan_id,
                message: "提示：当前 Wi-Fi 仅扫描到网关，AP 可能开启了客户端隔离（AP Isolation）".into(),
            });
        }
    }
}

enum WorkerJob {
    Discover {
        ctx: Arc<ActiveScanCtx>,
        ip: Ipv4Addr,
    },
    Enrich {
        ctx: Arc<ActiveScanCtx>,
        entry: HostEntry,
        mac_bytes: Option<[u8; 6]>,
        already_probed_ports: bool,
        pre_open_streams: Vec<(u16, u32, TcpStream)>,
    },
    RescanSingle {
        ip: Ipv4Addr,
        config: Arc<ScanConfig>,
        deep_scan: bool,
        tx: Sender<ScanEvent>,
        egui_ctx: Option<eframe::egui::Context>,
    },
}

struct PoolShared {
    queue: Mutex<VecDeque<WorkerJob>>,
    cv: Condvar,
    active_workers: AtomicUsize,
    max_active_workers: AtomicUsize,
    current_scan_id: AtomicU64,
    shutdown: AtomicBool,
}

/// Reusable dynamically-capped worker pool: prevents OS thread leaks and nested thread storms.
pub struct ScanEngine {
    shared: Arc<PoolShared>,
    spawned_workers: usize,
}

impl ScanEngine {
    pub fn new() -> Self {
        ensure_winsock_init();
        Self {
            shared: Arc::new(PoolShared {
                queue: Mutex::new(VecDeque::new()),
                cv: Condvar::new(),
                active_workers: AtomicUsize::new(0),
                max_active_workers: AtomicUsize::new(128),
                current_scan_id: AtomicU64::new(0),
                shutdown: AtomicBool::new(false),
            }),
            spawned_workers: 0,
        }
    }

    fn ensure_workers(&mut self, desired: usize) {
        let target = desired.clamp(4, 384);
        self.shared
            .max_active_workers
            .store(target, Ordering::Release);
        while self.spawned_workers < target {
            let shared = Arc::clone(&self.shared);
            thread::spawn(move || worker_loop(shared));
            self.spawned_workers += 1;
        }
    }

    pub fn cancel_current(&self) {
        self.shared.current_scan_id.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut q) = self.shared.queue.lock() {
            q.retain(|job| matches!(job, WorkerJob::RescanSingle { .. }));
        }
    }

    pub fn start_scan(
        &mut self,
        mut config: ScanConfig,
        tx: Sender<ScanEvent>,
        cancel_flag: Arc<AtomicBool>,
        egui_ctx: Option<eframe::egui::Context>,
    ) {
        let total = config.targets.len();

        // Wi-Fi auto-throttle to prevent AP airtime saturation & silent packet drops
        if config.is_wifi_adapter && config.auto_wifi_throttle {
            config.concurrency = (config.concurrency / 2).clamp(16, 128);
            if config.max_pps == 0 {
                config.max_pps = if config.profile == ScanProfile::Turbo {
                    200
                } else {
                    260
                };
            }
        }

        let worker_count = config.concurrency.clamp(4, 384).min(total.max(1));
        self.ensure_workers(worker_count);

        self.shared
            .current_scan_id
            .store(config.scan_id, Ordering::Release);

        if total == 0 {
            let _ = tx.send(ScanEvent::Finished {
                scan_id: config.scan_id,
                elapsed_ms: 0,
                cancelled: false,
            });
            if let Some(c) = &egui_ctx {
                c.request_repaint();
            }
            return;
        }

        // Check if all targets are outside local L2 subnet (VPN / routed scan diagnostic)
        let any_local = config
            .local_ip
            .map(|lip| {
                config
                    .targets
                    .iter()
                    .take(16)
                    .any(|&ip| is_same_subnet(lip, config.local_prefix, ip))
            })
            .unwrap_or(false);
        if !any_local && !config.targets.is_empty() {
            let _ = tx.send(ScanEvent::DiagnosticWarning {
                scan_id: config.scan_id,
                message: "跨网段 / VPN 三层模式：已自动跳过 L2 ARP 与组播，启用 ICMP/TCP 探测".into(),
            });
        }

        let shared = Arc::clone(&self.shared);
        thread::spawn(move || {
            let started = Instant::now();
            if cancel_flag.load(Ordering::Relaxed)
                || shared.current_scan_id.load(Ordering::Acquire) != config.scan_id
            {
                return;
            }

            // Fast pre-scan (<5ms for GetIpNetTable2; proxy check runs only if ports non-empty, max ~140ms).
            // Multicast is NO LONGER a blocking pre-scan barrier — it runs in parallel with Stage 1!
            let do_proxy = config.enable_proxy_check && !config.ports.is_empty();
            let ports_clone = config.ports.clone();
            let tcp_to = config.tcp_timeout_ms;
            let cancel_ref = &cancel_flag;

            let (neighbor_cache, (intercepted, tun_detected)) = thread::scope(|s| {
                let h_nbr = s.spawn(read_neighbor_cache);
                let h_proxy = s.spawn(move || {
                    if do_proxy {
                        detect_intercepted_ports(&ports_clone, tcp_to, cancel_ref)
                    } else {
                        (HashSet::new(), false)
                    }
                });
                (
                    h_nbr.join().unwrap_or_default(),
                    h_proxy.join().unwrap_or_default(),
                )
            });

            if cancel_flag.load(Ordering::Relaxed)
                || shared.current_scan_id.load(Ordering::Acquire) != config.scan_id
            {
                return;
            }

            if tun_detected {
                let _ = tx.send(ScanEvent::DiagnosticWarning {
                    scan_id: config.scan_id,
                    message: "检测到 VPN/TUN 代理：已绑定物理网卡并启用同网段 L2/金丝雀防假阳性校验".into(),
                });
            }

            let mut effective_ports = config.ports.clone();
            if !intercepted.is_empty() {
                let mut warn_ports: Vec<u16> = intercepted.iter().copied().collect();
                warn_ports.sort_unstable();
                effective_ports.retain(|p| !intercepted.contains(p));
                let _ = tx.send(ScanEvent::ProxyWarning {
                    scan_id: config.scan_id,
                    intercepted_ports: warn_ports,
                });
                if let Some(c) = &egui_ctx {
                    c.request_repaint();
                }
            }

            let ordered_targets = permute_targets(&config.targets);
            let do_mcast = config.enable_multicast_discovery && any_local;
            let fetch_upnp_xml = config.fetch_upnp_xml;
            let local_ip = config.local_ip;

            let rtt = AdaptiveRtt::new(
                config.adaptive_rtt,
                config.tcp_timeout_ms,
                config.tcp_timeout_min_ms,
                config.tcp_timeout_max_ms,
            );
            let limiter = RateLimiter::new(config.max_pps);
            // Avoid blocking SendARP waves on large (>256) or Wi-Fi (>128) subnets;
            // async IcmpSendEcho2Ex + GetIpNetTable2 pre/post harvest + TCP Ping handles them in seconds.
            let allow_arp_fallback = any_local
                && config.targets.len() <= 256
                && !(config.is_wifi_adapter && config.targets.len() > 128);
            let arp_sem = Semaphore::new(if allow_arp_fallback {
                config.arp_fallback_threads
            } else {
                0
            });
            let multicast = Arc::new(Mutex::new(MulticastDiscovery::default()));

            let scan_ctx = Arc::new(ActiveScanCtx {
                scan_id: config.scan_id,
                config: Arc::new(config),
                effective_ports,
                tun_detected,
                neighbor_cache,
                multicast: Arc::clone(&multicast),
                found_ips: Mutex::new(HashSet::new()),
                rtt,
                limiter,
                arp_sem,
                tx: tx.clone(),
                cancel_flag: Arc::clone(&cancel_flag),
                egui_ctx: egui_ctx.clone(),
                started,
                done_discovery: AtomicUsize::new(0),
                enrich_total: AtomicUsize::new(0),
                enrich_done: AtomicUsize::new(0),
                online_found: AtomicUsize::new(0),
                gateway_found: AtomicBool::new(false),
                pending_jobs: AtomicUsize::new(ordered_targets.len()),
                finished_sent: AtomicBool::new(false),
            });

            // Launch streaming multicast (SSDP + mDNS + WSD + parallel UPnP XML) CONCURRENTLY with Stage 1!
            if do_mcast {
                let mcast_store = Arc::clone(&multicast);
                let mcast_tx = tx.clone();
                let mcast_cancel = Arc::clone(&cancel_flag);
                let mcast_egui = egui_ctx.clone();
                let scan_id = scan_ctx.scan_id;
                thread::spawn(move || {
                    run_multicast_streaming(local_ip, fetch_upnp_xml, &mcast_cancel, |hit| {
                        if mcast_cancel.load(Ordering::Relaxed) {
                            return;
                        }
                        if let Ok(mut store) = mcast_store.lock() {
                            if let Some(ref name) = hit.hostname {
                                store.hostnames.entry(hit.ip).or_insert_with(|| name.clone());
                            }
                            if let Some(ref upnp) = hit.upnp_info {
                                store
                                    .upnp_info
                                    .entry(hit.ip)
                                    .and_modify(|existing| {
                                        if !existing.contains(upnp) {
                                            existing.push_str(" | ");
                                            existing.push_str(upnp);
                                        }
                                    })
                                    .or_insert_with(|| upnp.clone());
                            }
                            if !hit.services.is_empty() {
                                let list = store.services.entry(hit.ip).or_default();
                                for s in &hit.services {
                                    if !list.contains(s) && list.len() < 8 {
                                        list.push(s.clone());
                                    }
                                }
                            }
                        }
                        let _ = mcast_tx.send(ScanEvent::MulticastEnriched { scan_id, hit });
                        if let Some(c) = &mcast_egui {
                            c.request_repaint();
                        }
                    });
                });
            }

            if let Ok(mut q) = shared.queue.lock() {
                q.retain(|job| matches!(job, WorkerJob::RescanSingle { .. }));
                for ip in ordered_targets {
                    q.push_back(WorkerJob::Discover {
                        ctx: Arc::clone(&scan_ctx),
                        ip,
                    });
                }
            }
            shared.cv.notify_all();
        });
    }

    pub fn rescan_single_host(
        &mut self,
        ip: Ipv4Addr,
        config: ScanConfig,
        deep_scan: bool,
        tx: Sender<ScanEvent>,
        egui_ctx: Option<eframe::egui::Context>,
    ) {
        self.ensure_workers(4);
        if let Ok(mut q) = self.shared.queue.lock() {
            q.push_front(WorkerJob::RescanSingle {
                ip,
                config: Arc::new(config),
                deep_scan,
                tx,
                egui_ctx,
            });
        }
        self.shared.cv.notify_one();
    }
}

impl Drop for ScanEngine {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::Release);
        self.shared.cv.notify_all();
    }
}

fn worker_loop(shared: Arc<PoolShared>) {
    let icmp_handle = IcmpHandle::new();

    loop {
        let job = {
            let mut q = match shared.queue.lock() {
                Ok(g) => g,
                Err(_) => return,
            };
            loop {
                if shared.shutdown.load(Ordering::Acquire) {
                    return;
                }
                let active = shared.active_workers.load(Ordering::Acquire);
                let cap = shared.max_active_workers.load(Ordering::Acquire).max(4);
                if !q.is_empty() && active < cap {
                    break;
                }
                q = match shared.cv.wait(q) {
                    Ok(g) => g,
                    Err(_) => return,
                };
            }
            q.pop_front()
        };

        let Some(job) = job else { continue };
        shared.active_workers.fetch_add(1, Ordering::AcqRel);

        match job {
            WorkerJob::Discover { ctx, ip } => {
                if !ctx.is_cancelled()
                    && shared.current_scan_id.load(Ordering::Acquire) == ctx.scan_id
                {
                    ctx.limiter.acquire(&ctx.cancel_flag);
                    if let Some((mut entry, mac_bytes, already_probed_ports, pre_open_streams)) =
                        stage1_discover(
                            ip,
                            &ctx.config,
                            &ctx.effective_ports,
                            ctx.tun_detected,
                            &ctx.neighbor_cache,
                            &icmp_handle,
                            Some(&ctx.rtt),
                            Some(&ctx.arp_sem),
                            &ctx.cancel_flag,
                        )
                    {
                        if !ctx.is_cancelled() {
                            if let Ok(mut found) = ctx.found_ips.lock() {
                                found.insert(ip);
                            }
                            ctx.online_found.fetch_add(1, Ordering::Relaxed);
                            if entry.is_gateway {
                                ctx.gateway_found.store(true, Ordering::Relaxed);
                            }

                            let needs_enrich = (!already_probed_ports
                                && !ctx.effective_ports.is_empty())
                                || !pre_open_streams.is_empty()
                                || ctx.config.resolve_hostname
                                || ctx.config.detect_os
                                || !ctx.config.snmp_community.trim().is_empty();
                            entry.enriching = needs_enrich;

                            let _ = ctx.tx.send(ScanEvent::HostFound {
                                scan_id: ctx.scan_id,
                                entry: entry.clone(),
                            });
                            ctx.repaint();

                            if needs_enrich {
                                ctx.enrich_total.fetch_add(1, Ordering::Relaxed);
                                ctx.pending_jobs.fetch_add(1, Ordering::AcqRel);
                                if let Ok(mut q) = shared.queue.lock() {
                                    q.push_front(WorkerJob::Enrich {
                                        ctx: Arc::clone(&ctx),
                                        entry,
                                        mac_bytes,
                                        already_probed_ports,
                                        pre_open_streams,
                                    });
                                }
                                shared.cv.notify_one();
                            }
                        }
                    }

                    if !ctx.is_cancelled() {
                        let done = ctx.done_discovery.fetch_add(1, Ordering::Relaxed) + 1;
                        let total = ctx.config.targets.len();
                        let step = if total >= 1024 { 8 } else { 2 };
                        if done % step == 0 || done == total {
                            let active = shared.active_workers.load(Ordering::Relaxed);
                            let _ = ctx.tx.send(ScanEvent::Progress {
                                scan_id: ctx.scan_id,
                                done,
                                total,
                                enrich_done: ctx.enrich_done.load(Ordering::Relaxed),
                                enrich_total: ctx.enrich_total.load(Ordering::Relaxed),
                                active_workers: active,
                            });
                            ctx.repaint();
                        }
                    }
                }
                ctx.finish_one_job();
            }

            WorkerJob::Enrich {
                ctx,
                mut entry,
                mac_bytes,
                already_probed_ports,
                pre_open_streams,
            } => {
                if !ctx.is_cancelled()
                    && shared.current_scan_id.load(Ordering::Acquire) == ctx.scan_id
                {
                    let mcast_snap = ctx
                        .multicast
                        .lock()
                        .map(|g| g.clone())
                        .unwrap_or_default();
                    stage2_enrich(
                        &mut entry,
                        mac_bytes,
                        already_probed_ports,
                        pre_open_streams,
                        &ctx.config,
                        &ctx.effective_ports,
                        &mcast_snap,
                        Some(&ctx.rtt),
                        &ctx.cancel_flag,
                    );
                    entry.enriching = false;
                    let e_done = ctx.enrich_done.fetch_add(1, Ordering::Relaxed) + 1;
                    if !ctx.is_cancelled() {
                        let _ = ctx.tx.send(ScanEvent::HostUpdated {
                            scan_id: ctx.scan_id,
                            entry,
                        });
                        let active = shared.active_workers.load(Ordering::Relaxed);
                        let _ = ctx.tx.send(ScanEvent::Progress {
                            scan_id: ctx.scan_id,
                            done: ctx.done_discovery.load(Ordering::Relaxed),
                            total: ctx.config.targets.len(),
                            enrich_done: e_done,
                            enrich_total: ctx.enrich_total.load(Ordering::Relaxed),
                            active_workers: active,
                        });
                        ctx.repaint();
                    }
                }
                ctx.finish_one_job();
            }

            WorkerJob::RescanSingle {
                ip,
                config,
                deep_scan,
                tx,
                egui_ctx,
            } => {
                let dummy_cancel = AtomicBool::new(false);
                let nbr = read_neighbor_cache();
                let mcast = MulticastDiscovery::default();
                let ports: Vec<u16> = if deep_scan {
                    TOP_100_PORTS.to_vec()
                } else {
                    config.ports.clone()
                };
                let arp_sem = Semaphore::new(4);
                let result = if let Some((
                    mut entry,
                    mac_bytes,
                    already_probed_ports,
                    pre_open_streams,
                )) = stage1_discover(
                    ip,
                    &config,
                    &ports,
                    false,
                    &nbr,
                    &icmp_handle,
                    None,
                    Some(&arp_sem),
                    &dummy_cancel,
                ) {
                    stage2_enrich(
                        &mut entry,
                        mac_bytes,
                        already_probed_ports,
                        pre_open_streams,
                        &config,
                        &ports,
                        &mcast,
                        None,
                        &dummy_cancel,
                    );
                    entry.enriching = false;
                    Some(entry)
                } else {
                    None
                };
                let _ = tx.send(ScanEvent::SingleHostRescanned {
                    ip,
                    entry: result,
                    deep_scan,
                });
                if let Some(c) = &egui_ctx {
                    c.request_repaint();
                }
            }
        }

        shared.active_workers.fetch_sub(1, Ordering::AcqRel);
        shared.cv.notify_one();
    }
}

/// Stage 1: fast inverted liveness discovery:
/// 1. Instant `neighbor_cache` hit (zero latency!)
/// 2. Async/cancellable `IcmpSendEcho2Ex` (fast exact timeout; triggers OS ARP resolution passively!)
/// 3. Bounded `SendARP` fallback pool ONLY for same-subnet silent hosts when `arp_fallback_threads > 0`
/// 4. Non-blocking TCP ping fallback (retaining live `TcpStream`s for Stage 2 banner handoff!)
/// Returns a compact <=6-port liveness probe list for Stage 1 TCP fallback so offline IPs
/// never get blasted with 100 sockets each.
pub fn stage1_tcp_liveness_ports(effective_ports: &[u16]) -> Vec<u16> {
    const PRIORITY: [u16; 6] = [80, 443, 445, 22, 3389, 8080];
    let mut out: Vec<u16> = PRIORITY
        .iter()
        .copied()
        .filter(|p| effective_ports.contains(p))
        .collect();
    if out.is_empty() {
        out.extend(effective_ports.iter().copied().take(6));
    }
    out
}

/// Heuristic to decide whether a host's open-port response looks like a TUN/transparent-proxy
/// synthetic SYN-ACK burst and requires a fast per-host canary check.
pub fn is_suspicious_port_burst(ports: &[u16]) -> bool {
    if ports.len() >= 8 {
        return true;
    }
    if ports.len() >= 5 {
        let low_core = [21u16, 22, 23, 25, 53]
            .iter()
            .filter(|p| ports.contains(p))
            .count();
        if low_core >= 4 {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn stage1_discover(
    ip: Ipv4Addr,
    config: &ScanConfig,
    effective_ports: &[u16],
    tun_detected: bool,
    neighbor_cache: &NeighborCache,
    icmp_handle: &IcmpHandle,
    rtt_tracker: Option<&AdaptiveRtt>,
    arp_sem: Option<&Semaphore>,
    cancel: &AtomicBool,
) -> Option<(HostEntry, Option<[u8; 6]>, bool, Vec<(u16, u32, TcpStream)>)> {
    if cancel.load(Ordering::Relaxed) {
        return None;
    }

    let local_subnet = config
        .local_ip
        .map(|lip| is_same_subnet(lip, config.local_prefix, ip))
        .unwrap_or(false);
    let bind_src = if local_subnet { config.local_ip } else { None };

    let mut mac_bytes: Option<[u8; 6]> = None;
    let mut rtt_ms: Option<u32> = None;
    let mut ttl: Option<u8> = None;
    let mut via = Vec::new();

    // 1. Check pre-read ACTIVE/REACHABLE OS neighbor cache FIRST (0 ms, never NlnsStale!)
    if local_subnet {
        if let Some(&cached_mac) = neighbor_cache.ipv4_mac.get(&ip) {
            mac_bytes = Some(cached_mac);
            via.push("ARP-Cache");
        }
    }

    // 2. Fast cancellable ICMP Echo (with optional retries in Deep mode)
    // Skip ICMP if already confirmed via active ARP and profile requests skip_icmp_if_arp_alive.
    let run_icmp = !(mac_bytes.is_some() && config.skip_icmp_if_arp_alive);
    if run_icmp && !cancel.load(Ordering::Relaxed) {
        let attempts = 1 + config.icmp_retries;
        for _ in 0..attempts {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            if let Some((icmp_rtt, icmp_ttl)) =
                icmp_handle.ping_cancellable(ip, config.local_ip, config.ping_timeout_ms, cancel)
            {
                rtt_ms = Some(icmp_rtt);
                ttl = Some(icmp_ttl);
                if let Some(t) = rtt_tracker {
                    t.observe(icmp_rtt);
                }
                via.push("ICMP");
                // Host is confirmed live via ICMP; backfill MAC from stale cache if present
                if local_subnet && mac_bytes.is_none() {
                    if let Some(&stale_mac) = neighbor_cache.ipv4_stale_mac.get(&ip) {
                        mac_bytes = Some(stale_mac);
                    }
                }
                break;
            }
        }
    }

    // 3. Bounded SendARP fallback ONLY for same-subnet hosts that didn't hit active cache or ICMP
    if local_subnet && mac_bytes.is_none() && rtt_ms.is_none() && !cancel.load(Ordering::Relaxed) {
        if let Some(sem) = arp_sem {
            if let Some(_guard) = sem.try_acquire_guard(cancel) {
                let t0 = Instant::now();
                if let Some(mac) = send_arp(ip, config.local_ip) {
                    mac_bytes = Some(mac);
                    let elapsed = t0.elapsed().as_millis().max(1) as u32;
                    rtt_ms = Some(elapsed);
                    via.push("ARP");
                }
            }
        }
    }

    // 4. Non-blocking TCP liveness fallback when ARP & ICMP both missed:
    //    - Disabled on same-subnet when VPN/TUN interception is detected (avoids 450+ ghost hosts!)
    //    - Probes at most 6 priority liveness ports instead of all 100 ports
    //    - On physical same-subnet scans, requires real L2 ARP MAC verification after TCP hit!
    let mut open_ports = Vec::new();
    let mut already_probed_ports = false;
    let mut pre_open_streams = Vec::new();
    let allow_tcp_fallback = (!local_subnet && !tun_detected)
        || (local_subnet && !tun_detected && config.arp_fallback_icmp)
        || config.is_virtual_adapter;
    if mac_bytes.is_none()
        && rtt_ms.is_none()
        && allow_tcp_fallback
        && !effective_ports.is_empty()
        && !cancel.load(Ordering::Relaxed)
    {
        let liveness_ports = stage1_tcp_liveness_ports(effective_ports);
        let tcp_to = rtt_tracker
            .map(|t| t.current_timeout_ms(config.tcp_timeout_ms))
            .unwrap_or(config.tcp_timeout_ms);
        let hits = connect_ports_multiplexed(ip, bind_src, &liveness_ports, tcp_to, cancel);
        if liveness_ports.len() >= effective_ports.len() {
            already_probed_ports = true;
        }
        if !hits.is_empty() {
            // Physical L2 invariant: on a same-subnet non-virtual LAN, a real host that completed
            // TCP 3-way handshake MUST have an L2 MAC address! If SendARP fails, the TCP SYN-ACK
            // was locally spoofed by a TUN/WFP/proxy driver -> reject ghost host immediately!
            let verified_l2 = if local_subnet && !config.is_virtual_adapter {
                if let Some(mac) = send_arp(ip, config.local_ip) {
                    mac_bytes = Some(mac);
                    true
                } else {
                    false
                }
            } else {
                true
            };
            if verified_l2 {
                rtt_ms = hits.first().map(|h| h.1);
                if let Some(ms) = rtt_ms {
                    if let Some(t) = rtt_tracker {
                        t.observe(ms);
                    }
                }
                open_ports = hits.iter().map(|h| h.0).collect();
                open_ports.sort_unstable();
                pre_open_streams = hits;
                via.push("TCP");
            } else {
                for (_, _, stream) in hits {
                    set_stream_rst_linger(&stream);
                }
            }
        }
    }

    if mac_bytes.is_none() && rtt_ms.is_none() && open_ports.is_empty() {
        return None;
    }

    // Host responded to ARP/ARP-Cache but dropped ICMP (firewalled / stealth Windows/mobile host)
    let is_stealth = mac_bytes.is_some() && ttl.is_none() && run_icmp;

    let (mac, vendor, ipv6_addrs) = match mac_bytes {
        Some(m) => {
            let v6 = neighbor_cache
                .ipv6_by_mac
                .get(&m)
                .cloned()
                .unwrap_or_default();
            (format_mac(m), lookup_vendor(m), v6)
        }
        None => (String::new(), String::new(), Vec::new()),
    };

    let entry = HostEntry {
        ip,
        status: HostStatus::Online,
        is_gateway: config.gateways.contains(&ip),
        is_stealth,
        rtt_ms,
        ttl,
        mac,
        vendor,
        ipv6_addrs,
        open_ports,
        discovered_via: via.join("+"),
        ..HostEntry::default()
    };



    Some((entry, mac_bytes, already_probed_ports, pre_open_streams))
}

struct PortProbeResult {
    open_ports: Vec<u16>,
    first_rtt_ms: Option<u32>,
    ssh_banner: Option<String>,
    http_server: Option<String>,
    http_title: Option<String>,
    tls_subject: Option<String>,
    tls_flags: Vec<String>,
    smb_info: Option<String>,
    extra_banners: Vec<String>,
}

/// Stage 2: multiplexed port scan + concurrent banner/TLS/SMB/SNMP + bounded rDNS + OS & Role & Hygiene scoring.
#[allow(clippy::too_many_arguments)]
fn stage2_enrich(
    entry: &mut HostEntry,
    mac_bytes: Option<[u8; 6]>,
    already_probed_ports: bool,
    pre_open_streams: Vec<(u16, u32, TcpStream)>,
    config: &ScanConfig,
    effective_ports: &[u16],
    multicast: &MulticastDiscovery,
    rtt_tracker: Option<&AdaptiveRtt>,
    cancel: &AtomicBool,
) {
    if cancel.load(Ordering::Relaxed) {
        return;
    }

    let ip = entry.ip;
    let grab_banners = config.enable_banners && config.detect_os;
    let tls_smb = config.enable_tls_smb_probe;

    // Merge already-arrived streaming multicast SSDP/UPnP/WSD & mDNS services immediately
    if let Some(upnp) = multicast.upnp_info.get(&ip) {
        entry.upnp_info = upnp.clone();
    }
    if let Some(svcs) = multicast.services.get(&ip) {
        for s in svcs {
            if !entry.services.contains(s) {
                entry.services.push(s.clone());
            }
        }
    }
    let pre_mdns_name = multicast.hostnames.get(&ip).cloned();
    if entry.hostname.is_empty() {
        if let Some(ref name) = pre_mdns_name {
            entry.hostname = name.clone();
        }
    }

    let adaptive_tcp_to = rtt_tracker
        .map(|t| t.current_timeout_ms(config.tcp_timeout_ms))
        .unwrap_or(config.tcp_timeout_ms);
    let banner_timeout = Duration::from_millis(
        if config.banner_timeout_ms > 0 {
            config.banner_timeout_ms
        } else {
            adaptive_tcp_to.clamp(140, 380)
        },
    );

    let sni_hint = if entry.hostname.is_empty() {
        None
    } else {
        Some(entry.hostname.as_str())
    };

    // Either reuse Stage 1 live TcpStreams (zero duplicate connect!) OR run WSAPoll 128-port batch scan
    let probe_res = if !pre_open_streams.is_empty() {
        Some(extract_banners_from_streams(
            ip,
            sni_hint,
            pre_open_streams,
            banner_timeout,
            grab_banners,
            tls_smb,
            cancel,
        ))
    } else if !already_probed_ports && !effective_ports.is_empty() {
        let bind_src = config
            .local_ip
            .filter(|lip| is_same_subnet(*lip, config.local_prefix, ip));
        let hits =
            connect_ports_multiplexed(ip, bind_src, effective_ports, adaptive_tcp_to, cancel);
        if let Some(first) = hits.first() {
            if let Some(t) = rtt_tracker {
                t.observe(first.1);
            }
        }
        Some(extract_banners_from_streams(
            ip,
            sni_hint,
            hits,
            banner_timeout,
            grab_banners,
            tls_smb,
            cancel,
        ))
    } else {
        None
    };

    if let Some(res) = probe_res {
        if !already_probed_ports {
            entry.open_ports = res.open_ports;
            if entry.rtt_ms.is_none() {
                entry.rtt_ms = res.first_rtt_ms;
            }
        }
        if let Some(b) = res.ssh_banner {
            entry.ssh_banner = b;
        }
        if let Some(s) = res.http_server {
            entry.http_server = s;
        }
        if let Some(t) = res.http_title {
            entry.http_title = t;
        }
        if let Some(tls) = res.tls_subject {
            entry.tls_subject = tls;
        }
        for flag in res.tls_flags {
            entry.push_hygiene_flag(flag);
        }
        if let Some(smb) = res.smb_info {
            entry.smb_info = smb;
        }
        for b in res.extra_banners {
            if !entry.services.contains(&b) {
                entry.services.push(b);
            }
        }
    }

    // Optional read-only SNMP v2c query
    if !config.snmp_community.trim().is_empty() && !cancel.load(Ordering::Relaxed) {
        if let Some((sys_name, sys_descr)) =
            query_snmp_v2c(ip, &config.snmp_community, adaptive_tcp_to + 120)
        {
            if config.snmp_community.trim().eq_ignore_ascii_case("public") {
                entry.push_hygiene_flag("SNMP默认public可读");
            }
            if !sys_name.is_empty() && entry.hostname.is_empty() {
                entry.hostname = sys_name.clone();
            }
            entry.snmp_info = if !sys_name.is_empty() && !sys_descr.is_empty() {
                format!("{} — {}", sys_name, sys_descr)
            } else if !sys_descr.is_empty() {
                sys_descr
            } else {
                sys_name
            };
        }
    }

    // Hostname resolution: multicast mDNS -> fast single-pass NetBIOS/mDNS -> bounded rDNS pool -> SMB NTLM
    if config.resolve_hostname && entry.hostname.is_empty() && !cancel.load(Ordering::Relaxed) {
        let resolved = resolve_host_name_fast(
            ip,
            config.enable_netbios_mdns_unicast,
            config.rdns_timeout_ms,
            cancel,
        );
        if !resolved.is_empty() {
            entry.hostname = resolved;
        } else if !entry.smb_info.is_empty() {
            let comp = entry
                .smb_info
                .split('\\')
                .last()
                .unwrap_or(&entry.smb_info);
            entry.hostname = comp.to_string();
        }
    }

    // Built-in lightweight Web Fingerprint matching
    if let Some(fp) = match_web_fingerprint(
        opt_str(&entry.http_server),
        opt_str(&entry.http_title),
        opt_str(&entry.tls_subject),
        opt_str(&entry.upnp_info),
        opt_str(&entry.snmp_info),
    ) {
        entry.web_fingerprint = fp.to_string();
    }

    // Passive read-only Security Hygiene flags (zero intrusive probes, Defender-safe!)
    if entry.open_ports.contains(&23) {
        entry.push_hygiene_flag("Telnet明文(23)");
    }
    if entry.open_ports.contains(&21) {
        entry.push_hygiene_flag("FTP明文(21)");
    }
    if entry.open_ports.contains(&2375) {
        entry.push_hygiene_flag("Docker未加密API(2375)");
    }
    if entry.open_ports.contains(&6379) {
        entry.push_hygiene_flag("Redis暴露(6379)");
    }

    if config.detect_os && !cancel.load(Ordering::Relaxed) {
        let (cat, name, evidence) = score_os_fingerprint(
            entry.ttl,
            &entry.open_ports,
            &entry.hostname,
            &entry.vendor,
            mac_bytes,
            opt_str(&entry.ssh_banner),
            opt_str(&entry.http_server),
            opt_str(&entry.http_title),
            opt_str(&entry.tls_subject),
            opt_str(&entry.smb_info),
            opt_str(&entry.upnp_info),
            opt_str(&entry.snmp_info),
        );
        entry.os_category = cat;
        entry.os_name = name;
        entry.os_evidence = evidence;
    }

    entry.device_role = classify_device_role(entry);
}

/// Fuses gateway flag, OS, ports, Web fingerprint, UPnP, and services into a concise Device Role badge.
pub fn classify_device_role(entry: &HostEntry) -> String {
    if entry.is_gateway {
        return "网关 / 路由".into();
    }
    let combined = format!(
        "{} {} {} {}",
        entry.web_fingerprint, entry.os_name, entry.upnp_info, entry.http_title
    )
    .to_ascii_lowercase();

    if combined.contains("nas")
        || combined.contains("synology")
        || combined.contains("qnap")
        || combined.contains("truenas")
        || combined.contains("unraid")
        || combined.contains("fnos")
    {
        return "NAS 存储".into();
    }
    if combined.contains("proxmox") || combined.contains("esxi") || combined.contains("vmware") {
        return "虚拟化宿主".into();
    }
    if combined.contains("摄像头")
        || combined.contains("onvif")
        || combined.contains("hikvision")
        || combined.contains("dahua")
        || entry.open_ports.contains(&554)
    {
        return "安防摄像头".into();
    }
    if combined.contains("打印机")
        || combined.contains("printer")
        || entry.open_ports.contains(&9100)
        || entry.open_ports.contains(&631)
    {
        return "网络打印机".into();
    }
    if combined.contains("openwrt")
        || combined.contains("routeros")
        || combined.contains("路由")
        || combined.contains("交换机")
        || combined.contains("unifi")
        || combined.contains("firewall")
        || combined.contains("防火墙")
        || entry.os_category == OsCategory::Network
    {
        return "网络设备".into();
    }
    if entry.open_ports.contains(&5555)
        || entry.open_ports.contains(&1883)
        || combined.contains("树莓派")
        || combined.contains("嵌入式")
    {
        return "开发板 / IoT".into();
    }
    if entry.os_category == OsCategory::Android
        || (entry.os_category == OsCategory::Apple && combined.contains("ios"))
    {
        return "移动终端".into();
    }
    if entry.open_ports.contains(&3389) || entry.os_category == OsCategory::Windows {
        return "Windows 主机".into();
    }
    if entry.open_ports.contains(&22) || entry.os_category == OsCategory::Linux {
        return "Linux / 服务器".into();
    }
    String::new()
}

fn opt_str(s: &str) -> Option<&str> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Extracts banners concurrently across open streams (parallel `thread::scope` when >= 2 banner ports!),
/// avoiding serial 5 × 300ms stalls per host.
fn extract_banners_from_streams(
    ip: Ipv4Addr,
    sni_hint: Option<&str>,
    open_hits: Vec<(u16, u32, TcpStream)>,
    banner_timeout: Duration,
    grab_banners: bool,
    tls_smb: bool,
    cancel: &AtomicBool,
) -> PortProbeResult {
    let mut open_ports = Vec::with_capacity(open_hits.len());
    let mut first_rtt_ms = None;
    let mut banner_jobs: Vec<(u16, TcpStream)> = Vec::new();

    for (port, rtt, stream) in open_hits {
        open_ports.push(port);
        if first_rtt_ms.is_none() {
            first_rtt_ms = Some(rtt);
        }
        if !grab_banners || cancel.load(Ordering::Relaxed) {
            set_stream_rst_linger(&stream);
            drop(stream);
            continue;
        }
        let is_banner_port = matches!(port, 21 | 22 | 25 | 80 | 554 | 8000 | 8080)
            || (tls_smb && matches!(port, 443 | 445 | 8443));
        if is_banner_port && banner_jobs.len() < 6 {
            banner_jobs.push((port, stream));
        } else {
            set_stream_rst_linger(&stream);
            drop(stream);
        }
    }
    open_ports.sort_unstable();

    let mut ssh_banner = None;
    let mut http_server = None;
    let mut http_title = None;
    let mut tls_subject = None;
    let mut tls_flags = Vec::new();
    let mut smb_info = None;
    let mut extra_banners = Vec::new();

    if banner_jobs.len() <= 1 {
        for (port, mut stream) in banner_jobs {
            probe_single_banner_stream(
                port,
                &mut stream,
                ip,
                sni_hint,
                banner_timeout,
                &mut ssh_banner,
                &mut http_server,
                &mut http_title,
                &mut tls_subject,
                &mut tls_flags,
                &mut smb_info,
                &mut extra_banners,
            );
            set_stream_rst_linger(&stream);
        }
    } else {
        // Run up to 6 banner grabs in parallel for this host!
        let results: Mutex<Vec<SingleBannerOut>> = Mutex::new(Vec::with_capacity(banner_jobs.len()));
        thread::scope(|s| {
            for (port, mut stream) in banner_jobs {
                let res_ref = &results;
                s.spawn(move || {
                    if cancel.load(Ordering::Relaxed) {
                        set_stream_rst_linger(&stream);
                        return;
                    }
                    let mut out = SingleBannerOut::default();
                    probe_single_banner_stream(
                        port,
                        &mut stream,
                        ip,
                        sni_hint,
                        banner_timeout,
                        &mut out.ssh_banner,
                        &mut out.http_server,
                        &mut out.http_title,
                        &mut out.tls_subject,
                        &mut out.tls_flags,
                        &mut out.smb_info,
                        &mut out.extra_banners,
                    );
                    set_stream_rst_linger(&stream);
                    if let Ok(mut g) = res_ref.lock() {
                        g.push(out);
                    }
                });
            }
        });
        if let Ok(list) = results.into_inner() {
            for item in list {
                if ssh_banner.is_none() {
                    ssh_banner = item.ssh_banner;
                }
                if http_server.is_none() {
                    http_server = item.http_server;
                }
                if http_title.is_none() {
                    http_title = item.http_title;
                }
                if tls_subject.is_none() {
                    tls_subject = item.tls_subject;
                }
                for f in item.tls_flags {
                    if !tls_flags.contains(&f) {
                        tls_flags.push(f);
                    }
                }
                if smb_info.is_none() {
                    smb_info = item.smb_info;
                }
                extra_banners.extend(item.extra_banners);
            }
        }
    }

    PortProbeResult {
        open_ports,
        first_rtt_ms,
        ssh_banner,
        http_server,
        http_title,
        tls_subject,
        tls_flags,
        smb_info,
        extra_banners,
    }
}

#[derive(Default)]
struct SingleBannerOut {
    ssh_banner: Option<String>,
    http_server: Option<String>,
    http_title: Option<String>,
    tls_subject: Option<String>,
    tls_flags: Vec<String>,
    smb_info: Option<String>,
    extra_banners: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn probe_single_banner_stream(
    port: u16,
    stream: &mut TcpStream,
    ip: Ipv4Addr,
    sni_hint: Option<&str>,
    banner_timeout: Duration,
    ssh_banner: &mut Option<String>,
    http_server: &mut Option<String>,
    http_title: &mut Option<String>,
    tls_subject: &mut Option<String>,
    tls_flags: &mut Vec<String>,
    smb_info: &mut Option<String>,
    extra_banners: &mut Vec<String>,
) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    match port {
        22 if ssh_banner.is_none() => {
            *ssh_banner = read_service_banner(stream, 22, banner_timeout);
        }
        80 | 8000 | 8080 if http_title.is_none() || http_server.is_none() => {
            let (srv, title) = read_http_info_from_stream(stream, ip, banner_timeout);
            if http_server.is_none() {
                *http_server = srv;
            }
            if http_title.is_none() {
                *http_title = title;
            }
        }
        443 | 8443 if tls_subject.is_none() => {
            if let Some(info) = probe_tls_cert_info(stream, sni_hint, ip, banner_timeout) {
                *tls_subject = Some(info.subject);
                if info.expired {
                    tls_flags.push("TLS证书已过期".into());
                } else if info.expires_soon {
                    tls_flags.push("TLS近30天过期".into());
                }
                if info.is_self_signed {
                    tls_flags.push("TLS自签名".into());
                }
            }
        }
        445 if smb_info.is_none() => {
            *smb_info = probe_smb_ntlm_info(stream, banner_timeout);
        }
        21 | 25 | 554 => {
            if let Some(b) = read_service_banner(stream, port, banner_timeout) {
                extra_banners.push(format!("{}: {}", port, b));
            }
        }
        _ => {}
    }
}

/// Applies `SO_LINGER { l_onoff: 1, l_linger: 0 }` so closing probe sockets emits TCP RST
/// and immediately reclaims ephemeral ports instead of accumulating `TIME_WAIT` entries.
#[cfg(windows)]
fn set_stream_rst_linger(stream: &TcpStream) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, LINGER, SOCKET, SOL_SOCKET, SO_LINGER,
    };
    let linger = LINGER {
        l_onoff: 1,
        l_linger: 0,
    };
    unsafe {
        setsockopt(
            stream.as_raw_socket() as SOCKET,
            SOL_SOCKET as i32,
            SO_LINGER as i32,
            &linger as *const LINGER as *const u8,
            std::mem::size_of::<LINGER>() as i32,
        );
    }
}

#[cfg(not(windows))]
fn set_stream_rst_linger(_stream: &TcpStream) {}

#[cfg(windows)]
unsafe fn close_socket_rst(s: windows_sys::Win32::Networking::WinSock::SOCKET) {
    use windows_sys::Win32::Networking::WinSock::{
        closesocket, setsockopt, LINGER, SOL_SOCKET, SO_LINGER,
    };
    let linger = LINGER {
        l_onoff: 1,
        l_linger: 0,
    };
    setsockopt(
        s,
        SOL_SOCKET as i32,
        SO_LINGER as i32,
        &linger as *const LINGER as *const u8,
        std::mem::size_of::<LINGER>() as i32,
    );
    closesocket(s);
}

/// Multiplexed non-blocking TCP connect using Win32 `WSAPoll`:
/// - Batch size raised from 32 -> 128 ports (Top100 completes in 1 single batch!)
/// - Reuses `Vec<WSAPOLLFD>` across poll ticks (zero per-tick heap allocation)
/// - Uses `SO_LINGER {1, 0}` RST teardown to prevent ephemeral port / `TIME_WAIT` exhaustion
/// - Checks `cancel` every 35ms for instant Stop responsiveness.
#[cfg(windows)]
fn connect_ports_multiplexed(
    ip: Ipv4Addr,
    src_ip: Option<Ipv4Addr>,
    ports: &[u16],
    timeout_ms: u64,
    cancel: &AtomicBool,
) -> Vec<(u16, u32, TcpStream)> {
    let hits = connect_ports_multiplexed_raw(ip, src_ip, ports, timeout_ms, cancel);
    let hit_ports: Vec<u16> = hits.iter().map(|h| h.0).collect();
    if is_suspicious_port_burst(&hit_ports) && !cancel.load(Ordering::Relaxed) {
        const CANARIES: [u16; 2] = [54321, 61234];
        let canary_hits = connect_ports_multiplexed_raw(
            ip,
            src_ip,
            &CANARIES,
            timeout_ms.clamp(60, 140),
            cancel,
        );
        let hijacked = canary_hits.len() == CANARIES.len();
        for (_, _, s) in canary_hits {
            set_stream_rst_linger(&s);
        }
        if hijacked {
            for (_, _, s) in hits {
                set_stream_rst_linger(&s);
            }
            return Vec::new();
        }
    }
    hits
}

#[cfg(windows)]
fn connect_ports_multiplexed_raw(
    ip: Ipv4Addr,
    src_ip: Option<Ipv4Addr>,
    ports: &[u16],
    timeout_ms: u64,
    cancel: &AtomicBool,
) -> Vec<(u16, u32, TcpStream)> {
    use std::os::windows::io::FromRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        bind, connect, getsockopt, ioctlsocket, socket, WSAGetLastError, WSAPoll, AF_INET, FIONBIO,
        IN_ADDR, IN_ADDR_0, INVALID_SOCKET, POLLERR, POLLHUP, POLLOUT, SOCKADDR, SOCKADDR_IN,
        SOCKET, SOCK_STREAM, SOL_SOCKET, SO_ERROR, WSAEINPROGRESS, WSAEWOULDBLOCK, WSAPOLLFD,
    };

    ensure_winsock_init();
    let mut results = Vec::new();
    let timeout = Duration::from_millis(timeout_ms.clamp(50, 2000));
    let mut fds: Vec<WSAPOLLFD> = Vec::with_capacity(ports.len().min(128));

    for chunk in ports.chunks(128) {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut pending: Vec<(u16, SOCKET, Instant)> = Vec::with_capacity(chunk.len());

        for &port in chunk {
            unsafe {
                let s = socket(AF_INET as i32, SOCK_STREAM as i32, 0);
                if s == INVALID_SOCKET {
                    continue;
                }
                if let Some(lip) = src_ip {
                    let local_sa = SOCKADDR_IN {
                        sin_family: AF_INET,
                        sin_port: 0,
                        sin_addr: IN_ADDR {
                            S_un: IN_ADDR_0 {
                                S_addr: u32::from_ne_bytes(lip.octets()),
                            },
                        },
                        sin_zero: [0; 8],
                    };
                    let _ = bind(
                        s,
                        &local_sa as *const SOCKADDR_IN as *const SOCKADDR,
                        std::mem::size_of::<SOCKADDR_IN>() as i32,
                    );
                }
                let mut nonblock: u32 = 1;
                if ioctlsocket(s, FIONBIO, &mut nonblock) != 0 {
                    close_socket_rst(s);
                    continue;
                }
                let sa = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: port.to_be(),
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(ip.octets()),
                        },
                    },
                    sin_zero: [0; 8],
                };
                let t0 = Instant::now();
                let r = connect(
                    s,
                    &sa as *const SOCKADDR_IN as *const SOCKADDR,
                    std::mem::size_of::<SOCKADDR_IN>() as i32,
                );
                if r == 0 {
                    let stream = TcpStream::from_raw_socket(s as u64);
                    results.push((port, t0.elapsed().as_millis().max(1) as u32, stream));
                } else {
                    let err = WSAGetLastError();
                    if err == WSAEWOULDBLOCK || err == WSAEINPROGRESS {
                        pending.push((port, s, t0));
                    } else {
                        close_socket_rst(s);
                    }
                }
            }
        }

        let deadline = Instant::now() + timeout;
        while !pending.is_empty() && Instant::now() < deadline {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            fds.clear();
            for &(_, s, _) in &pending {
                fds.push(WSAPOLLFD {
                    fd: s,
                    events: POLLOUT as i16,
                    revents: 0,
                });
            }
            let remain_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(35) as i32;
            let ready = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, remain_ms.max(1)) };
            if ready <= 0 {
                continue;
            }

            let mut still_pending = Vec::with_capacity(pending.len());
            for (idx, (port, s, t0)) in pending.into_iter().enumerate() {
                let rev = fds[idx].revents;
                if rev == 0 {
                    still_pending.push((port, s, t0));
                    continue;
                }
                let mut so_err: i32 = 0;
                let mut opt_len: i32 = std::mem::size_of::<i32>() as i32;
                let ok = unsafe {
                    getsockopt(
                        s,
                        SOL_SOCKET as i32,
                        SO_ERROR as i32,
                        &mut so_err as *mut i32 as *mut u8,
                        &mut opt_len,
                    ) == 0
                        && so_err == 0
                        && (rev & (POLLOUT as i16)) != 0
                        && (rev & ((POLLERR | POLLHUP) as i16)) == 0
                };
                if ok {
                    let stream = unsafe { TcpStream::from_raw_socket(s as u64) };
                    results.push((port, t0.elapsed().as_millis().max(1) as u32, stream));
                } else {
                    unsafe {
                        close_socket_rst(s);
                    }
                }
            }
            pending = still_pending;
        }

        for (_, s, _) in pending {
            unsafe {
                close_socket_rst(s);
            }
        }
    }

    results
}

#[cfg(not(windows))]
fn connect_ports_multiplexed(
    ip: Ipv4Addr,
    _src_ip: Option<Ipv4Addr>,
    ports: &[u16],
    timeout_ms: u64,
    cancel: &AtomicBool,
) -> Vec<(u16, u32, TcpStream)> {
    let timeout = Duration::from_millis(timeout_ms);
    let mut results = Vec::new();
    for &port in ports {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let addr = SocketAddr::V4(SocketAddrV4::new(ip, port));
        let t0 = Instant::now();
        if let Ok(stream) = TcpStream::connect_timeout(&addr, timeout) {
            results.push((port, t0.elapsed().as_millis().max(1) as u32, stream));
        }
    }
    results
}

/// Weighted multi-signal OS fingerprinting incorporating SSH, HTTP, TLS, SMB, UPnP, SNMP, Ports, Hostname, OUI, and TTL.
#[allow(clippy::too_many_arguments)]
pub fn score_os_fingerprint(
    ttl: Option<u8>,
    open_ports: &[u16],
    hostname: &str,
    vendor: &str,
    mac_bytes: Option<[u8; 6]>,
    ssh_banner: Option<&str>,
    http_server: Option<&str>,
    http_title: Option<&str>,
    tls_subject: Option<&str>,
    smb_info: Option<&str>,
    upnp_info: Option<&str>,
    snmp_info: Option<&str>,
) -> (OsCategory, String, String) {
    let mut evidences = Vec::new();
    if let Some(t) = ttl {
        evidences.push(format!("TTL={}", t));
    }
    if let Some(b) = ssh_banner {
        evidences.push(format!("SSH: {}", b));
    }
    if let Some(s) = http_server {
        evidences.push(format!("HTTP: {}", s));
    }
    if let Some(t) = http_title {
        evidences.push(format!("Title: {}", t));
    }
    if let Some(c) = tls_subject {
        evidences.push(format!("TLS: {}", c));
    }
    if let Some(s) = smb_info {
        evidences.push(format!("SMB: {}", s));
    }
    if let Some(u) = upnp_info {
        evidences.push(format!("UPnP: {}", u));
    }
    if let Some(sn) = snmp_info {
        evidences.push(format!("SNMP: {}", sn));
    }

    let mut scores: [i32; 5] = [0; 5]; // 0=Windows, 1=Linux, 2=Android, 3=Apple, 4=Network
    let mut best_label: [Option<String>; 5] = [None, None, None, None, None];
    let mut set_label = |idx: usize, label: &str| {
        if best_label[idx].is_none() {
            best_label[idx] = Some(label.to_string());
        }
    };

    let v_low = vendor.to_lowercase();
    let h_low = hostname.to_lowercase();
    let vm_tag = mac_bytes.and_then(virtual_mac_hypervisor);
    if let Some(vm) = vm_tag {
        evidences.push(vm.to_string());
    }

    if let Some(b) = ssh_banner {
        let bl = b.to_lowercase();
        if bl.contains("ubuntu") {
            scores[1] += 100;
            set_label(1, "Ubuntu Linux");
        } else if bl.contains("debian") {
            scores[1] += 100;
            set_label(1, "Debian Linux");
        } else if bl.contains("freebsd") {
            scores[1] += 100;
            set_label(1, "FreeBSD");
        } else if bl.contains("windows") {
            scores[0] += 100;
            set_label(0, "Windows");
        } else if bl.contains("dropbear") {
            scores[4] += 95;
            set_label(4, "OpenWrt / 嵌入式 Linux");
        } else if bl.contains("cisco") {
            scores[4] += 100;
            set_label(4, "Cisco IOS");
        } else if bl.contains("rosssh") || bl.contains("mikrotik") {
            scores[4] += 100;
            set_label(4, "MikroTik RouterOS");
        } else {
            scores[1] += 30;
        }
    }

    let combined = format!(
        "{} {} {} {} {}",
        http_server.unwrap_or(""),
        http_title.unwrap_or(""),
        tls_subject.unwrap_or(""),
        upnp_info.unwrap_or(""),
        snmp_info.unwrap_or(""),
    )
    .to_lowercase();

    if !combined.trim().is_empty() {
        if combined.contains("microsoft-iis")
            || combined.contains("microsoft-httpapi")
            || combined.contains("windows wsd")
        {
            scores[0] += 90;
            set_label(0, "Windows Server");
        }
        if combined.contains("synology") || combined.contains("diskstation") || combined.contains("dsm") {
            scores[1] += 95;
            set_label(1, "Synology NAS");
        }
        if combined.contains("proxmox") || combined.contains("pve") {
            scores[1] += 95;
            set_label(1, "Proxmox VE");
        }
        if combined.contains("esxi") || combined.contains("vmware") {
            scores[1] += 90;
            set_label(1, "VMware ESXi");
        }
        if combined.contains("mikrotik") || combined.contains("routeros") {
            scores[4] += 95;
            set_label(4, "RouterOS");
        }
        if combined.contains("cisco") {
            scores[4] += 95;
            set_label(4, "Cisco 网络设备");
        }
        if combined.contains("hikvision")
            || combined.contains("dnvrs")
            || combined.contains("app-webs")
            || combined.contains("onvif")
            || combined.contains("dahua")
        {
            scores[4] += 90;
            set_label(4, "安防/摄像头设备");
        }
        if combined.contains("openwrt") || combined.contains("uhttpd") || combined.contains("luci") {
            scores[4] += 95;
            set_label(4, "OpenWrt 路由器");
        }
        if combined.contains("printer") || combined.contains("laserjet") || combined.contains("epson") {
            scores[4] += 85;
            set_label(4, "网络打印机");
        }
    }

    if smb_info.is_some() {
        scores[0] += 55;
    }

    if open_ports.contains(&3389) {
        scores[0] += 70;
        evidences.push("RDP(3389)".into());
    }
    if open_ports.contains(&445) {
        scores[0] += 30;
        scores[1] += 10;
        evidences.push("SMB(445)".into());
    }
    if open_ports.contains(&5555) {
        scores[2] += 65;
        evidences.push("ADB(5555)".into());
    }
    if open_ports.contains(&22) {
        scores[1] += 25;
        evidences.push("SSH(22)".into());
    }

    if h_low.starts_with("win-") || h_low.starts_with("desktop-") || h_low.starts_with("laptop-") {
        scores[0] += 60;
        evidences.push("Windows 命名特征".into());
    } else if h_low.contains("iphone") || h_low.contains("ipad") {
        scores[3] += 85;
        set_label(3, "iOS / iPadOS");
        evidences.push("Apple 移动设备名".into());
    } else if h_low.contains("macbook")
        || h_low.contains("imac")
        || h_low.contains("mac-mini")
        || h_low.contains("mac-studio")
    {
        scores[3] += 85;
        set_label(3, "macOS");
        evidences.push("Mac 主机名".into());
    } else if h_low.contains("android") || h_low.contains("redmi") || h_low.contains("xiaomi") {
        scores[2] += 55;
    }

    if v_low.contains("apple") {
        scores[3] += 55;
        evidences.push("Apple OUI".into());
        if open_ports.contains(&22)
            || open_ports.contains(&445)
            || open_ports.contains(&548)
            || open_ports.contains(&5900)
        {
            set_label(3, "macOS");
        } else {
            set_label(3, "macOS / iOS");
        }
    } else if v_low.contains("raspberry") {
        scores[1] += 75;
        set_label(1, "Linux (树莓派)");
        evidences.push("Raspberry Pi OUI".into());
    } else if v_low.contains("synology") || v_low.contains("qnap") {
        scores[1] += 75;
        set_label(1, "Linux NAS");
        evidences.push("NAS 厂商".into());
    } else if v_low.contains("cisco")
        || v_low.contains("mikrotik")
        || v_low.contains("ubiquiti")
        || v_low.contains("tp-link")
        || v_low.contains("h3c")
        || v_low.contains("ruijie")
        || v_low.contains("tenda")
        || v_low.contains("mercur")
    {
        scores[4] += 65;
        set_label(4, "路由器 / 网络设备");
        evidences.push("网络设备厂商".into());
    } else if v_low.contains("honor")
        || v_low.contains("xiaomi")
        || v_low.contains("oppo")
        || v_low.contains("vivo")
        || v_low.contains("oneplus")
        || v_low.contains("meizu")
    {
        scores[2] += 60;
        set_label(2, "Android / 移动设备");
        evidences.push("移动终端厂商".into());
    } else if v_low.contains("huawei") {
        if open_ports.contains(&80) || open_ports.contains(&443) {
            scores[4] += 60;
            set_label(4, "华为网络设备");
        } else {
            scores[2] += 55;
            set_label(2, "HarmonyOS / Android");
        }
        evidences.push("Huawei OUI".into());
    } else if v_low.contains("随机 mac") {
        scores[2] += 25;
        evidences.push("隐私随机 MAC".into());
    }

    if let Some(t) = ttl {
        if (65..=128).contains(&t) {
            scores[0] += 45;
        } else if t > 128 {
            scores[4] += 55;
        } else if t > 0 {
            scores[1] += 30;
            scores[2] += 15;
            scores[3] += 15;
        }
    }

    let (best_idx, best_score) = scores
        .iter()
        .enumerate()
        .max_by_key(|&(_, s)| *s)
        .map(|(i, &s)| (i, s))
        .unwrap_or((0, 0));

    if best_score <= 0 {
        if let Some(vm) = vm_tag {
            return (OsCategory::Linux, vm.to_string(), evidences.join(" · "));
        }
        return (OsCategory::Unknown, "未知".into(), evidences.join(" · "));
    }

    let (cat, default_name) = match best_idx {
        0 => (OsCategory::Windows, "Windows"),
        1 => (OsCategory::Linux, "Linux / Unix"),
        2 => (
            OsCategory::Android,
            if v_low.contains("随机 mac") {
                "移动终端 (iOS/Android)"
            } else {
                "Android"
            },
        ),
        3 => (OsCategory::Apple, "macOS / iOS"),
        _ => (OsCategory::Network, "路由器 / 网络设备"),
    };

    let mut final_name = best_label[best_idx]
        .clone()
        .unwrap_or_else(|| default_name.to_string());
    if let Some(vm) = vm_tag {
        if !final_name.contains("虚拟机")
            && !final_name.contains("ESXi")
            && !final_name.contains("容器")
        {
            final_name = format!("{} ({})", final_name, vm.replace(" 虚拟机", " VM"));
        }
    }

    (cat, final_name, evidences.join(" · "))
}

/// Fast single-socket NetBIOS (UDP 137) + unicast mDNS PTR (UDP 5353) probe,
/// followed by a **bounded 8-thread rDNS worker pool** (eliminating detached OS thread leaks!).
fn resolve_host_name_fast(
    ip: Ipv4Addr,
    enable_udp_unicast: bool,
    rdns_timeout_ms: u64,
    cancel: &AtomicBool,
) -> String {
    if cancel.load(Ordering::Relaxed) {
        return String::new();
    }
    if enable_udp_unicast {
        if let Some(name) = query_netbios_and_mdns_single_socket(ip, cancel) {
            if !name.is_empty() {
                return name;
            }
        }
    }
    if cancel.load(Ordering::Relaxed) || rdns_timeout_ms == 0 {
        return String::new();
    }
    reverse_dns_bounded(ip, Duration::from_millis(rdns_timeout_ms.clamp(120, 1500)))
        .unwrap_or_default()
}

/// Sends BOTH NetBIOS-NS (137) and unicast mDNS PTR (5353) over ONE shared UDP socket
/// and listens for whichever replies first (0 extra OS threads spawned!).
fn query_netbios_and_mdns_single_socket(ip: Ipv4Addr, cancel: &AtomicBool) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(60))).ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(120))).ok()?;

    const NB_QUERY: [u8; 50] = [
        0xA1, 0xB2, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, b'C', b'K',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        0x00, 0x00, 0x21, 0x00, 0x01,
    ];
    let mdns_query = build_mdns_ptr_query(ip);

    let _ = sock.send_to(&NB_QUERY, SocketAddrV4::new(ip, 137));
    let _ = sock.send_to(&mdns_query, SocketAddrV4::new(ip, 5353));

    let deadline = Instant::now() + Duration::from_millis(200);
    let mut buf = [0u8; 512];
    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        match sock.recv_from(&mut buf) {
            Ok((n, src)) => {
                if src.port() == 137 {
                    if let Some(name) = parse_netbios_response(&buf[..n]) {
                        return Some(name);
                    }
                } else if src.port() == 5353 {
                    if let Some(name) = parse_dns_ptr_response(&buf[..n]) {
                        return Some(name);
                    }
                }
            }
            Err(_) => continue,
        }
    }
    None
}

fn parse_netbios_response(buf: &[u8]) -> Option<String> {
    if buf.len() < 57 || buf[0] != 0xA1 || buf[1] != 0xB2 {
        return None;
    }
    let num_names = buf[56] as usize;
    let mut offset = 57;
    for _ in 0..num_names {
        if offset + 18 > buf.len() {
            break;
        }
        let name_bytes = &buf[offset..offset + 15];
        let suffix = buf[offset + 15];
        let flags = u16::from_be_bytes([buf[offset + 16], buf[offset + 17]]);
        let is_group = (flags & 0x8000) != 0;
        if (suffix == 0x00 || suffix == 0x20) && !is_group {
            // Use CP936/GBK decoder so Chinese Windows hostnames never garble
            let name = decode_gbk_or_lossy(name_bytes).trim().to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
        offset += 18;
    }
    None
}

/// Fixed 8-thread bounded rDNS pool — guarantees zero detached thread leaks on large subnets / Watch Mode.
struct RdnsPool {
    queue: Arc<(Mutex<VecDeque<(Ipv4Addr, Sender<Option<String>>)>>, Condvar)>,
}

impl RdnsPool {
    fn global() -> &'static Self {
        static POOL: OnceLock<RdnsPool> = OnceLock::new();
        POOL.get_or_init(|| {
            let queue = Arc::new((Mutex::new(VecDeque::<(Ipv4Addr, Sender<Option<String>>)>::new()), Condvar::new()));
            for _ in 0..8 {
                let q = Arc::clone(&queue);
                thread::spawn(move || loop {
                    let item = {
                        let (lock, cv) = &*q;
                        let mut guard = match lock.lock() {
                            Ok(g) => g,
                            Err(_) => return,
                        };
                        while guard.is_empty() {
                            guard = match cv.wait(guard) {
                                Ok(g) => g,
                                Err(_) => return,
                            };
                        }
                        guard.pop_front()
                    };
                    if let Some((ip, resp_tx)) = item {
                        let _ = resp_tx.send(reverse_dns(ip));
                    }
                });
            }
            RdnsPool { queue }
        })
    }

    fn resolve(&self, ip: Ipv4Addr, timeout: Duration) -> Option<String> {
        let (tx, rx) = std::sync::mpsc::channel();
        {
            let (lock, cv) = &*self.queue;
            let mut guard = lock.lock().ok()?;
            // Backpressure cap: if >64 rDNS lookups are backed up, drop immediately rather than stalling
            if guard.len() >= 64 {
                return None;
            }
            guard.push_back((ip, tx));
            cv.notify_one();
        }
        rx.recv_timeout(timeout).ok().flatten()
    }
}

fn reverse_dns_bounded(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    RdnsPool::global().resolve(ip, timeout)
}

pub fn build_mdns_ptr_query(ip: Ipv4Addr) -> Vec<u8> {
    let o = ip.octets();
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in [
        o[3].to_string(),
        o[2].to_string(),
        o[1].to_string(),
        o[0].to_string(),
        "in-addr".to_string(),
        "arpa".to_string(),
    ] {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&12u16.to_be_bytes());
    pkt.extend_from_slice(&0x8001u16.to_be_bytes());
    pkt
}

pub fn parse_dns_ptr_response(buf: &[u8]) -> Option<String> {
    if buf.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 4 > buf.len() {
            return None;
        }
        pos += 4;
    }

    for _ in 0..ancount {
        pos = skip_dns_name(buf, pos)?;
        if pos + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > buf.len() {
            return None;
        }
        if rtype == 12 {
            let name = decode_dns_name(buf, pos, 0)?;
            let cleaned = name.trim_end_matches(".local").trim_end_matches('.').to_string();
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
        pos += rdlength;
    }
    None
}

#[cfg(windows)]
fn ensure_winsock_init() {
    use std::sync::Once;
    use windows_sys::Win32::Networking::WinSock::{WSAStartup, WSADATA};
    static INIT: Once = Once::new();
    INIT.call_once(|| unsafe {
        let mut data: WSADATA = std::mem::zeroed();
        let _ = WSAStartup(0x0202, &mut data);
    });
}

#[cfg(not(windows))]
fn ensure_winsock_init() {}

#[cfg(windows)]
fn send_arp(ip: Ipv4Addr, src_ip: Option<Ipv4Addr>) -> Option<[u8; 6]> {
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::SendARP;

    let dest_ip = u32::from_ne_bytes(ip.octets());
    let src = src_ip.map(|s| u32::from_ne_bytes(s.octets())).unwrap_or(0);
    let mut mac = [0u8; 6];
    let mut mac_len: u32 = 6;
    let ret = unsafe { SendARP(dest_ip, src, mac.as_mut_ptr() as *mut _, &mut mac_len) };
    if ret == NO_ERROR && mac_len == 6 && mac != [0u8; 6] {
        Some(mac)
    } else {
        None
    }
}

#[cfg(not(windows))]
fn send_arp(_ip: Ipv4Addr, _src_ip: Option<Ipv4Addr>) -> Option<[u8; 6]> {
    None
}

struct IcmpHandle {
    #[cfg(windows)]
    handle: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    event: windows_sys::Win32::Foundation::HANDLE,
}

impl IcmpHandle {
    #[cfg(windows)]
    fn new() -> Self {
        use windows_sys::Win32::NetworkManagement::IpHelper::IcmpCreateFile;
        use windows_sys::Win32::System::Threading::CreateEventW;
        let handle = unsafe { IcmpCreateFile() };
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        Self { handle, event }
    }

    #[cfg(not(windows))]
    fn new() -> Self {
        Self {}
    }

    /// Uses Windows `IcmpSendEcho2Ex` (binding explicit `SourceAddress` on multi-homed hosts)
    /// with an Event handle + 45ms wait slices so `Esc` cancels even long ICMP timeouts immediately!
    #[cfg(windows)]
    fn ping_cancellable(
        &self,
        ip: Ipv4Addr,
        src_ip: Option<Ipv4Addr>,
        timeout_ms: u32,
        cancel: &AtomicBool,
    ) -> Option<(u32, u8)> {
        use windows_sys::Win32::Foundation::{
            GetLastError, ERROR_IO_PENDING, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
        };
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            IcmpParseReplies, IcmpSendEcho2Ex, IP_SUCCESS,
        };
        use windows_sys::Win32::System::Threading::{ResetEvent, WaitForSingleObject};

        if self.handle == INVALID_HANDLE_VALUE || self.handle.is_null() {
            return None;
        }

        #[cfg(target_pointer_width = "64")]
        type ReplyStruct = windows_sys::Win32::NetworkManagement::IpHelper::ICMP_ECHO_REPLY32;
        #[cfg(target_pointer_width = "32")]
        type ReplyStruct = windows_sys::Win32::NetworkManagement::IpHelper::ICMP_ECHO_REPLY;

        let payload = b"LanPulse2PingDat";
        let reply_size = std::mem::size_of::<ReplyStruct>() + payload.len() + 32;
        let mut reply_buf = vec![0u8; reply_size];
        let dest_ip = u32::from_ne_bytes(ip.octets());
        let source_ip = src_ip.map(|s| u32::from_ne_bytes(s.octets())).unwrap_or(0);

        unsafe {
            let use_async = !self.event.is_null();
            if use_async {
                ResetEvent(self.event);
            }
            let ret = IcmpSendEcho2Ex(
                self.handle,
                if use_async { self.event } else { std::ptr::null_mut() },
                None,
                std::ptr::null(),
                source_ip,
                dest_ip,
                payload.as_ptr() as *const _,
                payload.len() as u16,
                std::ptr::null(),
                reply_buf.as_mut_ptr() as *mut _,
                reply_size as u32,
                timeout_ms,
            );

            let ready = if ret > 0 {
                true
            } else if use_async && GetLastError() == ERROR_IO_PENDING {
                let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64 + 120);
                let mut completed = false;
                while Instant::now() < deadline {
                    if cancel.load(Ordering::Relaxed) {
                        // Wait briefly for OS to finish writing into reply_buf before dropping stack buffer
                        let _ = WaitForSingleObject(self.event, timeout_ms.saturating_add(150));
                        return None;
                    }
                    if WaitForSingleObject(self.event, 45) == WAIT_OBJECT_0 {
                        completed = true;
                        break;
                    }
                }
                if !completed {
                    let _ = WaitForSingleObject(self.event, 150);
                }
                completed
            } else {
                false
            };

            if ready {
                let count = if use_async {
                    IcmpParseReplies(reply_buf.as_mut_ptr() as *mut _, reply_size as u32)
                } else {
                    ret
                };
                if count > 0 {
                    let reply = std::ptr::read_unaligned(reply_buf.as_ptr() as *const ReplyStruct);
                    if reply.Status == IP_SUCCESS {
                        return Some((reply.RoundTripTime, reply.Options.Ttl));
                    }
                }
            }
        }
        None
    }

    #[cfg(not(windows))]
    fn ping_cancellable(
        &self,
        _ip: Ipv4Addr,
        _src_ip: Option<Ipv4Addr>,
        _timeout_ms: u32,
        _cancel: &AtomicBool,
    ) -> Option<(u32, u8)> {
        None
    }
}

#[cfg(windows)]
impl Drop for IcmpHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::NetworkManagement::IpHelper::IcmpCloseHandle;
        unsafe {
            if self.handle != INVALID_HANDLE_VALUE && !self.handle.is_null() {
                IcmpCloseHandle(self.handle);
            }
            if !self.event.is_null() {
                CloseHandle(self.event);
            }
        }
    }
}

#[cfg(windows)]
fn reverse_dns(ip: Ipv4Addr) -> Option<String> {
    use windows_sys::Win32::Networking::WinSock::{
        getnameinfo, AF_INET, IN_ADDR, IN_ADDR_0, NI_NAMEREQD, SOCKADDR, SOCKADDR_IN,
    };

    ensure_winsock_init();
    let sa = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(ip.octets()),
            },
        },
        sin_zero: [0; 8],
    };

    let mut host_buf = [0u8; 256];
    let ret = unsafe {
        getnameinfo(
            &sa as *const SOCKADDR_IN as *const SOCKADDR,
            std::mem::size_of::<SOCKADDR_IN>() as i32,
            host_buf.as_mut_ptr(),
            host_buf.len() as u32,
            std::ptr::null_mut(),
            0,
            NI_NAMEREQD as i32,
        )
    };
    if ret == 0 {
        let nul = host_buf
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(host_buf.len());
        let name = String::from_utf8_lossy(&host_buf[..nul]).trim().to_string();
        if !name.is_empty() && name != ip.to_string() {
            return Some(name);
        }
    }
    None
}

#[cfg(not(windows))]
fn reverse_dns(_ip: Ipv4Addr) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ports() {
        assert_eq!(parse_ports("80, 22, 443, 22"), vec![22, 80, 443]);
        assert_eq!(parse_ports("8000-8002; 22"), vec![22, 8000, 8001, 8002]);
        assert_eq!(parse_ports("0, abc"), Vec::<u16>::new());
    }

    #[test]
    fn test_scan_profile_presets() {
        let turbo = ScanProfile::Turbo.params();
        assert_eq!(turbo.arp_fallback_threads, 0);
        assert!(turbo.ports.is_empty());
        assert!(turbo.skip_icmp_if_arp_alive);

        let std_p = ScanProfile::Standard.params();
        assert_eq!(std_p.ports.len(), 20);
        assert!(std_p.enable_banners);

        let deep = ScanProfile::Deep.params();
        assert_eq!(deep.ports.len(), 100);
        assert_eq!(deep.icmp_retries, 1);

        let large = ScanProfile::LargeSubnet.params();
        assert_eq!(large.arp_fallback_threads, 0);
        assert!(!large.enable_multicast_async);

        let quiet = ScanProfile::Quiet.params();
        assert_eq!(quiet.max_pps, 20);
        assert_eq!(ScanProfile::from_cli_str("turbo"), Some(ScanProfile::Turbo));
        assert_eq!(ScanProfile::from_cli_str("large"), Some(ScanProfile::LargeSubnet));
    }

    #[test]
    fn test_adaptive_rtt_converges_on_fast_lan() {
        let tracker = AdaptiveRtt::new(true, 220, 60, 500);
        for _ in 0..10 {
            tracker.observe(2);
        }
        let est = tracker.current_timeout_ms(220);
        assert!(est <= 80, "expected fast LAN timeout <= 80ms, got {}", est);
    }

    #[test]
    fn test_classify_device_role() {
        let mut h = HostEntry {
            ip: Ipv4Addr::new(192, 168, 1, 1),
            is_gateway: true,
            ..HostEntry::default()
        };
        assert_eq!(classify_device_role(&h), "网关 / 路由");

        h.is_gateway = false;
        h.web_fingerprint = "Synology DSM NAS".into();
        assert_eq!(classify_device_role(&h), "NAS 存储");

        h.web_fingerprint.clear();
        h.open_ports = vec![554];
        assert_eq!(classify_device_role(&h), "安防摄像头");
    }

    #[test]
    fn test_mdns_ptr_query_and_parse() {
        let q = build_mdns_ptr_query(Ipv4Addr::new(192, 168, 1, 42));
        assert!(q.len() > 20);
        let mut resp = q.clone();
        resp[2] = 0x84;
        resp[7] = 1;
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x78, 0x00, 15,
        ]);
        resp.push(7);
        resp.extend_from_slice(b"macbook");
        resp.push(5);
        resp.extend_from_slice(b"local");
        resp.push(0);
        assert_eq!(parse_dns_ptr_response(&resp).as_deref(), Some("macbook"));
    }

    #[test]
    fn test_score_os_fingerprint_cases() {
        let (cat, name, _) = score_os_fingerprint(
            Some(64),
            &[22],
            "",
            "Apple, Inc.",
            None,
            Some("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"),
            None,
            None,
            None,
            None,
            None,
            None,
        );
        assert_eq!(cat, OsCategory::Linux);
        assert_eq!(name, "Ubuntu Linux");

        let (cat, name, _) = score_os_fingerprint(
            Some(128),
            &[445, 3389],
            "DESKTOP-TEST",
            "",
            Some([0x00, 0x50, 0x56, 0x01, 0x02, 0x03]),
            None,
            None,
            None,
            None,
            Some("CORP\\DESKTOP-TEST"),
            None,
            None,
        );
        assert_eq!(cat, OsCategory::Windows);
        assert!(name.contains("Windows") && name.contains("VMware"));

        let (cat, name, _) = score_os_fingerprint(
            Some(64),
            &[443],
            "",
            "",
            None,
            None,
            None,
            None,
            Some("pve.local (Proxmox VE)"),
            None,
            None,
            None,
        );
        assert_eq!(cat, OsCategory::Linux);
        assert_eq!(name, "Proxmox VE");
    }

    #[test]
    fn test_stage1_tcp_liveness_ports_is_compact() {
        let top100 = TOP_100_PORTS;
        let liveness = stage1_tcp_liveness_ports(top100);
        assert!(liveness.len() <= 6);
        assert!(liveness.contains(&80));
        assert!(liveness.contains(&443));
        assert!(liveness.contains(&445));
        let custom = [8888u16, 9999];
        assert_eq!(stage1_tcp_liveness_ports(&custom), vec![8888, 9999]);
    }

    #[test]
    fn test_suspicious_port_burst_detection() {
        assert!(!is_suspicious_port_burst(&[]));
        assert!(!is_suspicious_port_burst(&[23, 80, 443]));
        assert!(!is_suspicious_port_burst(&[135, 139, 445, 3306, 8080]));
        assert!(is_suspicious_port_burst(&[21, 22, 23, 25, 53]));
        assert!(is_suspicious_port_burst(&[21, 22, 23, 25, 53, 67, 68, 69, 80, 81]));
    }
}
