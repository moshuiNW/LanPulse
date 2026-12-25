use crate::network::{is_same_subnet, read_neighbor_cache, NeighborCache};
use crate::oui::{format_mac, lookup_vendor, virtual_mac_hypervisor};
use crate::protocols::{
    decode_dns_name, detect_intercepted_ports, probe_smb_ntlm_info, probe_tls_cert_subject,
    query_snmp_v2c, read_http_info_from_stream, read_service_banner, run_multicast_discovery,
    skip_dns_name, MulticastDiscovery,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
#[cfg(not(windows))]
use std::net::SocketAddr;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Top 100 common TCP ports for one-click single-host deep inspection.
pub const TOP_100_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 67, 68, 69, 80, 81, 88, 110, 111, 123, 135, 137, 138, 139, 143, 161, 179,
    389, 443, 445, 465, 500, 502, 514, 515, 548, 554, 587, 631, 636, 873, 902, 993, 995, 1080,
    1194, 1433, 1521, 1723, 1883, 1900, 2049, 2181, 2375, 2376, 3000, 3128, 3306, 3389, 3690,
    4000, 4443, 4500, 5000, 5001, 5060, 5353, 5432, 5555, 5601, 5672, 5800, 5900, 5901, 5985,
    5986, 6379, 6443, 6667, 7000, 7001, 7080, 8000, 8001, 8006, 8008, 8080, 8081, 8088, 8090,
    8123, 8200, 8443, 8880, 8883, 8888, 9000, 9001, 9090, 9100, 9200, 9443, 10000, 11211, 27017,
    32400,
];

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
    pub rtt_ms: Option<u32>,
    pub ttl: Option<u8>,
    pub os_category: OsCategory,
    pub os_name: String,
    pub os_evidence: String,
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
            rtt_ms: None,
            ttl: None,
            os_category: OsCategory::Unknown,
            os_name: String::new(),
            os_evidence: String::new(),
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
    /// Pre-computes a single lowercase search string so UI filtering never allocates per frame.
    pub fn rebuild_search_blob(&mut self) {
        let mut blob = String::with_capacity(200);
        blob.push_str(&self.ip.to_string());
        blob.push(' ');
        if self.is_gateway {
            blob.push_str("gw gateway 网关 ");
        }
        if self.mac_changed_from.is_some() {
            blob.push_str("mac变更 conflict spoof ");
        }
        for s in [
            &self.os_name,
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanPreset {
    FastAlive,
    CommonServices,
    DevOps,
    Custom,
}

impl ScanPreset {
    pub fn label(&self) -> &'static str {
        match self {
            ScanPreset::FastAlive => "极速存活 (无端口)",
            ScanPreset::CommonServices => "常规服务 (6端口)",
            ScanPreset::DevOps => "运维调试 (16端口)",
            ScanPreset::Custom => "自定义端口",
        }
    }

    pub fn default_ports(&self) -> &'static [u16] {
        match self {
            ScanPreset::FastAlive => &[],
            ScanPreset::CommonServices => &[22, 80, 443, 445, 3389, 8080],
            ScanPreset::DevOps => &[
                21, 22, 23, 53, 80, 443, 445, 554, 1883, 3306, 3389, 5000, 5555, 8000, 8080, 8443,
            ],
            ScanPreset::Custom => &[],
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
    pub targets: Vec<Ipv4Addr>,
    pub local_ip: Option<Ipv4Addr>,
    pub local_prefix: u8,
    pub gateways: HashSet<Ipv4Addr>,
    pub is_virtual_adapter: bool,
    pub arp_fallback_icmp: bool,
    pub enable_multicast_discovery: bool,
    pub enable_tls_smb_probe: bool,
    pub enable_proxy_check: bool,
    pub snmp_community: String,
    pub ports: Vec<u16>,
    pub concurrency: usize,
    pub ping_timeout_ms: u32,
    pub tcp_timeout_ms: u64,
    pub resolve_hostname: bool,
    pub detect_os: bool,
}

pub enum ScanEvent {
    ProxyWarning {
        scan_id: u64,
        intercepted_ports: Vec<u16>,
    },
    HostFound {
        scan_id: u64,
        entry: HostEntry,
    },
    HostUpdated {
        scan_id: u64,
        entry: HostEntry,
    },
    Progress {
        scan_id: u64,
        done: usize,
        total: usize,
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

struct ActiveScanCtx {
    scan_id: u64,
    config: Arc<ScanConfig>,
    effective_ports: Vec<u16>,
    neighbor_cache: NeighborCache,
    multicast: MulticastDiscovery,
    tx: Sender<ScanEvent>,
    cancel_flag: Arc<AtomicBool>,
    egui_ctx: Option<eframe::egui::Context>,
    started: Instant,
    done_discovery: AtomicUsize,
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
            let _ = self.tx.send(ScanEvent::Finished {
                scan_id: self.scan_id,
                elapsed_ms: self.started.elapsed().as_millis(),
                cancelled,
            });
            self.repaint();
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
        let target = desired.clamp(4, 256);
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
        config: ScanConfig,
        tx: Sender<ScanEvent>,
        cancel_flag: Arc<AtomicBool>,
        egui_ctx: Option<eframe::egui::Context>,
    ) {
        let total = config.targets.len();
        let worker_count = config.concurrency.clamp(4, 256).min(total.max(1));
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

        // Run pre-scan discovery (neighbor cache, SSDP/mDNS/WSD multicast, RFC 5737 proxy check)
        // on a lightweight launcher thread so the GUI remains 100% responsive.
        let shared = Arc::clone(&self.shared);
        thread::spawn(move || {
            let started = Instant::now();
            if cancel_flag.load(Ordering::Relaxed)
                || shared.current_scan_id.load(Ordering::Acquire) != config.scan_id
            {
                return;
            }

            let local_ip = config.local_ip;
            let do_mcast = config.enable_multicast_discovery;
            let do_proxy = config.enable_proxy_check && !config.ports.is_empty();
            let ports_clone = config.ports.clone();
            let tcp_to = config.tcp_timeout_ms;

            let (neighbor_cache, multicast, intercepted) = thread::scope(|s| {
                let h_nbr = s.spawn(read_neighbor_cache);
                let h_mcast = s.spawn(move || {
                    if do_mcast {
                        run_multicast_discovery(local_ip)
                    } else {
                        MulticastDiscovery::default()
                    }
                });
                let h_proxy = s.spawn(move || {
                    if do_proxy {
                        detect_intercepted_ports(&ports_clone, tcp_to)
                    } else {
                        HashSet::new()
                    }
                });
                (
                    h_nbr.join().unwrap_or_default(),
                    h_mcast.join().unwrap_or_default(),
                    h_proxy.join().unwrap_or_default(),
                )
            });

            if cancel_flag.load(Ordering::Relaxed)
                || shared.current_scan_id.load(Ordering::Acquire) != config.scan_id
            {
                return;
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

            let targets = config.targets.clone();
            let scan_ctx = Arc::new(ActiveScanCtx {
                scan_id: config.scan_id,
                config: Arc::new(config),
                effective_ports,
                neighbor_cache,
                multicast,
                tx,
                cancel_flag,
                egui_ctx,
                started,
                done_discovery: AtomicUsize::new(0),
                pending_jobs: AtomicUsize::new(targets.len()),
                finished_sent: AtomicBool::new(false),
            });

            if let Ok(mut q) = shared.queue.lock() {
                q.retain(|job| matches!(job, WorkerJob::RescanSingle { .. }));
                for ip in targets {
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
                    if let Some((mut entry, mac_bytes, already_probed_ports)) = stage1_discover(
                        ip,
                        &ctx.config,
                        &ctx.effective_ports,
                        &ctx.neighbor_cache,
                        &icmp_handle,
                        &ctx.cancel_flag,
                    ) {
                        if !ctx.is_cancelled() {
                            let needs_enrich = (!already_probed_ports
                                && !ctx.effective_ports.is_empty())
                                || ctx.config.resolve_hostname
                                || ctx.config.detect_os
                                || !ctx.config.snmp_community.trim().is_empty();
                            entry.enriching = needs_enrich;
                            entry.rebuild_search_blob();

                            let _ = ctx.tx.send(ScanEvent::HostFound {
                                scan_id: ctx.scan_id,
                                entry: entry.clone(),
                            });
                            ctx.repaint();

                            if needs_enrich {
                                ctx.pending_jobs.fetch_add(1, Ordering::AcqRel);
                                if let Ok(mut q) = shared.queue.lock() {
                                    q.push_front(WorkerJob::Enrich {
                                        ctx: Arc::clone(&ctx),
                                        entry,
                                        mac_bytes,
                                        already_probed_ports,
                                    });
                                }
                                shared.cv.notify_one();
                            }
                        }
                    }

                    if !ctx.is_cancelled() {
                        let done = ctx.done_discovery.fetch_add(1, Ordering::Relaxed) + 1;
                        let total = ctx.config.targets.len();
                        if done % 2 == 0 || done == total {
                            let active = shared.active_workers.load(Ordering::Relaxed);
                            let _ = ctx.tx.send(ScanEvent::Progress {
                                scan_id: ctx.scan_id,
                                done,
                                total,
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
            } => {
                if !ctx.is_cancelled()
                    && shared.current_scan_id.load(Ordering::Acquire) == ctx.scan_id
                {
                    stage2_enrich(
                        &mut entry,
                        mac_bytes,
                        already_probed_ports,
                        &ctx.config,
                        &ctx.effective_ports,
                        &ctx.multicast,
                        &ctx.cancel_flag,
                    );
                    entry.enriching = false;
                    entry.rebuild_search_blob();
                    if !ctx.is_cancelled() {
                        let _ = ctx.tx.send(ScanEvent::HostUpdated {
                            scan_id: ctx.scan_id,
                            entry,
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
                let result = if let Some((mut entry, mac_bytes, already_probed_ports)) =
                    stage1_discover(ip, &config, &ports, &nbr, &icmp_handle, &dummy_cancel)
                {
                    stage2_enrich(
                        &mut entry,
                        mac_bytes,
                        already_probed_ports,
                        &config,
                        &ports,
                        &mcast,
                        &dummy_cancel,
                    );
                    entry.enriching = false;
                    entry.rebuild_search_blob();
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

/// Stage 1: ultra-fast liveness discovery (ARP + OS neighbor cache + reusable ICMP + TCP fallback).
fn stage1_discover(
    ip: Ipv4Addr,
    config: &ScanConfig,
    effective_ports: &[u16],
    neighbor_cache: &NeighborCache,
    icmp_handle: &IcmpHandle,
    cancel: &AtomicBool,
) -> Option<(HostEntry, Option<[u8; 6]>, bool)> {
    if cancel.load(Ordering::Relaxed) {
        return None;
    }

    let local_subnet = config
        .local_ip
        .map(|lip| is_same_subnet(lip, config.local_prefix, ip))
        .unwrap_or(false);
    let allow_arp_fallback = config.is_virtual_adapter || config.arp_fallback_icmp;

    let mut mac_bytes: Option<[u8; 6]> = None;
    let mut rtt_ms: Option<u32> = None;
    let mut ttl: Option<u8> = None;
    let mut via = Vec::new();

    // 1. Same-subnet ARP (binds explicit local_ip as SrcIP to avoid multi-NIC misrouting)
    if local_subnet {
        let t0 = Instant::now();
        if let Some(mac) = send_arp(ip, config.local_ip) {
            mac_bytes = Some(mac);
            rtt_ms = Some(t0.elapsed().as_millis().max(1) as u32);
            via.push("ARP");
        } else if let Some(&cached_mac) = neighbor_cache.ipv4_mac.get(&ip) {
            // Passive OS ARP cache fallback for hosts with flaky ARP timing
            mac_bytes = Some(cached_mac);
            via.push("ARP-Cache");
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return None;
    }

    // 2. ICMP Echo (accurate RTT + TTL, or routed/virtual/fallback discovery)
    if !local_subnet || mac_bytes.is_some() || allow_arp_fallback {
        if let Some((icmp_rtt, icmp_ttl)) = icmp_handle.ping(ip, config.ping_timeout_ms) {
            rtt_ms = Some(icmp_rtt);
            ttl = Some(icmp_ttl);
            via.push("ICMP");
        }
    }

    // 3. Non-blocking TCP liveness fallback when ARP & ICMP both missed
    let mut open_ports = Vec::new();
    let mut already_probed_ports = false;
    if mac_bytes.is_none()
        && rtt_ms.is_none()
        && (!local_subnet || allow_arp_fallback)
        && !effective_ports.is_empty()
    {
        let probe_res = probe_ports_and_banners(
            ip,
            effective_ports,
            config.tcp_timeout_ms,
            false,
            false,
            cancel,
        );
        open_ports = probe_res.open_ports;
        already_probed_ports = true;
        if !open_ports.is_empty() {
            rtt_ms = probe_res.first_rtt_ms;
            via.push("TCP");
        }
    }

    if mac_bytes.is_none() && rtt_ms.is_none() && open_ports.is_empty() {
        return None;
    }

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
        rtt_ms,
        ttl,
        mac,
        vendor,
        ipv6_addrs,
        open_ports,
        discovered_via: via.join("+"),
        ..HostEntry::default()
    };

    Some((entry, mac_bytes, already_probed_ports))
}

struct PortProbeResult {
    open_ports: Vec<u16>,
    first_rtt_ms: Option<u32>,
    ssh_banner: Option<String>,
    http_server: Option<String>,
    http_title: Option<String>,
    tls_subject: Option<String>,
    smb_info: Option<String>,
    extra_banners: Vec<String>,
}

/// Stage 2: single-thread multiplexed non-blocking port scan + banner/TLS/SMB/SNMP + concurrent hostname + scored OS.
fn stage2_enrich(
    entry: &mut HostEntry,
    mac_bytes: Option<[u8; 6]>,
    already_probed_ports: bool,
    config: &ScanConfig,
    effective_ports: &[u16],
    multicast: &MulticastDiscovery,
    cancel: &AtomicBool,
) {
    if cancel.load(Ordering::Relaxed) {
        return;
    }

    let ip = entry.ip;
    let grab_banners = config.detect_os;
    let tls_smb = config.enable_tls_smb_probe;

    // Merge pre-scan multicast SSDP/UPnP/WSD & mDNS services immediately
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

    // Port scan runs multiplexed on this worker thread (zero extra port sub-threads!)
    let probe_res = if !already_probed_ports && !effective_ports.is_empty() {
        Some(probe_ports_and_banners(
            ip,
            effective_ports,
            config.tcp_timeout_ms,
            grab_banners,
            tls_smb,
            cancel,
        ))
    } else if already_probed_ports && grab_banners {
        let banner_ports: Vec<u16> = entry
            .open_ports
            .iter()
            .copied()
            .filter(|&p| matches!(p, 21 | 22 | 25 | 80 | 443 | 445 | 554 | 8000 | 8080 | 8443))
            .collect();
        if !banner_ports.is_empty() {
            Some(probe_ports_and_banners(
                ip,
                &banner_ports,
                config.tcp_timeout_ms,
                true,
                tls_smb,
                cancel,
            ))
        } else {
            None
        }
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
        if let Some(smb) = res.smb_info {
            entry.smb_info = smb;
        }
        for b in res.extra_banners {
            if !entry.services.contains(&b) {
                entry.services.push(b);
            }
        }
    }

    // Optional read-only SNMP v2c query (only if user explicitly entered a community string)
    if !config.snmp_community.trim().is_empty() && !cancel.load(Ordering::Relaxed) {
        if let Some((sys_name, sys_descr)) =
            query_snmp_v2c(ip, &config.snmp_community, config.tcp_timeout_ms + 120)
        {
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

    // Hostname resolution: multicast mDNS -> SMB NTLM -> fast UDP NetBIOS/mDNS -> rDNS
    if config.resolve_hostname && entry.hostname.is_empty() && !cancel.load(Ordering::Relaxed) {
        if let Some(name) = pre_mdns_name {
            entry.hostname = name;
        } else {
            let resolved = resolve_host_name_fast(ip, cancel);
            if !resolved.is_empty() {
                entry.hostname = resolved;
            } else if !entry.smb_info.is_empty() {
                // Extract computer name from DOMAIN\COMPUTER
                let comp = entry
                    .smb_info
                    .split('\\')
                    .last()
                    .unwrap_or(&entry.smb_info);
                entry.hostname = comp.to_string();
            }
        }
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
}

fn opt_str(s: &str) -> Option<&str> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Probes ports using non-blocking multiplexed sockets (WSAPoll on Windows) with zero nested threads,
/// then grabs SSH / HTTP / HTTPS TLS / SMB NTLM / FTP / SMTP / RTSP banners on discovered open ports.
fn probe_ports_and_banners(
    ip: Ipv4Addr,
    ports: &[u16],
    tcp_timeout_ms: u64,
    grab_banners: bool,
    tls_smb: bool,
    cancel: &AtomicBool,
) -> PortProbeResult {
    let open_hits = connect_ports_multiplexed(ip, ports, tcp_timeout_ms, cancel);
    let banner_timeout = Duration::from_millis(tcp_timeout_ms.clamp(140, 380));

    let mut open_ports = Vec::with_capacity(open_hits.len());
    let mut first_rtt_ms = None;
    let mut ssh_banner = None;
    let mut http_server = None;
    let mut http_title = None;
    let mut tls_subject = None;
    let mut smb_info = None;
    let mut extra_banners = Vec::new();

    for (port, rtt, mut stream) in open_hits {
        open_ports.push(port);
        if first_rtt_ms.is_none() {
            first_rtt_ms = Some(rtt);
        }
        if !grab_banners || cancel.load(Ordering::Relaxed) {
            continue;
        }
        let _ = stream.set_nonblocking(false);
        match port {
            22 if ssh_banner.is_none() => {
                ssh_banner = read_service_banner(&mut stream, 22, banner_timeout);
            }
            80 | 8000 | 8080 if http_title.is_none() || http_server.is_none() => {
                let (srv, title) = read_http_info_from_stream(&mut stream, ip, banner_timeout);
                if http_server.is_none() {
                    http_server = srv;
                }
                if http_title.is_none() {
                    http_title = title;
                }
            }
            443 | 8443 if tls_smb && tls_subject.is_none() => {
                tls_subject = probe_tls_cert_subject(&mut stream, ip, banner_timeout);
            }
            445 if tls_smb && smb_info.is_none() => {
                smb_info = probe_smb_ntlm_info(&mut stream, banner_timeout);
            }
            21 | 25 | 554 => {
                if let Some(b) = read_service_banner(&mut stream, port, banner_timeout) {
                    extra_banners.push(format!("{}: {}", port, b));
                }
            }
            _ => {}
        }
    }
    open_ports.sort_unstable();

    PortProbeResult {
        open_ports,
        first_rtt_ms,
        ssh_banner,
        http_server,
        http_title,
        tls_subject,
        smb_info,
        extra_banners,
    }
}

/// Multiplexed non-blocking TCP connect using Win32 `WSAPoll` (probes up to 32 ports per batch on 1 thread
/// and checks `cancel` every 40ms for instant Stop responsiveness).
#[cfg(windows)]
fn connect_ports_multiplexed(
    ip: Ipv4Addr,
    ports: &[u16],
    timeout_ms: u64,
    cancel: &AtomicBool,
) -> Vec<(u16, u32, TcpStream)> {
    use std::os::windows::io::FromRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        closesocket, connect, getsockopt, ioctlsocket, socket, WSAGetLastError, WSAPoll, AF_INET,
        FIONBIO, IN_ADDR, IN_ADDR_0, INVALID_SOCKET, POLLERR, POLLHUP, POLLOUT, SOCKADDR,
        SOCKADDR_IN, SOCKET, SOCK_STREAM, SOL_SOCKET, SO_ERROR, WSAEINPROGRESS, WSAEWOULDBLOCK,
        WSAPOLLFD,
    };

    ensure_winsock_init();
    let mut results = Vec::new();
    let timeout = Duration::from_millis(timeout_ms.clamp(50, 2000));

    for chunk in ports.chunks(32) {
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
                let mut nonblock: u32 = 1;
                if ioctlsocket(s, FIONBIO, &mut nonblock) != 0 {
                    closesocket(s);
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
                        closesocket(s);
                    }
                }
            }
        }

        let deadline = Instant::now() + timeout;
        while !pending.is_empty() && Instant::now() < deadline {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let mut fds: Vec<WSAPOLLFD> = pending
                .iter()
                .map(|&(_, s, _)| WSAPOLLFD {
                    fd: s,
                    events: POLLOUT as i16,
                    revents: 0,
                })
                .collect();
            let remain_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(40) as i32;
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
                        closesocket(s);
                    }
                }
            }
            pending = still_pending;
        }

        // Close any timed-out or cancelled sockets cleanly
        for (_, s, _) in pending {
            unsafe {
                closesocket(s);
            }
        }
    }

    results
}

#[cfg(not(windows))]
fn connect_ports_multiplexed(
    ip: Ipv4Addr,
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

    // 1. SSH banner signals (highest confidence)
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

    // 2. HTTP / TLS / UPnP / SNMP combined text signals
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

    // 3. SMB NTLM signal
    if smb_info.is_some() {
        scores[0] += 55;
    }

    // 4. Port signatures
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

    // 5. Hostname hints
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

    // 6. OUI vendor hints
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

    // 7. ICMP TTL heuristics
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

/// Fast concurrent NetBIOS (UDP 137) + unicast mDNS PTR (UDP 5353) race, with bounded rDNS fallback.
fn resolve_host_name_fast(ip: Ipv4Addr, cancel: &AtomicBool) -> String {
    if cancel.load(Ordering::Relaxed) {
        return String::new();
    }
    // Send both UDP probes immediately and wait concurrently (max ~220ms instead of 420ms serial!)
    let (nb, mdns) = thread::scope(|s| {
        let h1 = s.spawn(move || query_netbios_name(ip));
        let h2 = s.spawn(move || query_mdns_ptr(ip));
        (h1.join().ok().flatten(), h2.join().ok().flatten())
    });
    if let Some(name) = nb {
        if !name.is_empty() {
            return name;
        }
    }
    if let Some(name) = mdns {
        if !name.is_empty() {
            return name;
        }
    }
    if cancel.load(Ordering::Relaxed) {
        return String::new();
    }
    // Fallback to OS reverse DNS with a 600ms timeout guard so unresponsive DNS servers never stall Stage 2
    reverse_dns_with_timeout(ip, Duration::from_millis(600)).unwrap_or_default()
}

fn reverse_dns_with_timeout(ip: Ipv4Addr, timeout: Duration) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(reverse_dns(ip));
    });
    rx.recv_timeout(timeout).ok().flatten()
}

fn query_netbios_name(ip: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(200))).ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(200))).ok()?;

    const QUERY: [u8; 50] = [
        0xA1, 0xB2, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, b'C', b'K',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        0x00, 0x00, 0x21, 0x00, 0x01,
    ];

    sock.send_to(&QUERY, SocketAddrV4::new(ip, 137)).ok()?;
    let mut buf = [0u8; 512];
    let n = sock.recv(&mut buf).ok()?;
    if n < 57 || buf[0] != 0xA1 || buf[1] != 0xB2 {
        return None;
    }
    let num_names = buf[56] as usize;
    let mut offset = 57;
    for _ in 0..num_names {
        if offset + 18 > n {
            break;
        }
        let name_bytes = &buf[offset..offset + 15];
        let suffix = buf[offset + 15];
        let flags = u16::from_be_bytes([buf[offset + 16], buf[offset + 17]]);
        let is_group = (flags & 0x8000) != 0;
        if (suffix == 0x00 || suffix == 0x20) && !is_group {
            let name = String::from_utf8_lossy(name_bytes).trim().to_string();
            if !name.is_empty() {
                return Some(name);
            }
        }
        offset += 18;
    }
    None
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

fn query_mdns_ptr(ip: Ipv4Addr) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(Duration::from_millis(220))).ok()?;
    sock.set_write_timeout(Some(Duration::from_millis(220))).ok()?;

    let query = build_mdns_ptr_query(ip);
    sock.send_to(&query, SocketAddrV4::new(ip, 5353)).ok()?;
    let mut buf = [0u8; 512];
    let n = sock.recv(&mut buf).ok()?;
    parse_dns_ptr_response(&buf[..n])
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
}

impl IcmpHandle {
    #[cfg(windows)]
    fn new() -> Self {
        use windows_sys::Win32::NetworkManagement::IpHelper::IcmpCreateFile;
        let handle = unsafe { IcmpCreateFile() };
        Self { handle }
    }

    #[cfg(not(windows))]
    fn new() -> Self {
        Self {}
    }

    #[cfg(windows)]
    fn ping(&self, ip: Ipv4Addr, timeout_ms: u32) -> Option<(u32, u8)> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::NetworkManagement::IpHelper::{IcmpSendEcho, IP_SUCCESS};

        if self.handle == INVALID_HANDLE_VALUE || self.handle.is_null() {
            return None;
        }

        #[cfg(target_pointer_width = "64")]
        type ReplyStruct = windows_sys::Win32::NetworkManagement::IpHelper::ICMP_ECHO_REPLY32;
        #[cfg(target_pointer_width = "32")]
        type ReplyStruct = windows_sys::Win32::NetworkManagement::IpHelper::ICMP_ECHO_REPLY;

        let payload = b"LanPulsePingData";
        let reply_size = std::mem::size_of::<ReplyStruct>() + payload.len() + 32;
        let mut reply_buf = vec![0u8; reply_size];
        let dest_ip = u32::from_ne_bytes(ip.octets());

        unsafe {
            let count = IcmpSendEcho(
                self.handle,
                dest_ip,
                payload.as_ptr() as *const _,
                payload.len() as u16,
                std::ptr::null(),
                reply_buf.as_mut_ptr() as *mut _,
                reply_size as u32,
                timeout_ms,
            );
            if count > 0 {
                let reply = std::ptr::read_unaligned(reply_buf.as_ptr() as *const ReplyStruct);
                if reply.Status == IP_SUCCESS {
                    return Some((reply.RoundTripTime, reply.Options.Ttl));
                }
            }
        }
        None
    }

    #[cfg(not(windows))]
    fn ping(&self, _ip: Ipv4Addr, _timeout_ms: u32) -> Option<(u32, u8)> {
        None
    }
}

#[cfg(windows)]
impl Drop for IcmpHandle {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::NetworkManagement::IpHelper::IcmpCloseHandle;
        if self.handle != INVALID_HANDLE_VALUE && !self.handle.is_null() {
            unsafe {
                IcmpCloseHandle(self.handle);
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
}
