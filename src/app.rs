use crate::actions::{self, BaselineSnapshot};
use crate::config::AppConfig;
use crate::network::{
    hash_targets, list_adapters, network_profile_key, parse_targets, prefix_to_mask,
    read_neighbor_cache, NetworkAdapter,
};
use crate::oui::format_mac;
use crate::scanner::{
    parse_ports, HostEntry, HostStatus, ScanConfig, ScanEngine, ScanEvent, ScanProfile,
};
use crate::ui::detail::render_detail_drawer;
use crate::ui::menu::RowAction;
use crate::ui::table::render_host_table;
use crate::ui::theme::{apply_modern_style, install_cjk_fonts, sync_windows_titlebar, ThemePalette};
use crate::ui::toolbar::render_top_bar;
use eframe::egui::{self, CursorIcon, Key, RichText, Stroke};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    Status,
    Ip,
    Rtt,
    Os,
    Hostname,
    Mac,
    Vendor,
    Ports,
}

#[derive(Clone, Copy, Default)]
pub struct KpiStats {
    pub online: usize,
    pub new_count: usize,
    pub offline: usize,
    pub mac_changed: usize,
    pub hygiene_alerts: usize,
}

pub struct LanPulseApp {
    pub config: AppConfig,
    pub adapters: Vec<NetworkAdapter>,
    pub selected_adapter: usize,
    pub target_input: String,
    pub profile: ScanProfile,
    pub show_settings: bool,

    // Reusable worker pool & event channel
    engine: ScanEngine,
    tx: Sender<ScanEvent>,
    rx: Receiver<ScanEvent>,

    // Scan state
    pub scan_id: u64,
    pub is_scanning: bool,
    cancel_flag: Arc<AtomicBool>,
    pub progress_done: usize,
    pub progress_total: usize,
    pub enrich_done: usize,
    pub enrich_total: usize,
    pub active_workers: usize,
    pub last_elapsed_ms: Option<u128>,
    pub scan_started_at: Option<Instant>,
    pub proxy_intercepted_ports: Vec<u16>,
    pub diagnostic_warnings: Vec<String>,
    excluded_self_count: usize,

    // Watch Mode (periodic auto-rescan)
    pub watch_mode: bool,
    pub next_watch_at: Option<Instant>,

    // Scoped Diff baseline (auto-persisted by (Gateway MAC, CIDR) OR manually loaded JSON)
    last_scan_scope_hash: u64,
    current_network_key: String,
    has_previous_scan: bool,
    pub loaded_baseline_name: Option<String>,
    previous_online_ips: HashSet<Ipv4Addr>,
    previous_hosts: HashMap<Ipv4Addr, HostEntry>,

    // Current results, RTT history & cached sorted/filtered view
    pub hosts: HashMap<Ipv4Addr, HostEntry>,
    pub selected_host: Option<Ipv4Addr>,
    rtt_history_map: HashMap<Ipv4Addr, Vec<u32>>,
    pub cached_visible_ips: Vec<Ipv4Addr>,
    view_dirty: bool,
    force_view_refresh: bool,
    last_view_refresh: Instant,

    // Filters & sorting
    pub search_query: String,
    pub only_new: bool,
    pub only_with_ports: bool,
    pub show_offline: bool,
    pub sort_col: SortColumn,
    pub sort_asc: bool,

    // Tracks whether native Windows title bar matches current theme
    titlebar_synced_dark: Option<bool>,

    // Inline copy feedback & Toast notification
    copied_flash: Option<(String, Instant)>,
    toast: Option<(String, bool, Instant)>,
}

impl LanPulseApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let config = AppConfig::load();
        let profile = config.profile;
        install_cjk_fonts(&cc.egui_ctx);
        apply_modern_style(&cc.egui_ctx, config.dark_mode);

        let adapters = list_adapters();
        let default_target = adapters
            .first()
            .map(|a| a.cidr())
            .unwrap_or_else(|| "192.168.1.0/24".to_string());
        let (tx, rx) = mpsc::channel();

        Self {
            config,
            adapters,
            selected_adapter: 0,
            target_input: default_target,
            profile,
            show_settings: false,
            engine: ScanEngine::new(),
            tx,
            rx,
            scan_id: 0,
            is_scanning: false,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            progress_done: 0,
            progress_total: 0,
            enrich_done: 0,
            enrich_total: 0,
            active_workers: 0,
            last_elapsed_ms: None,
            scan_started_at: None,
            proxy_intercepted_ports: Vec::new(),
            diagnostic_warnings: Vec::new(),
            excluded_self_count: 0,
            watch_mode: false,
            next_watch_at: None,
            last_scan_scope_hash: 0,
            current_network_key: String::new(),
            has_previous_scan: false,
            loaded_baseline_name: None,
            previous_online_ips: HashSet::new(),
            previous_hosts: HashMap::new(),
            hosts: HashMap::new(),
            selected_host: None,
            rtt_history_map: HashMap::new(),
            cached_visible_ips: Vec::new(),
            view_dirty: false,
            force_view_refresh: false,
            last_view_refresh: Instant::now(),
            search_query: String::new(),
            only_new: false,
            only_with_ports: false,
            show_offline: true,
            sort_col: SortColumn::Ip,
            sort_asc: true,
            titlebar_synced_dark: None,
            copied_flash: None,
            toast: None,
        }
    }

    pub fn set_toast(&mut self, msg: impl Into<String>, is_err: bool) {
        self.toast = Some((msg.into(), is_err, Instant::now()));
    }

    pub fn mark_view_dirty(&mut self) {
        self.view_dirty = true;
        self.force_view_refresh = true;
    }

    fn resolve_current_network_key(&self) -> String {
        let gw_ip = self
            .adapters
            .get(self.selected_adapter)
            .and_then(|a| a.gateways.first().copied());
        let gw_mac = gw_ip.and_then(|ip| {
            self.hosts
                .get(&ip)
                .filter(|h| !h.mac.is_empty())
                .map(|h| h.mac.clone())
                .or_else(|| {
                    let cache = read_neighbor_cache();
                    cache.ipv4_mac.get(&ip).map(|m| format_mac(*m))
                })
        });
        network_profile_key(gw_mac.as_deref(), &self.target_input)
    }

    pub fn save_baseline_snapshot(&mut self) {
        let online_hosts: Vec<HostEntry> = self
            .hosts
            .values()
            .filter(|h| h.status != HostStatus::Offline)
            .cloned()
            .collect();
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let net_key = if self.current_network_key.is_empty() {
            self.resolve_current_network_key()
        } else {
            self.current_network_key.clone()
        };
        let snap = BaselineSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            saved_at_unix: ts,
            scope: self.target_input.clone(),
            network_key: net_key,
            hosts: online_hosts,
        };
        let default_name = format!("LanPulse_baseline_{}.json", ts);
        match serde_json::to_string_pretty(&snap)
            .map_err(|e| e.to_string())
            .and_then(|s| actions::export_file_named(&default_name, "json", &s))
        {
            Ok(Some(p)) => self.set_toast(format!("基线快照已保存: {}", p.display()), false),
            Ok(None) => {}
            Err(e) => self.set_toast(e, true),
        }
    }

    pub fn load_baseline_snapshot(&mut self) {
        match actions::load_baseline_dialog() {
            Ok(Some((path, snap))) => {
                self.previous_online_ips.clear();
                self.previous_hosts.clear();
                for h in snap.hosts {
                    self.previous_online_ips.insert(h.ip);
                    self.previous_hosts.insert(h.ip, h);
                }
                self.has_previous_scan = true;
                self.loaded_baseline_name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .or_else(|| Some("已加载".into()));
                if !snap.scope.trim().is_empty() {
                    self.target_input = snap.scope;
                }
                self.set_toast(
                    format!(
                        "已加载基线（{} 台设备），下次扫描将按此基线对比新增/离线/MAC与端口变更",
                        self.previous_hosts.len()
                    ),
                    false,
                );
            }
            Ok(None) => {}
            Err(e) => self.set_toast(e, true),
        }
    }

    pub fn export_html_report(&mut self) {
        let list: Vec<&HostEntry> = self
            .cached_visible_ips
            .iter()
            .filter_map(|ip| self.hosts.get(ip))
            .collect();
        let elapsed_secs = self.last_elapsed_ms.unwrap_or(0) as f64 / 1000.0;
        let html = actions::hosts_to_html_diff_report(
            &list,
            &self.target_input,
            self.profile.label(),
            elapsed_secs,
            self.loaded_baseline_name.as_deref(),
        );
        match actions::export_file("html", &html) {
            Ok(Some(p)) => self.set_toast(format!("已导出 HTML 审计报告: {}", p.display()), false),
            Ok(None) => {}
            Err(e) => self.set_toast(e, true),
        }
    }

    fn build_scan_config(&self, scan_id: u64, targets: Vec<Ipv4Addr>) -> ScanConfig {
        let params = self.profile.params();
        let is_custom = self.profile == ScanProfile::Custom;

        let ports = if is_custom {
            parse_ports(&self.config.custom_ports)
        } else {
            params.ports.clone()
        };

        let adapter = self.adapters.get(self.selected_adapter);
        let gateways: HashSet<Ipv4Addr> = self
            .adapters
            .iter()
            .flat_map(|a| a.gateways.iter().copied())
            .collect();

        let concurrency = if is_custom {
            self.config.concurrency
        } else {
            params.concurrency
        };
        let max_pps = if is_custom {
            self.config.max_pps
        } else {
            params.max_pps
        };
        let ping_timeout_ms = if is_custom {
            self.config.ping_timeout_ms
        } else {
            params.icmp_timeout_ms
        };
        let tcp_timeout_ms = if is_custom {
            self.config.tcp_timeout_ms
        } else {
            params.tcp_timeout_ms as u64
        };
        let enable_multicast = if is_custom {
            self.config.enable_multicast_discovery
        } else {
            params.enable_multicast_async && self.config.enable_multicast_discovery
        };
        let resolve_hostname = if is_custom {
            self.config.resolve_hostname
        } else {
            params.enable_rdns && self.config.resolve_hostname
        };
        let enable_tls_smb_probe = if is_custom {
            self.config.enable_tls_smb_probe
        } else {
            params.enable_tls_smb && self.config.enable_tls_smb_probe
        };
        let arp_fallback_icmp = if is_custom {
            self.config.arp_fallback_icmp
        } else {
            params.use_tcp_ping_fallback
        };

        ScanConfig {
            scan_id,
            profile: self.profile,
            targets,
            local_ip: adapter.map(|a| a.ip),
            local_prefix: adapter.map(|a| a.prefix_len).unwrap_or(24),
            gateways,
            is_virtual_adapter: adapter.map(|a| a.is_virtual).unwrap_or(false),
            is_wifi_adapter: adapter.map(|a| a.is_wifi).unwrap_or(false),
            auto_wifi_throttle: self.config.auto_wifi_throttle,
            adaptive_rtt: self.config.adaptive_rtt,
            arp_fallback_threads: params.arp_fallback_threads,
            max_pps,
            skip_icmp_if_arp_alive: params.skip_icmp_if_arp_alive,
            icmp_retries: params.icmp_retries,
            arp_fallback_icmp,
            enable_multicast_discovery: enable_multicast,
            fetch_upnp_xml: params.fetch_upnp_xml,
            enable_netbios_mdns_unicast: params.enable_netbios_mdns_unicast && resolve_hostname,
            enable_banners: params.enable_banners,
            enable_tls_smb_probe,
            enable_proxy_check: self.config.enable_proxy_check,
            snmp_community: if params.enable_snmp || is_custom {
                self.config.snmp_community.clone()
            } else {
                String::new()
            },
            ports,
            concurrency,
            ping_timeout_ms,
            tcp_timeout_ms,
            tcp_timeout_min_ms: params.tcp_timeout_min_ms as u64,
            tcp_timeout_max_ms: params.tcp_timeout_max_ms as u64,
            banner_timeout_ms: params.banner_timeout_ms as u64,
            rdns_timeout_ms: params.rdns_timeout_ms as u64,
            resolve_hostname,
            detect_os: self.config.detect_os,
        }
    }

    pub fn stop_scan_immediately(&mut self) {
        if !self.is_scanning {
            return;
        }
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.engine.cancel_current();
        self.scan_id = self.scan_id.wrapping_add(1);
        self.is_scanning = false;
        self.active_workers = 0;
        for h in self.hosts.values_mut() {
            h.enriching = false;
        }
        if let Some(t) = self.scan_started_at {
            self.last_elapsed_ms = Some(t.elapsed().as_millis());
        }
        self.force_view_refresh = true;
        self.view_dirty = true;
        self.set_toast(
            format!("已立即停止扫描（保留已发现的 {} 台设备）", self.hosts.len()),
            false,
        );
    }

    pub fn trigger_scan(&mut self, ctx: &egui::Context) {
        if self.is_scanning {
            self.stop_scan_immediately();
            return;
        }

        let mut targets = match parse_targets(&self.target_input) {
            Ok(t) => t,
            Err(e) => {
                self.set_toast(e, true);
                return;
            }
        };

        self.excluded_self_count = 0;
        if self.config.exclude_self {
            let local_ips: HashSet<Ipv4Addr> = self.adapters.iter().map(|a| a.ip).collect();
            let before = targets.len();
            targets.retain(|ip| !local_ips.contains(ip));
            self.excluded_self_count = before.saturating_sub(targets.len());
            if targets.is_empty() {
                self.set_toast(
                    "目标仅包含本机 IP，已全部排除（可在设置中关闭“排除本机”）",
                    true,
                );
                return;
            }
        }

        let scope_hash = hash_targets(&targets);
        let net_key = self.resolve_current_network_key();
        self.current_network_key = net_key.clone();

        if self.loaded_baseline_name.is_none() {
            if scope_hash == self.last_scan_scope_hash && !self.hosts.is_empty() {
                self.has_previous_scan = true;
                self.previous_online_ips.clear();
                self.previous_hosts.clear();
                for (ip, entry) in &self.hosts {
                    if entry.status != HostStatus::Offline {
                        self.previous_online_ips.insert(*ip);
                        self.previous_hosts.insert(*ip, entry.clone());
                    }
                }
            } else {
                self.last_scan_scope_hash = scope_hash;
                self.previous_online_ips.clear();
                self.previous_hosts.clear();
                // Try loading persisted auto-baseline for this (Gateway MAC, CIDR) network
                if let Some(snap) = actions::load_auto_baseline(&net_key) {
                    for h in snap.hosts {
                        self.previous_online_ips.insert(h.ip);
                        self.previous_hosts.insert(h.ip, h);
                    }
                    self.has_previous_scan = !self.previous_hosts.is_empty();
                } else {
                    self.has_previous_scan = false;
                }
            }
        } else {
            self.last_scan_scope_hash = scope_hash;
        }

        self.scan_id = self.scan_id.wrapping_add(1);
        let current_scan_id = self.scan_id;

        self.hosts.clear();
        self.cached_visible_ips.clear();
        self.proxy_intercepted_ports.clear();
        self.diagnostic_warnings.clear();
        self.view_dirty = true;
        self.force_view_refresh = true;
        self.progress_done = 0;
        self.progress_total = targets.len();
        self.enrich_done = 0;
        self.enrich_total = 0;
        self.last_elapsed_ms = None;
        self.scan_started_at = Some(Instant::now());
        self.is_scanning = true;
        self.cancel_flag = Arc::new(AtomicBool::new(false));

        let config = self.build_scan_config(current_scan_id, targets);
        self.active_workers = config.concurrency.min(self.progress_total);
        let eff_concurrency = config.concurrency;

        self.engine.start_scan(
            config,
            self.tx.clone(),
            Arc::clone(&self.cancel_flag),
            Some(ctx.clone()),
        );

        let excl_msg = if self.excluded_self_count > 0 {
            " · 已排除本机"
        } else {
            ""
        };
        self.set_toast(
            format!(
                "[{}] 开始扫描 {} 个目标（并发 {}{}）",
                self.profile.label(),
                self.progress_total,
                eff_concurrency,
                excl_msg
            ),
            false,
        );
    }

    fn trigger_single_rescan(&mut self, ip: Ipv4Addr, deep_scan: bool, ctx: &egui::Context) {
        if let Some(h) = self.hosts.get_mut(&ip) {
            h.enriching = true;
        }
        let config = self.build_scan_config(self.scan_id, vec![ip]);
        self.engine.rescan_single_host(
            ip,
            config,
            deep_scan,
            self.tx.clone(),
            Some(ctx.clone()),
        );
        if deep_scan {
            self.set_toast(format!("正在对 {} 执行 Top 100 深度端口扫描...", ip), false);
        } else {
            self.set_toast(format!("正在重新探测 {} ...", ip), false);
        }
    }

    fn trigger_wol(&mut self, ip: Ipv4Addr, mac: &str) {
        let bcast = self.adapters.get(self.selected_adapter).map(|a| {
            let mask = prefix_to_mask(a.prefix_len);
            Ipv4Addr::from((u32::from(a.ip) & mask) | !mask)
        });
        match actions::send_wol(mac, bcast) {
            Ok(()) => self.set_toast(format!("已发送 WoL 唤醒包至 {} ({})", mac, ip), false),
            Err(e) => self.set_toast(e, true),
        }
    }

    fn apply_diff_and_history(&mut self, entry: &mut HostEntry) {
        if let Some(ms) = entry.rtt_ms {
            let hist = self.rtt_history_map.entry(entry.ip).or_default();
            if hist.last().copied() != Some(ms) || hist.is_empty() {
                hist.push(ms);
                if hist.len() > 24 {
                    hist.remove(0);
                }
            }
            entry.rtt_history = hist.clone();
        } else if let Some(hist) = self.rtt_history_map.get(&entry.ip) {
            entry.rtt_history = hist.clone();
        }

        if self.has_previous_scan {
            if let Some(prev) = self.previous_hosts.get(&entry.ip) {
                if !prev.mac.is_empty() && !entry.mac.is_empty() && prev.mac != entry.mac {
                    entry.mac_changed_from = Some(prev.mac.clone());
                }
                if !entry.enriching {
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
                }
            } else {
                entry.status = HostStatus::New;
            }
        }
    }

    fn poll_events(&mut self) {
        let mut finished: Option<(u128, bool)> = None;
        let active_id = self.scan_id;

        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                ScanEvent::ProxyWarning {
                    scan_id,
                    intercepted_ports,
                } if scan_id == active_id => {
                    self.proxy_intercepted_ports = intercepted_ports.clone();
                    self.set_toast(
                        format!(
                            "检测到透明代理/安全软件拦截端口 {:?}，已自动排除误报",
                            intercepted_ports
                        ),
                        true,
                    );
                }
                ScanEvent::DiagnosticWarning { scan_id, message } if scan_id == active_id => {
                    if !self.diagnostic_warnings.contains(&message) {
                        self.diagnostic_warnings.push(message.clone());
                    }
                    self.set_toast(message, true);
                }
                ScanEvent::HostFound { scan_id, mut entry } if scan_id == active_id => {
                    entry.note = self.config.get_note(&entry.mac, entry.ip);
                    self.apply_diff_and_history(&mut entry);
                    entry.rebuild_search_blob();
                    self.hosts.insert(entry.ip, entry);
                    self.view_dirty = true;
                }
                ScanEvent::HostUpdated { scan_id, mut entry } if scan_id == active_id => {
                    if let Some(existing) = self.hosts.get(&entry.ip) {
                        entry.status = existing.status;
                        entry.note = existing.note.clone();
                    } else {
                        entry.note = self.config.get_note(&entry.mac, entry.ip);
                    }
                    self.apply_diff_and_history(&mut entry);
                    entry.rebuild_search_blob();
                    self.hosts.insert(entry.ip, entry);
                    self.view_dirty = true;
                }
                ScanEvent::MulticastEnriched { scan_id, hit } if scan_id == active_id => {
                    if let Some(entry) = self.hosts.get_mut(&hit.ip) {
                        let mut changed = false;
                        if entry.hostname.is_empty() {
                            if let Some(name) = hit.hostname {
                                entry.hostname = name;
                                changed = true;
                            }
                        }
                        if entry.upnp_info.is_empty() {
                            if let Some(upnp) = hit.upnp_info {
                                entry.upnp_info = upnp;
                                changed = true;
                            }
                        }
                        for s in hit.services {
                            if !entry.services.contains(&s) {
                                entry.services.push(s);
                                changed = true;
                            }
                        }
                        if changed {
                            entry.rebuild_search_blob();
                            self.view_dirty = true;
                        }
                    }
                }
                ScanEvent::PostHarvestUpdate {
                    scan_id,
                    mac_backfills,
                    arp_conflicts,
                    proxy_arp_ips,
                } if scan_id == active_id => {
                    let mut changed = false;
                    for (ip, mac, vendor, ipv6s) in mac_backfills {
                        if let Some(entry) = self.hosts.get_mut(&ip) {
                            if entry.mac.is_empty() {
                                entry.mac = mac;
                                entry.note = self.config.get_note(&entry.mac, ip);
                                changed = true;
                            }
                            if entry.vendor.is_empty() && !vendor.is_empty() {
                                entry.vendor = vendor;
                                changed = true;
                            }
                            for v6 in ipv6s {
                                if !entry.ipv6_addrs.contains(&v6) {
                                    entry.ipv6_addrs.push(v6);
                                    changed = true;
                                }
                            }
                            if changed {
                                entry.rebuild_search_blob();
                            }
                        }
                    }
                    for ip in arp_conflicts {
                        if let Some(entry) = self.hosts.get_mut(&ip) {
                            entry.push_hygiene_flag("ARP 冲突 (同 IP 多 MAC)");
                            entry.rebuild_search_blob();
                            changed = true;
                        }
                    }
                    for ip in proxy_arp_ips {
                        if let Some(entry) = self.hosts.get_mut(&ip) {
                            entry.push_hygiene_flag("疑似 Proxy-ARP / 虚拟映射");
                            entry.rebuild_search_blob();
                            changed = true;
                        }
                    }
                    if changed {
                        self.view_dirty = true;
                    }
                }
                ScanEvent::Progress {
                    scan_id,
                    done,
                    total,
                    enrich_done,
                    enrich_total,
                    active_workers,
                } if scan_id == active_id => {
                    self.progress_done = done;
                    self.progress_total = total;
                    self.enrich_done = enrich_done;
                    self.enrich_total = enrich_total;
                    self.active_workers = active_workers;
                }
                ScanEvent::Finished {
                    scan_id,
                    elapsed_ms,
                    cancelled,
                } if scan_id == active_id => {
                    finished = Some((elapsed_ms, cancelled));
                }
                ScanEvent::SingleHostRescanned {
                    ip,
                    entry,
                    deep_scan,
                } => {
                    match entry {
                        Some(mut e) => {
                            e.note = self.config.get_note(&e.mac, e.ip);
                            e.status = HostStatus::Online;
                            self.apply_diff_and_history(&mut e);
                            e.rebuild_search_blob();
                            let port_cnt = e.open_ports.len();
                            self.hosts.insert(ip, e);
                            if deep_scan {
                                self.set_toast(
                                    format!(
                                        "{} Top100 深度扫描完成：发现 {} 个开放端口",
                                        ip, port_cnt
                                    ),
                                    false,
                                );
                            } else {
                                self.set_toast(format!("{} 重新探测完成：在线", ip), false);
                            }
                        }
                        None => {
                            if let Some(existing) = self.hosts.get_mut(&ip) {
                                existing.status = HostStatus::Offline;
                                existing.rtt_ms = None;
                                existing.enriching = false;
                            }
                            self.set_toast(format!("{} 无响应（已标记为离线）", ip), true);
                        }
                    }
                    self.view_dirty = true;
                    self.force_view_refresh = true;
                }
                _ => {}
            }
        }

        if let Some((elapsed_ms, cancelled)) = finished {
            self.is_scanning = false;
            self.active_workers = 0;
            self.last_elapsed_ms = Some(elapsed_ms);
            self.force_view_refresh = true;
            self.view_dirty = true;

            if !cancelled && self.has_previous_scan {
                for (ip, prev) in &self.previous_hosts {
                    if !self.hosts.contains_key(ip) {
                        let mut offline = prev.clone();
                        offline.status = HostStatus::Offline;
                        offline.rtt_ms = None;
                        offline.enriching = false;
                        offline.note = self.config.get_note(&offline.mac, *ip);
                        offline.rebuild_search_blob();
                        self.hosts.insert(*ip, offline);
                    }
                }
            }

            // Persist auto-baseline scoped by (Gateway MAC, Target Scope) when no manual baseline is locked
            if !cancelled && self.loaded_baseline_name.is_none() && !self.hosts.is_empty() {
                let net_key = self.resolve_current_network_key();
                let ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let online_hosts: Vec<HostEntry> = self
                    .hosts
                    .values()
                    .filter(|h| h.status != HostStatus::Offline)
                    .cloned()
                    .collect();
                if !online_hosts.is_empty() {
                    let snap = BaselineSnapshot {
                        version: env!("CARGO_PKG_VERSION").to_string(),
                        saved_at_unix: ts,
                        scope: self.target_input.clone(),
                        network_key: net_key.clone(),
                        hosts: online_hosts,
                    };
                    actions::save_auto_baseline(&net_key, &snap);
                }
            }

            if self.watch_mode {
                self.next_watch_at =
                    Some(Instant::now() + Duration::from_secs(self.config.watch_interval_secs));
            }

            if !cancelled {
                let stats = self.compute_kpi_stats();
                if self.watch_mode
                    && self.config.watch_sound_alert
                    && (stats.new_count > 0 || stats.mac_changed > 0)
                {
                    actions::play_alert_beep();
                }
                self.set_toast(
                    format!(
                        "扫描完成：发现 {} 台在线（新增 {}，MAC变更 {}，安全提示 {}），耗时 {:.2}s",
                        stats.online,
                        stats.new_count,
                        stats.mac_changed,
                        stats.hygiene_alerts,
                        elapsed_ms as f64 / 1000.0
                    ),
                    stats.mac_changed > 0,
                );
            }
        }
    }

    fn compute_kpi_stats(&self) -> KpiStats {
        let mut s = KpiStats::default();
        for h in self.hosts.values() {
            match h.status {
                HostStatus::Online => s.online += 1,
                HostStatus::New => {
                    s.online += 1;
                    s.new_count += 1;
                }
                HostStatus::Offline => s.offline += 1,
            }
            if h.mac_changed_from.is_some() {
                s.mac_changed += 1;
            }
            if !h.hygiene_flags.is_empty() {
                s.hygiene_alerts += 1;
            }
        }
        s
    }

    fn refresh_visible_cache_if_needed(&mut self) {
        if !self.view_dirty {
            return;
        }
        // Throttle O(N log N) sorting to ~120ms during active scans to prevent UI frame drops.
        if self.is_scanning
            && !self.force_view_refresh
            && self.last_view_refresh.elapsed() < Duration::from_millis(120)
        {
            return;
        }

        let q = self.search_query.trim().to_lowercase();
        let mut list: Vec<&HostEntry> = self
            .hosts
            .values()
            .filter(|h| {
                if !self.show_offline && h.status == HostStatus::Offline {
                    return false;
                }
                if self.only_new && h.status != HostStatus::New {
                    return false;
                }
                if self.only_with_ports && h.open_ports.is_empty() {
                    return false;
                }
                if !q.is_empty() && !h.search_blob.contains(&q) {
                    return false;
                }
                true
            })
            .collect();

        list.sort_by(|a, b| {
            let ord = match self.sort_col {
                SortColumn::Status => status_rank(a.status).cmp(&status_rank(b.status)),
                SortColumn::Ip => u32::from(a.ip).cmp(&u32::from(b.ip)),
                SortColumn::Rtt => a
                    .rtt_ms
                    .unwrap_or(u32::MAX)
                    .cmp(&b.rtt_ms.unwrap_or(u32::MAX)),
                SortColumn::Os => a.os_name.cmp(&b.os_name),
                SortColumn::Hostname => a.hostname.cmp(&b.hostname),
                SortColumn::Mac => a.mac.cmp(&b.mac),
                SortColumn::Vendor => a.vendor.cmp(&b.vendor),
                SortColumn::Ports => a.open_ports.len().cmp(&b.open_ports.len()),
            };
            let ord = if ord == std::cmp::Ordering::Equal {
                u32::from(a.ip).cmp(&u32::from(b.ip))
            } else {
                ord
            };
            if self.sort_asc {
                ord
            } else {
                ord.reverse()
            }
        });

        self.cached_visible_ips = list.into_iter().map(|h| h.ip).collect();
        self.view_dirty = false;
        self.force_view_refresh = false;
        self.last_view_refresh = Instant::now();
    }

    pub fn sort_header(
        &mut self,
        ui: &mut egui::Ui,
        label: &str,
        col: SortColumn,
        palette: ThemePalette,
    ) {
        let arrow = if self.sort_col == col {
            if self.sort_asc {
                " ▲"
            } else {
                " ▼"
            }
        } else {
            ""
        };
        let color = if self.sort_col == col {
            palette.accent
        } else {
            palette.text_secondary
        };
        let text = RichText::new(format!("{}{}", label, arrow))
            .size(13.0)
            .strong()
            .color(color);
        let resp = ui.add(egui::Button::new(text).frame(false));
        if resp.hovered() {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        if resp.clicked() {
            if self.sort_col == col {
                self.sort_asc = !self.sort_asc;
            } else {
                self.sort_col = col;
                self.sort_asc = true;
            }
            self.mark_view_dirty();
        }
    }

    pub fn is_copied_flash(&self, key: &str) -> bool {
        if let Some((k, at)) = &self.copied_flash {
            k == key && at.elapsed() < Duration::from_millis(1400)
        } else {
            false
        }
    }
}

fn status_rank(s: HostStatus) -> u8 {
    match s {
        HostStatus::New => 0,
        HostStatus::Online => 1,
        HostStatus::Offline => 2,
    }
}

impl eframe::App for LanPulseApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        self.refresh_visible_cache_if_needed();

        // Watch Mode scheduler
        if self.watch_mode && !self.is_scanning {
            if let Some(next_at) = self.next_watch_at {
                let now = Instant::now();
                if now >= next_at {
                    self.next_watch_at =
                        Some(now + Duration::from_secs(self.config.watch_interval_secs));
                    self.trigger_scan(ctx);
                } else {
                    ctx.request_repaint_after(Duration::from_secs(1));
                }
            }
        }

        if self.titlebar_synced_dark != Some(self.config.dark_mode) {
            sync_windows_titlebar(self.config.dark_mode);
            self.titlebar_synced_dark = Some(self.config.dark_mode);
        }

        let palette = if self.config.dark_mode {
            ThemePalette::dark()
        } else {
            ThemePalette::light()
        };

        if ctx.input(|i| i.key_pressed(Key::F5)) {
            self.trigger_scan(ctx);
        }
        if self.is_scanning && ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.stop_scan_immediately();
        }

        if let Some((_, _, at)) = &self.toast {
            let ttl = Duration::from_secs(4);
            let elapsed = at.elapsed();
            if elapsed >= ttl {
                self.toast = None;
            } else {
                ctx.request_repaint_after(ttl - elapsed);
            }
        }
        if let Some((_, at)) = &self.copied_flash {
            let ttl = Duration::from_millis(1400);
            let elapsed = at.elapsed();
            if elapsed < ttl {
                ctx.request_repaint_after(ttl - elapsed);
            } else {
                self.copied_flash = None;
            }
        }

        // Single-pass KPI computation (replaces 4 separate full HashMap traversals per frame)
        let kpi = self.compute_kpi_stats();
        render_top_bar(self, ctx, palette, kpi);

        egui::TopBottomPanel::bottom("bottom_panel")
            .frame(
                egui::Frame::none()
                    .fill(palette.card_bg)
                    .stroke(Stroke::new(1.0_f32, palette.border))
                    .inner_margin(egui::Margin::symmetric(18.0, 7.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some((msg, is_err, _)) = &self.toast {
                        let color = if *is_err {
                            palette.accent_red
                        } else {
                            palette.accent_green
                        };
                        ui.label(
                            RichText::new(format!("● {}", msg))
                                .color(color)
                                .size(13.0)
                                .strong(),
                        );
                    } else {
                        ui.label(
                            RichText::new(
                                "点击状态/OS/主机名打开右侧详情 · 左键 IP/MAC 直接复制 · 右键菜单支持 Top100 深度扫 / WoL · 自动按网关隔离历史基线",
                            )
                            .color(palette.text_secondary)
                            .size(12.5),
                        );
                    }
                });
            });

        // Right-hand Detail Drawer (rendered before CentralPanel)
        let (drawer_toast, drawer_action) = render_detail_drawer(self, ctx, palette);

        let (toast_to_set, new_copy_flash, table_action, note_saved) =
            render_host_table(self, ctx, palette);

        if let Some(k) = new_copy_flash {
            self.copied_flash = Some((k, Instant::now()));
        }
        if let Some((msg, is_err)) = drawer_toast.or(toast_to_set) {
            self.set_toast(msg, is_err);
        }
        if note_saved {
            self.config.save();
        }
        if let Some(action) = drawer_action.or(table_action) {
            match action {
                RowAction::InspectHost(ip) => {
                    if self.selected_host == Some(ip) {
                        self.selected_host = None;
                    } else {
                        self.selected_host = Some(ip);
                    }
                }
                RowAction::RescanHost(ip) => self.trigger_single_rescan(ip, false, ctx),
                RowAction::DeepScanHost(ip) => {
                    self.selected_host = Some(ip);
                    self.trigger_single_rescan(ip, true, ctx);
                }
                RowAction::WakeOnLan { ip, mac } => self.trigger_wol(ip, &mac),
            }
        }
    }
}
