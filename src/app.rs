use crate::actions::{self, BaselineSnapshot};
use crate::config::AppConfig;
use crate::network::{hash_targets, list_adapters, parse_targets, prefix_to_mask, NetworkAdapter};
use crate::scanner::{
    parse_ports, HostEntry, HostStatus, ScanConfig, ScanEngine, ScanEvent, ScanPreset,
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

pub struct LanPulseApp {
    pub config: AppConfig,
    pub adapters: Vec<NetworkAdapter>,
    pub selected_adapter: usize,
    pub target_input: String,
    pub preset: ScanPreset,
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
    pub active_workers: usize,
    pub last_elapsed_ms: Option<u128>,
    pub scan_started_at: Option<Instant>,
    pub proxy_intercepted_ports: Vec<u16>,
    excluded_self_count: usize,

    // Watch Mode (periodic auto-rescan)
    pub watch_mode: bool,
    pub next_watch_at: Option<Instant>,

    // Scoped Diff baseline (auto-updated per scan OR explicitly loaded from JSON snapshot)
    last_scan_scope_hash: u64,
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
            preset: ScanPreset::CommonServices,
            show_settings: false,
            engine: ScanEngine::new(),
            tx,
            rx,
            scan_id: 0,
            is_scanning: false,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            progress_done: 0,
            progress_total: 0,
            active_workers: 0,
            last_elapsed_ms: None,
            scan_started_at: None,
            proxy_intercepted_ports: Vec::new(),
            excluded_self_count: 0,
            watch_mode: false,
            next_watch_at: None,
            last_scan_scope_hash: 0,
            has_previous_scan: false,
            loaded_baseline_name: None,
            previous_online_ips: HashSet::new(),
            previous_hosts: HashMap::new(),
            hosts: HashMap::new(),
            selected_host: None,
            rtt_history_map: HashMap::new(),
            cached_visible_ips: Vec::new(),
            view_dirty: false,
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
        let snap = BaselineSnapshot {
            version: env!("CARGO_PKG_VERSION").to_string(),
            saved_at_unix: ts,
            scope: self.target_input.clone(),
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

    fn build_scan_config(&self, scan_id: u64, targets: Vec<Ipv4Addr>) -> ScanConfig {
        let ports = match self.preset {
            ScanPreset::Custom => parse_ports(&self.config.custom_ports),
            other => other.default_ports().to_vec(),
        };
        let adapter = self.adapters.get(self.selected_adapter);
        let gateways: HashSet<Ipv4Addr> = self
            .adapters
            .iter()
            .flat_map(|a| a.gateways.iter().copied())
            .collect();

        ScanConfig {
            scan_id,
            targets,
            local_ip: adapter.map(|a| a.ip),
            local_prefix: adapter.map(|a| a.prefix_len).unwrap_or(24),
            gateways,
            is_virtual_adapter: adapter.map(|a| a.is_virtual).unwrap_or(false),
            arp_fallback_icmp: self.config.arp_fallback_icmp,
            enable_multicast_discovery: self.config.enable_multicast_discovery,
            enable_tls_smb_probe: self.config.enable_tls_smb_probe,
            enable_proxy_check: self.config.enable_proxy_check,
            snmp_community: self.config.snmp_community.clone(),
            ports,
            concurrency: self.config.concurrency,
            ping_timeout_ms: self.config.ping_timeout_ms,
            tcp_timeout_ms: self.config.tcp_timeout_ms,
            resolve_hostname: self.config.resolve_hostname,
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

        // Collision-free hash over full target list; preserve explicit loaded baseline if present
        let scope_hash = hash_targets(&targets);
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
                self.has_previous_scan = false;
                self.previous_online_ips.clear();
                self.previous_hosts.clear();
            }
        } else {
            self.last_scan_scope_hash = scope_hash;
        }

        self.scan_id = self.scan_id.wrapping_add(1);
        let current_scan_id = self.scan_id;

        self.hosts.clear();
        self.cached_visible_ips.clear();
        self.proxy_intercepted_ports.clear();
        self.view_dirty = true;
        self.progress_done = 0;
        self.progress_total = targets.len();
        self.active_workers = self.config.concurrency.min(targets.len());
        self.last_elapsed_ms = None;
        self.scan_started_at = Some(Instant::now());
        self.is_scanning = true;
        self.cancel_flag = Arc::new(AtomicBool::new(false));

        let config = self.build_scan_config(current_scan_id, targets);
        self.engine.start_scan(
            config,
            self.tx.clone(),
            Arc::clone(&self.cancel_flag),
            Some(ctx.clone()),
        );

        let excl_msg = if self.excluded_self_count > 0 {
            " · 已排除本机 IP"
        } else {
            ""
        };
        self.set_toast(
            format!(
                "开始扫描 {} 个目标（并发 {} 线程{}）",
                self.progress_total, self.config.concurrency, excl_msg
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
        // Record RTT history (keep last 24 samples)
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
                // Detect MAC change for the same IP (DHCP lease swap or ARP spoofing)
                if !prev.mac.is_empty() && !entry.mac.is_empty() && prev.mac != entry.mac {
                    entry.mac_changed_from = Some(prev.mac.clone());
                }
                // Compute Port Diff once Stage 2 enrichment completes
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
                ScanEvent::Progress {
                    scan_id,
                    done,
                    total,
                    active_workers,
                } if scan_id == active_id => {
                    self.progress_done = done;
                    self.progress_total = total;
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
                                    format!("{} Top100 深度扫描完成：发现 {} 个开放端口", ip, port_cnt),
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
                }
                _ => {}
            }
        }

        if let Some((elapsed_ms, cancelled)) = finished {
            self.is_scanning = false;
            self.active_workers = 0;
            self.last_elapsed_ms = Some(elapsed_ms);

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
                self.view_dirty = true;
            }

            if self.watch_mode {
                self.next_watch_at =
                    Some(Instant::now() + Duration::from_secs(self.config.watch_interval_secs));
            }

            if !cancelled {
                let online = self
                    .hosts
                    .values()
                    .filter(|h| h.status != HostStatus::Offline)
                    .count();
                let new_cnt = self
                    .hosts
                    .values()
                    .filter(|h| h.status == HostStatus::New)
                    .count();
                let mac_chg = self
                    .hosts
                    .values()
                    .filter(|h| h.mac_changed_from.is_some())
                    .count();
                if self.watch_mode && self.config.watch_sound_alert && (new_cnt > 0 || mac_chg > 0)
                {
                    actions::play_alert_beep();
                }
                self.set_toast(
                    format!(
                        "扫描完成：发现 {} 台在线设备（新增 {}，MAC变更 {}），耗时 {:.2}s",
                        online,
                        new_cnt,
                        mac_chg,
                        elapsed_ms as f64 / 1000.0
                    ),
                    mac_chg > 0,
                );
            }
        }
    }

    fn refresh_visible_cache_if_needed(&mut self) {
        if !self.view_dirty {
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
            self.view_dirty = true;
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

        let online_count = self
            .hosts
            .values()
            .filter(|h| h.status != HostStatus::Offline)
            .count();
        let new_count = self
            .hosts
            .values()
            .filter(|h| h.status == HostStatus::New)
            .count();
        let offline_count = self
            .hosts
            .values()
            .filter(|h| h.status == HostStatus::Offline)
            .count();
        let mac_change_count = self
            .hosts
            .values()
            .filter(|h| h.mac_changed_from.is_some())
            .count();

        render_top_bar(
            self,
            ctx,
            palette,
            online_count,
            new_count,
            offline_count,
            mac_change_count,
        );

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
                                "点击状态/OS/主机名打开右侧详情抽屉 · 左键 IP/MAC 直接复制 · 任意列右键快捷菜单 / Top100 深度扫描 / WoL",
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
