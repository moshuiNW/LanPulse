use crate::actions;
use crate::app::LanPulseApp;
use crate::network::list_adapters;
use crate::scanner::{HostEntry, ScanPreset};
use crate::ui::theme::{apply_modern_style, ThemePalette};
use eframe::egui::{self, Color32, CursorIcon, Key, RichText, Rounding, Stroke, Vec2};
use std::time::{Duration, Instant};

pub fn render_top_bar(
    app: &mut LanPulseApp,
    ctx: &egui::Context,
    palette: ThemePalette,
    online_count: usize,
    new_count: usize,
    offline_count: usize,
    mac_change_count: usize,
) {
    let mut config_dirty = false;

    egui::TopBottomPanel::top("top_panel")
        .show_separator_line(true)
        .frame(
            egui::Frame::none()
                .fill(palette.card_bg)
                .inner_margin(egui::Margin {
                    left: 18.0,
                    right: 18.0,
                    top: 8.0,
                    bottom: 11.0,
                }),
        )
        .show(ctx, |ui| {
            // Row 1: Brand + Adapter + Target + Preset + Primary CTA + Watch + Settings/Theme
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);

                let dot_col = if app.is_scanning {
                    palette.accent_green
                } else if app.watch_mode {
                    palette.accent_amber
                } else {
                    palette.accent
                };
                ui.label(RichText::new("●").size(14.0).color(dot_col));
                ui.label(
                    RichText::new("LanPulse")
                        .size(20.0)
                        .strong()
                        .color(palette.text_primary),
                );

                ui.add_space(4.0);

                let current_adapter_label = app
                    .adapters
                    .get(app.selected_adapter)
                    .map(|a| a.display_label())
                    .unwrap_or_else(|| "手动输入网段".to_string());

                egui::ComboBox::from_id_salt("adapter_combo")
                    .height(240.0)
                    .width(230.0)
                    .selected_text(RichText::new(current_adapter_label).size(13.0))
                    .show_ui(ui, |ui| {
                        let mut switched_name: Option<String> = None;
                        for (idx, adapter) in app.adapters.iter().enumerate() {
                            if ui
                                .selectable_label(
                                    app.selected_adapter == idx,
                                    adapter.display_label(),
                                )
                                .clicked()
                            {
                                app.selected_adapter = idx;
                                app.target_input = adapter.cidr();
                                switched_name = Some(adapter.name.clone());
                            }
                        }
                        if let Some(name) = switched_name {
                            app.set_toast(format!("已切换网卡：{}", name), false);
                        }
                    });

                if ui
                    .add(
                        egui::Button::new("刷新")
                            .min_size(Vec2::new(48.0, 32.0))
                            .rounding(Rounding::same(7.0)),
                    )
                    .on_hover_text("重新检测本机活跃网卡与网关（保留当前选中网卡与自定义网段）")
                    .clicked()
                {
                    let prev_sel = app
                        .adapters
                        .get(app.selected_adapter)
                        .map(|a| (a.name.clone(), a.ip, a.cidr()));
                    let new_adapters = list_adapters();
                    let new_idx = prev_sel
                        .as_ref()
                        .and_then(|(name, ip, _)| {
                            new_adapters
                                .iter()
                                .position(|a| a.name == *name && a.ip == *ip)
                        })
                        .unwrap_or(0);
                    let was_using_adapter_cidr = prev_sel
                        .as_ref()
                        .map(|(_, _, cidr)| app.target_input.trim() == cidr)
                        .unwrap_or(true);
                    app.adapters = new_adapters;
                    app.selected_adapter = new_idx;
                    if was_using_adapter_cidr {
                        if let Some(a) = app.adapters.get(new_idx) {
                            app.target_input = a.cidr();
                        }
                    }
                    app.set_toast(
                        format!("已刷新：检测到 {} 个活跃网络适配器", app.adapters.len()),
                        false,
                    );
                }

                let resp = ui.add(
                    egui::TextEdit::singleline(&mut app.target_input)
                        .desired_width(185.0)
                        .margin(Vec2::new(10.0, 7.0))
                        .hint_text("192.168.1.0/24 或 1-254"),
                );
                if resp.lost_focus()
                    && ui.input(|i| i.key_pressed(Key::Enter))
                    && !app.is_scanning
                {
                    app.trigger_scan(ctx);
                }

                egui::ComboBox::from_id_salt("preset_combo")
                    .width(150.0)
                    .selected_text(RichText::new(app.preset.label()).size(13.0))
                    .show_ui(ui, |ui| {
                        for p in [
                            ScanPreset::FastAlive,
                            ScanPreset::CommonServices,
                            ScanPreset::DevOps,
                            ScanPreset::Custom,
                        ] {
                            if ui.selectable_value(&mut app.preset, p, p.label()).changed() {
                                app.set_toast(format!("扫描模式：{}", p.label()), false);
                            }
                        }
                    });

                if app.preset == ScanPreset::Custom {
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut app.config.custom_ports)
                            .desired_width(145.0)
                            .margin(Vec2::new(8.0, 7.0))
                            .hint_text("22,80,443,5555"),
                    );
                    if r.lost_focus() {
                        config_dirty = true;
                    }
                }

                let (btn_bg, btn_text) = if app.is_scanning {
                    (palette.accent_red, "■ 停止 (Esc)")
                } else {
                    (palette.accent_green, "▶ 开始扫描 (F5)")
                };
                let scan_btn = ui.add(
                    egui::Button::new(
                        RichText::new(btn_text)
                            .size(13.5)
                            .color(Color32::WHITE)
                            .strong(),
                    )
                    .fill(btn_bg)
                    .rounding(Rounding::same(7.0))
                    .min_size(Vec2::new(126.0, 32.0)),
                );
                if scan_btn.hovered() {
                    ctx.set_cursor_icon(CursorIcon::PointingHand);
                }
                if scan_btn.clicked() {
                    app.trigger_scan(ctx);
                }

                // Watch Mode Toggle
                let watch_label = if app.watch_mode {
                    let rem = app
                        .next_watch_at
                        .map(|t| t.saturating_duration_since(Instant::now()).as_secs())
                        .unwrap_or(0);
                    format!("⏱ 监控中 {}s", rem)
                } else {
                    "⏱ 定时监控".to_string()
                };
                let watch_btn = egui::Button::new(RichText::new(watch_label).color(
                    if app.watch_mode {
                        Color32::WHITE
                    } else {
                        palette.text_primary
                    },
                ))
                .fill(if app.watch_mode {
                    palette.accent_amber
                } else {
                    palette.elevated_bg
                })
                .min_size(Vec2::new(96.0, 32.0))
                .rounding(Rounding::same(7.0));
                if ui
                    .add(watch_btn)
                    .on_hover_text("开启后按设置间隔自动复扫，发现新增/离线/MAC变更设备时提醒")
                    .clicked()
                {
                    app.watch_mode = !app.watch_mode;
                    if app.watch_mode {
                        app.next_watch_at = Some(
                            Instant::now() + Duration::from_secs(app.config.watch_interval_secs),
                        );
                        app.set_toast(
                            format!("已开启定时监控（每 {} 秒自动复扫）", app.config.watch_interval_secs),
                            false,
                        );
                        if !app.is_scanning && app.hosts.is_empty() {
                            app.trigger_scan(ctx);
                        }
                    } else {
                        app.next_watch_at = None;
                        app.set_toast("已关闭定时监控", false);
                    }
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let theme_label = if app.config.dark_mode { "亮色" } else { "暗色" };
                    if ui
                        .add(
                            egui::Button::new(theme_label)
                                .min_size(Vec2::new(54.0, 32.0))
                                .rounding(Rounding::same(7.0)),
                        )
                        .clicked()
                    {
                        app.config.dark_mode = !app.config.dark_mode;
                        apply_modern_style(ctx, app.config.dark_mode);
                        config_dirty = true;
                    }

                    let settings_btn = egui::Button::new(
                        RichText::new("设置").color(if app.show_settings {
                            Color32::WHITE
                        } else {
                            palette.text_primary
                        }),
                    )
                    .fill(if app.show_settings {
                        palette.accent
                    } else {
                        palette.elevated_bg
                    })
                    .min_size(Vec2::new(62.0, 32.0))
                    .rounding(Rounding::same(7.0));
                    if ui.add(settings_btn).clicked() {
                        app.show_settings = !app.show_settings;
                    }
                });
            });

            // Collapsible Settings Card (auto-persisted to config)
            if app.show_settings {
                ui.add_space(10.0);
                egui::Frame::none()
                    .fill(palette.elevated_bg)
                    .stroke(Stroke::new(1.0_f32, palette.border))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(egui::Margin::symmetric(14.0, 10.0))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = Vec2::new(12.0, 8.0);

                            ui.label(RichText::new("并发线程:").strong());
                            let prev_c = app.config.concurrency;
                            ui.add(
                                egui::Slider::new(&mut app.config.concurrency, 16..=256)
                                    .step_by(8.0)
                                    .suffix(" 线程"),
                            );
                            if app.config.concurrency != prev_c {
                                config_dirty = true;
                            }

                            ui.separator();
                            ui.label("Ping 超时:");
                            let prev_p = app.config.ping_timeout_ms;
                            ui.add(
                                egui::DragValue::new(&mut app.config.ping_timeout_ms)
                                    .range(80..=2000)
                                    .speed(10)
                                    .suffix(" ms"),
                            );
                            if app.config.ping_timeout_ms != prev_p {
                                config_dirty = true;
                            }

                            ui.label("TCP 超时:");
                            let prev_t = app.config.tcp_timeout_ms;
                            ui.add(
                                egui::DragValue::new(&mut app.config.tcp_timeout_ms)
                                    .range(50..=1500)
                                    .speed(10)
                                    .suffix(" ms"),
                            );
                            if app.config.tcp_timeout_ms != prev_t {
                                config_dirty = true;
                            }

                            ui.label("监控间隔:");
                            let prev_w = app.config.watch_interval_secs;
                            ui.add(
                                egui::DragValue::new(&mut app.config.watch_interval_secs)
                                    .range(10..=3600)
                                    .speed(5)
                                    .suffix(" s"),
                            );
                            if app.config.watch_interval_secs != prev_w {
                                config_dirty = true;
                            }

                            ui.separator();
                            if ui.checkbox(&mut app.config.detect_os, "OS 识别").changed() {
                                config_dirty = true;
                            }
                            if ui.checkbox(&mut app.config.exclude_self, "排除本机").changed() {
                                config_dirty = true;
                            }
                            if ui.checkbox(&mut app.config.resolve_hostname, "解析主机名").changed() {
                                config_dirty = true;
                            }
                            if ui
                                .checkbox(&mut app.config.enable_multicast_discovery, "SSDP/mDNS/WSD")
                                .on_hover_text("扫描前发送组播发现路由器、NAS、Apple、打印机与 ONVIF 摄像头")
                                .changed()
                            {
                                config_dirty = true;
                            }
                            if ui
                                .checkbox(&mut app.config.enable_tls_smb_probe, "TLS证书/SMB探测")
                                .on_hover_text("提取 HTTPS 证书 CN/O 与 SMB NTLM 主机名/域名")
                                .changed()
                            {
                                config_dirty = true;
                            }
                            if ui
                                .checkbox(&mut app.config.enable_proxy_check, "代理劫持检测")
                                .on_hover_text("通过 RFC 5737 保留地址排除透明代理/杀软误报端口")
                                .changed()
                            {
                                config_dirty = true;
                            }
                            if ui
                                .checkbox(&mut app.config.arp_fallback_icmp, "ARP失败回退")
                                .changed()
                            {
                                config_dirty = true;
                            }
                            if ui
                                .checkbox(&mut app.config.watch_sound_alert, "监控提示音")
                                .changed()
                            {
                                config_dirty = true;
                            }

                            ui.separator();
                            ui.label("SNMPv2c:");
                            let snmp_r = ui.add(
                                egui::TextEdit::singleline(&mut app.config.snmp_community)
                                    .desired_width(100.0)
                                    .hint_text("留空关闭"),
                            );
                            if snmp_r.lost_focus() {
                                config_dirty = true;
                            }

                            ui.label("SSH 模板:");
                            let ssh_r = ui.add(
                                egui::TextEdit::singleline(&mut app.config.ssh_cmd_template)
                                    .desired_width(135.0)
                                    .hint_text("ssh root@{ip}"),
                            );
                            if ssh_r.lost_focus() {
                                config_dirty = true;
                            }

                            ui.label("自定义命令:");
                            let cmd_r = ui.add(
                                egui::TextEdit::singleline(&mut app.config.custom_cmd_template)
                                    .desired_width(140.0)
                                    .hint_text("nmap -sV {ip}"),
                            );
                            if cmd_r.lost_focus() {
                                config_dirty = true;
                            }
                        });
                    });
            }

            ui.add_space(10.0);

            // Row 2: Live KPI Strip + Search + Filters + Baseline & Exports
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(7.0, 6.0);

                stat_badge(ui, format!("在线 {}", online_count), palette.accent_green);
                if new_count > 0 {
                    stat_badge(ui, format!("+新增 {}", new_count), palette.accent);
                }
                if offline_count > 0 {
                    stat_badge(
                        ui,
                        format!("离线 {}", offline_count),
                        palette.text_secondary,
                    );
                }
                if mac_change_count > 0 {
                    stat_badge(
                        ui,
                        format!("⚠ MAC变更 {}", mac_change_count),
                        palette.accent_red,
                    );
                }
                if !app.proxy_intercepted_ports.is_empty() {
                    let ps: Vec<String> = app
                        .proxy_intercepted_ports
                        .iter()
                        .map(|p| p.to_string())
                        .collect();
                    stat_badge(
                        ui,
                        format!("代理拦截排除: {}", ps.join(",")),
                        palette.accent_amber,
                    );
                }

                if app.is_scanning {
                    let frac = if app.progress_total > 0 {
                        app.progress_done as f32 / app.progress_total as f32
                    } else {
                        0.0
                    };
                    let elapsed = app
                        .scan_started_at
                        .map(|t| t.elapsed().as_secs_f32())
                        .unwrap_or(0.01)
                        .max(0.05);
                    let rate = (app.progress_done as f32 / elapsed) as u32;
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .desired_width(165.0)
                            .text(format!(
                                "{}/{} · {:.1}s",
                                app.progress_done, app.progress_total, elapsed
                            )),
                    );
                    stat_badge(
                        ui,
                        format!(
                            "活跃 {}/{} · {} IP/s",
                            app.active_workers, app.config.concurrency, rate
                        ),
                        palette.accent,
                    );
                    ctx.request_repaint_after(Duration::from_millis(80));
                } else if let Some(ms) = app.last_elapsed_ms {
                    ui.label(
                        RichText::new(format!("耗时 {:.2}s", ms as f64 / 1000.0))
                            .size(12.5)
                            .color(palette.text_secondary),
                    );
                }

                if let Some(ref bname) = app.loaded_baseline_name {
                    stat_badge(ui, format!("基线: {}", bname), palette.accent_violet);
                }

                ui.separator();

                let search_r = ui.add(
                    egui::TextEdit::singleline(&mut app.search_query)
                        .desired_width(235.0)
                        .margin(Vec2::new(8.0, 5.0))
                        .hint_text("过滤 IP / 系统 / 主机名 / MAC / 端口..."),
                );
                if search_r.changed() {
                    app.mark_view_dirty();
                }
                if !app.search_query.is_empty() && ui.small_button("×").clicked() {
                    app.search_query.clear();
                    app.mark_view_dirty();
                }

                if ui.toggle_value(&mut app.only_new, "仅新增").changed() {
                    app.mark_view_dirty();
                }
                if ui.toggle_value(&mut app.only_with_ports, "有端口").changed() {
                    app.mark_view_dirty();
                }
                if ui.toggle_value(&mut app.show_offline, "含离线").changed() {
                    app.mark_view_dirty();
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let has_rows = !app.cached_visible_ips.is_empty();

                    if ui
                        .add_enabled(
                            has_rows,
                            egui::Button::new("JSON")
                                .min_size(Vec2::new(50.0, 28.0))
                                .rounding(Rounding::same(6.0)),
                        )
                        .on_hover_text("导出当前视图为 JSON")
                        .clicked()
                    {
                        let list: Vec<&HostEntry> = app
                            .cached_visible_ips
                            .iter()
                            .filter_map(|ip| app.hosts.get(ip))
                            .collect();
                        match serde_json::to_string_pretty(&list)
                            .map_err(|e| e.to_string())
                            .and_then(|s| actions::export_file("json", &s))
                        {
                            Ok(Some(p)) => app.set_toast(format!("已导出: {}", p.display()), false),
                            Ok(None) => {}
                            Err(e) => app.set_toast(e, true),
                        }
                    }

                    if ui
                        .add_enabled(
                            has_rows,
                            egui::Button::new("CSV")
                                .min_size(Vec2::new(46.0, 28.0))
                                .rounding(Rounding::same(6.0)),
                        )
                        .on_hover_text("导出 UTF-8 BOM CSV（Excel 中文无乱码）")
                        .clicked()
                    {
                        let list: Vec<&HostEntry> = app
                            .cached_visible_ips
                            .iter()
                            .filter_map(|ip| app.hosts.get(ip))
                            .collect();
                        let csv = actions::hosts_to_csv(&list);
                        match actions::export_file("csv", &csv) {
                            Ok(Some(p)) => app.set_toast(format!("已导出: {}", p.display()), false),
                            Ok(None) => {}
                            Err(e) => app.set_toast(e, true),
                        }
                    }

                    if ui
                        .add(
                            egui::Button::new("加载基线")
                                .min_size(Vec2::new(66.0, 28.0))
                                .rounding(Rounding::same(6.0)),
                        )
                        .on_hover_text("加载已保存的基线快照用于跨会话 Diff 对比")
                        .clicked()
                    {
                        app.load_baseline_snapshot();
                    }

                    if ui
                        .add_enabled(
                            has_rows,
                            egui::Button::new("存基线")
                                .min_size(Vec2::new(56.0, 28.0))
                                .rounding(Rounding::same(6.0)),
                        )
                        .on_hover_text("将当前在线设备保存为基线快照 JSON")
                        .clicked()
                    {
                        app.save_baseline_snapshot();
                    }

                    if ui
                        .add_enabled(
                            has_rows,
                            egui::Button::new("复制IP")
                                .min_size(Vec2::new(56.0, 28.0))
                                .rounding(Rounding::same(6.0)),
                        )
                        .clicked()
                    {
                        let text = app
                            .cached_visible_ips
                            .iter()
                            .map(|ip| ip.to_string())
                            .collect::<Vec<_>>()
                            .join("\n");
                        let n = app.cached_visible_ips.len();
                        ctx.copy_text(text);
                        app.set_toast(format!("已复制 {} 个 IP 到剪贴板", n), false);
                    }
                });
            });
        });

    if config_dirty {
        app.config.save();
    }
}

fn stat_badge(ui: &mut egui::Ui, label: String, color: Color32) {
    egui::Frame::none()
        .fill(color.linear_multiply(0.15))
        .stroke(Stroke::new(1.0_f32, color.linear_multiply(0.42)))
        .rounding(Rounding::same(12.0))
        .inner_margin(egui::Margin::symmetric(9.0, 3.0))
        .show(ui, |ui| {
            ui.label(RichText::new(label).color(color).strong().size(12.0));
        });
}
