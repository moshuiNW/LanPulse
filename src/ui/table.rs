use crate::app::{LanPulseApp, SortColumn};
use crate::scanner::{HostStatus, OsCategory};
use crate::ui::menu::{port_tooltip, row_context_menu, trigger_port_action, RowAction};
use crate::ui::theme::ThemePalette;
use eframe::egui::{self, Color32, CursorIcon, RichText, Rounding, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};

pub fn render_host_table(
    app: &mut LanPulseApp,
    ctx: &egui::Context,
    palette: ThemePalette,
) -> (Option<(String, bool)>, Option<String>, Option<RowAction>, bool) {
    let mut toast_to_set: Option<(String, bool)> = None;
    let mut new_copy_flash: Option<String> = None;
    let mut pending_action: Option<RowAction> = None;
    let mut note_saved = false;

    let ssh_cmd = app.config.ssh_cmd_template.clone();
    let custom_cmd = app.config.custom_cmd_template.clone();
    let visible_ips = app.cached_visible_ips.clone();
    let selected_host = app.selected_host;

    egui::CentralPanel::default()
        .frame(
            egui::Frame::none()
                .fill(palette.canvas_bg)
                .inner_margin(egui::Margin::symmetric(16.0, 12.0)),
        )
        .show(ctx, |ui| {
            egui::Frame::none()
                .fill(palette.card_bg)
                .stroke(Stroke::new(1.0_f32, palette.border))
                .rounding(Rounding::same(10.0))
                .inner_margin(egui::Margin::symmetric(12.0, 10.0))
                .show(ui, |ui| {
                    if visible_ips.is_empty() && !app.is_scanning {
                        let avail = ui.available_size();
                        ui.set_min_size(avail);
                        ui.centered_and_justified(|ui| {
                            ui.vertical_centered(|ui| {
                                ui.add_space((avail.y * 0.36).max(60.0));
                                ui.label(
                                    RichText::new("点击「开始扫描 (F5)」发现局域网设备")
                                        .size(18.0)
                                        .strong()
                                        .color(palette.text_primary),
                                );
                                ui.add_space(8.0);
                                ui.label(
                                    RichText::new(
                                        "WSAPoll 非阻塞引擎 · SSDP/mDNS/TLS/SMB/SNMP 多协议识别 · MAC/端口 Diff 监控 · 支持右侧详情与无头 CLI",
                                    )
                                    .size(13.5)
                                    .color(palette.text_secondary),
                                );
                            });
                        });
                        return;
                    }

                    let row_height = 36.0;
                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::initial(74.0).at_least(60.0)) // Status + Detail trigger
                        .column(Column::initial(178.0).at_least(148.0)) // IP + GW / MAC-change badge
                        .column(Column::initial(72.0).at_least(58.0)) // RTT
                        .column(Column::initial(150.0).at_least(110.0)) // OS System
                        .column(Column::initial(165.0).at_least(110.0)) // Hostname
                        .column(Column::initial(162.0).at_least(145.0)) // MAC
                        .column(Column::initial(150.0).at_least(110.0)) // Vendor
                        .column(Column::initial(195.0).at_least(125.0)) // Open Ports (+N collapse)
                        .column(Column::remainder().at_least(110.0)) // Note
                        .header(32.0, |mut header| {
                            header.col(|ui| app.sort_header(ui, "状态", SortColumn::Status, palette));
                            header.col(|ui| {
                                app.sort_header(ui, "IP 地址 (点击复制)", SortColumn::Ip, palette)
                            });
                            header.col(|ui| app.sort_header(ui, "延迟", SortColumn::Rtt, palette));
                            header.col(|ui| app.sort_header(ui, "系统 (OS)", SortColumn::Os, palette));
                            header.col(|ui| {
                                app.sort_header(ui, "主机名", SortColumn::Hostname, palette)
                            });
                            header.col(|ui| app.sort_header(ui, "MAC 地址", SortColumn::Mac, palette));
                            header.col(|ui| {
                                app.sort_header(ui, "厂商 (OUI)", SortColumn::Vendor, palette)
                            });
                            header.col(|ui| {
                                app.sort_header(ui, "开放端口", SortColumn::Ports, palette)
                            });
                            header.col(|ui| {
                                ui.label(
                                    RichText::new("备注")
                                        .size(13.0)
                                        .strong()
                                        .color(palette.text_secondary),
                                );
                            });
                        })
                        .body(|body| {
                            body.rows(row_height, visible_ips.len(), |mut row| {
                                let ip = visible_ips[row.index()];
                                let Some(entry) = app.hosts.get(&ip).cloned() else {
                                    return;
                                };
                                let is_offline = entry.status == HostStatus::Offline;
                                let is_selected = selected_host == Some(ip);
                                let ip_key = format!("ip:{}", ip);
                                let mac_key = format!("mac:{}", ip);
                                let ip_flashed = app.is_copied_flash(&ip_key);
                                let mac_flashed = app.is_copied_flash(&mac_key);

                                // 1. Status pill (click opens Detail Drawer)
                                row.col(|ui| {
                                    let (txt, col) = match entry.status {
                                        HostStatus::New => ("★ 新增", palette.accent),
                                        HostStatus::Online => ("● 在线", palette.accent_green),
                                        HostStatus::Offline => ("○ 离线", palette.text_secondary),
                                    };
                                    let btn = egui::Button::new(
                                        RichText::new(txt).color(col).strong().size(12.5),
                                    )
                                    .fill(if is_selected {
                                        palette.accent.linear_multiply(0.18)
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .stroke(Stroke::NONE)
                                    .rounding(Rounding::same(5.0));
                                    let r = ui
                                        .add(btn)
                                        .on_hover_text("点击打开右侧设备详情面板 · 右键菜单");
                                    if r.hovered() {
                                        ctx.set_cursor_icon(CursorIcon::PointingHand);
                                    }
                                    if r.clicked() {
                                        pending_action = Some(RowAction::InspectHost(ip));
                                    }
                                    r.context_menu(|ui| {
                                        row_context_menu(
                                            ui,
                                            ctx,
                                            &entry,
                                            &ssh_cmd,
                                            &custom_cmd,
                                            &mut toast_to_set,
                                            &mut pending_action,
                                        );
                                    });
                                });

                                // 2. IP Address + GW / MAC-Change badge
                                row.col(|ui| {
                                    let label_text = if ip_flashed {
                                        format!("{}  ✓", ip)
                                    } else {
                                        ip.to_string()
                                    };
                                    let txt_color = if ip_flashed {
                                        palette.accent_green
                                    } else if is_offline {
                                        palette.text_secondary
                                    } else {
                                        palette.text_primary
                                    };
                                    let btn = egui::Button::new(
                                        RichText::new(label_text)
                                            .monospace()
                                            .size(14.0)
                                            .strong()
                                            .color(txt_color),
                                    )
                                    .fill(if ip_flashed {
                                        palette.accent_green.linear_multiply(0.14)
                                    } else {
                                        Color32::TRANSPARENT
                                    })
                                    .stroke(Stroke::NONE)
                                    .rounding(Rounding::same(5.0));

                                    let r = ui
                                        .add(btn)
                                        .on_hover_text("左键复制 IP · 右键快捷菜单");
                                    if r.hovered() {
                                        ctx.set_cursor_icon(CursorIcon::PointingHand);
                                    }
                                    if r.clicked() {
                                        ctx.copy_text(ip.to_string());
                                        new_copy_flash = Some(ip_key);
                                        toast_to_set = Some((format!("已复制 IP: {}", ip), false));
                                    }
                                    r.context_menu(|ui| {
                                        row_context_menu(
                                            ui,
                                            ctx,
                                            &entry,
                                            &ssh_cmd,
                                            &custom_cmd,
                                            &mut toast_to_set,
                                            &mut pending_action,
                                        );
                                    });

                                    if entry.is_gateway {
                                        mini_badge(ui, "GW", palette.accent_amber, "默认网关 / 路由器");
                                    }
                                    if let Some(old_mac) = &entry.mac_changed_from {
                                        mini_badge(
                                            ui,
                                            "⚠",
                                            palette.accent_red,
                                            &format!("MAC 变更！原 MAC: {}", old_mac),
                                        );
                                    }
                                });

                                // 3. Latency (with right-click context menu)
                                row.col(|ui| {
                                    let (txt, color) = match entry.rtt_ms {
                                        Some(ms) if ms <= 15 => {
                                            (format!("{} ms", ms), palette.accent_green)
                                        }
                                        Some(ms) if ms <= 100 => {
                                            (format!("{} ms", ms), palette.accent_amber)
                                        }
                                        Some(ms) => (format!("{} ms", ms), palette.accent_red),
                                        None => ("-".to_string(), palette.text_secondary),
                                    };
                                    let r = ui
                                        .add(
                                            egui::Label::new(
                                                RichText::new(txt)
                                                    .color(color)
                                                    .monospace()
                                                    .size(13.0)
                                                    .strong(),
                                            )
                                            .sense(egui::Sense::click()),
                                        );
                                    if r.clicked() {
                                        pending_action = Some(RowAction::InspectHost(ip));
                                    }
                                    r.context_menu(|ui| {
                                        row_context_menu(
                                            ui,
                                            ctx,
                                            &entry,
                                            &ssh_cmd,
                                            &custom_cmd,
                                            &mut toast_to_set,
                                            &mut pending_action,
                                        );
                                    });
                                });

                                // 4. OS System Badge (click opens detail, right-click opens menu)
                                row.col(|ui| {
                                    let r = if entry.enriching && entry.os_name.is_empty() {
                                        ui.label(
                                            RichText::new("探测中…")
                                                .color(palette.text_secondary)
                                                .size(12.0),
                                        )
                                    } else if entry.os_name.is_empty() {
                                        ui.label(
                                            RichText::new("-")
                                                .color(palette.text_secondary)
                                                .size(13.0),
                                        )
                                    } else {
                                        let os_col = match entry.os_category {
                                            OsCategory::Windows => palette.accent,
                                            OsCategory::Linux => palette.accent_amber,
                                            OsCategory::Android => palette.accent_green,
                                            OsCategory::Apple => palette.accent_violet,
                                            OsCategory::Network => palette.accent_teal,
                                            OsCategory::Unknown => palette.text_secondary,
                                        };
                                        let pill = egui::Frame::none()
                                            .fill(os_col.linear_multiply(0.15))
                                            .stroke(Stroke::new(
                                                1.0_f32,
                                                os_col.linear_multiply(0.4),
                                            ))
                                            .rounding(Rounding::same(6.0))
                                            .inner_margin(egui::Margin::symmetric(7.0, 2.0))
                                            .show(ui, |ui| {
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(&entry.os_name)
                                                            .color(os_col)
                                                            .size(12.5)
                                                            .strong(),
                                                    )
                                                    .truncate()
                                                    .sense(egui::Sense::click()),
                                                )
                                            });
                                        let mut resp = pill.inner;
                                        if !entry.os_evidence.is_empty() {
                                            resp = resp.on_hover_text(format!(
                                                "识别依据：{}（点击查看完整详情）",
                                                entry.os_evidence
                                            ));
                                        }
                                        resp
                                    };
                                    if r.clicked() {
                                        pending_action = Some(RowAction::InspectHost(ip));
                                    }
                                    r.context_menu(|ui| {
                                        row_context_menu(
                                            ui,
                                            ctx,
                                            &entry,
                                            &ssh_cmd,
                                            &custom_cmd,
                                            &mut toast_to_set,
                                            &mut pending_action,
                                        );
                                    });
                                });

                                // 5. Hostname (falls back to HTTP title / TLS CN / UPnP)
                                row.col(|ui| {
                                    let text = if !entry.hostname.is_empty() {
                                        entry.hostname.clone()
                                    } else if !entry.http_title.is_empty() {
                                        format!("[{}]", entry.http_title)
                                    } else if !entry.tls_subject.is_empty() {
                                        format!("[TLS: {}]", entry.tls_subject)
                                    } else if !entry.upnp_info.is_empty() {
                                        format!("[{}]", entry.upnp_info)
                                    } else if entry.enriching {
                                        "…".to_string()
                                    } else {
                                        "-".to_string()
                                    };
                                    let col = if is_offline || text == "-" || text == "…" {
                                        palette.text_secondary
                                    } else {
                                        palette.text_primary
                                    };
                                    let mut lbl = ui.add(
                                        egui::Label::new(
                                            RichText::new(text).size(13.5).color(col),
                                        )
                                        .truncate()
                                        .sense(egui::Sense::click()),
                                    );
                                    if !entry.http_title.is_empty()
                                        || !entry.tls_subject.is_empty()
                                        || !entry.upnp_info.is_empty()
                                    {
                                        let mut tip = Vec::new();
                                        if !entry.http_title.is_empty() {
                                            tip.push(format!("HTTP: {}", entry.http_title));
                                        }
                                        if !entry.tls_subject.is_empty() {
                                            tip.push(format!("TLS: {}", entry.tls_subject));
                                        }
                                        if !entry.upnp_info.is_empty() {
                                            tip.push(format!("UPnP: {}", entry.upnp_info));
                                        }
                                        lbl = lbl.on_hover_text(tip.join("\n"));
                                    }
                                    if lbl.clicked() {
                                        pending_action = Some(RowAction::InspectHost(ip));
                                    }
                                    lbl.context_menu(|ui| {
                                        row_context_menu(
                                            ui,
                                            ctx,
                                            &entry,
                                            &ssh_cmd,
                                            &custom_cmd,
                                            &mut toast_to_set,
                                            &mut pending_action,
                                        );
                                    });
                                });

                                // 6. MAC Address (click-to-copy + context menu)
                                row.col(|ui| {
                                    let r = if entry.mac.is_empty() {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new("-")
                                                    .color(palette.text_secondary)
                                                    .monospace(),
                                            )
                                            .sense(egui::Sense::click()),
                                        )
                                    } else {
                                        let label = if mac_flashed {
                                            format!("{} ✓", entry.mac)
                                        } else {
                                            entry.mac.clone()
                                        };
                                        let col = if mac_flashed {
                                            palette.accent_green
                                        } else if entry.mac_changed_from.is_some() {
                                            palette.accent_red
                                        } else if is_offline {
                                            palette.text_secondary
                                        } else {
                                            palette.text_primary
                                        };
                                        let r = ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new(label)
                                                        .monospace()
                                                        .size(13.0)
                                                        .color(col),
                                                )
                                                .fill(Color32::TRANSPARENT)
                                                .stroke(Stroke::NONE),
                                            )
                                            .on_hover_text("左键复制 MAC · 右键菜单");
                                        if r.hovered() {
                                            ctx.set_cursor_icon(CursorIcon::PointingHand);
                                        }
                                        if r.clicked() {
                                            ctx.copy_text(entry.mac.clone());
                                            new_copy_flash = Some(mac_key);
                                            toast_to_set = Some((
                                                format!("已复制 MAC: {}", entry.mac),
                                                false,
                                            ));
                                        }
                                        r
                                    };
                                    r.context_menu(|ui| {
                                        row_context_menu(
                                            ui,
                                            ctx,
                                            &entry,
                                            &ssh_cmd,
                                            &custom_cmd,
                                            &mut toast_to_set,
                                            &mut pending_action,
                                        );
                                    });
                                });

                                // 7. Vendor (click opens detail + context menu)
                                row.col(|ui| {
                                    let text = if entry.vendor.is_empty() {
                                        "-".to_string()
                                    } else {
                                        entry.vendor.clone()
                                    };
                                    let col = if is_offline || entry.vendor.is_empty() {
                                        palette.text_secondary
                                    } else {
                                        palette.text_primary
                                    };
                                    let r = ui.add(
                                        egui::Label::new(
                                            RichText::new(text).size(13.0).color(col),
                                        )
                                        .truncate()
                                        .sense(egui::Sense::click()),
                                    );
                                    if r.clicked() {
                                        pending_action = Some(RowAction::InspectHost(ip));
                                    }
                                    r.context_menu(|ui| {
                                        row_context_menu(
                                            ui,
                                            ctx,
                                            &entry,
                                            &ssh_cmd,
                                            &custom_cmd,
                                            &mut toast_to_set,
                                            &mut pending_action,
                                        );
                                    });
                                });

                                // 8. Open Ports (max 4 chips + `+N` overflow badge + Port Diff highlight)
                                row.col(|ui| {
                                    ui.spacing_mut().item_spacing.x = 4.0;
                                    const MAX_CHIPS: usize = 4;
                                    let total_ports = entry.open_ports.len();
                                    let shown = total_ports.min(MAX_CHIPS);

                                    for &port in &entry.open_ports[..shown] {
                                        let is_new_port = entry.added_ports.contains(&port);
                                        let chip_col = if is_new_port {
                                            palette.accent_green
                                        } else {
                                            palette.accent
                                        };
                                        let chip = ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new(port.to_string())
                                                        .monospace()
                                                        .size(12.0)
                                                        .strong()
                                                        .color(chip_col),
                                                )
                                                .fill(chip_col.linear_multiply(0.14))
                                                .stroke(Stroke::new(
                                                    1.0_f32,
                                                    chip_col.linear_multiply(0.35),
                                                ))
                                                .rounding(Rounding::same(5.0))
                                                .min_size(Vec2::new(32.0, 22.0)),
                                            )
                                            .on_hover_text(if is_new_port {
                                                format!("{}（★ 较基线新开放）", port_tooltip(port))
                                            } else {
                                                port_tooltip(port).to_string()
                                            });
                                        if chip.hovered() {
                                            ctx.set_cursor_icon(CursorIcon::PointingHand);
                                        }
                                        if chip.clicked() {
                                            trigger_port_action(ip, &entry.mac, port, &ssh_cmd);
                                            toast_to_set = Some((
                                                format!("已触发 {}:{} 快捷动作", ip, port),
                                                false,
                                            ));
                                        }
                                        chip.context_menu(|ui| {
                                            row_context_menu(
                                                ui,
                                                ctx,
                                                &entry,
                                                &ssh_cmd,
                                                &custom_cmd,
                                                &mut toast_to_set,
                                                &mut pending_action,
                                            );
                                        });
                                    }

                                    if total_ports > MAX_CHIPS {
                                        let hidden: Vec<String> = entry.open_ports[MAX_CHIPS..]
                                            .iter()
                                            .map(|p| p.to_string())
                                            .collect();
                                        let more = ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new(format!(
                                                        "+{}",
                                                        total_ports - MAX_CHIPS
                                                    ))
                                                    .monospace()
                                                    .size(11.5)
                                                    .strong()
                                                    .color(palette.text_secondary),
                                                )
                                                .fill(palette.elevated_bg)
                                                .stroke(Stroke::new(1.0_f32, palette.border))
                                                .rounding(Rounding::same(5.0))
                                                .min_size(Vec2::new(28.0, 22.0)),
                                            )
                                            .on_hover_text(format!(
                                                "其余端口: {}（点击查看全部）",
                                                hidden.join(", ")
                                            ));
                                        if more.clicked() {
                                            pending_action = Some(RowAction::InspectHost(ip));
                                        }
                                    }
                                });

                                // 9. Inline editable Note (persisted by MAC first, no DHCP leak)
                                row.col(|ui| {
                                    if let Some(h) = app.hosts.get_mut(&ip) {
                                        let r = ui.add(
                                            egui::TextEdit::singleline(&mut h.note)
                                                .frame(false)
                                                .hint_text("添加备注...")
                                                .desired_width(f32::INFINITY),
                                        );
                                        if r.changed() {
                                            let mac_clone = h.mac.clone();
                                            let note_clone = h.note.clone();
                                            h.rebuild_search_blob();
                                            app.config.set_note(&mac_clone, ip, note_clone);
                                            app.mark_view_dirty();
                                        }
                                        if r.lost_focus() {
                                            note_saved = true;
                                        }
                                    }
                                });
                            });
                        });
                });
        });

    (toast_to_set, new_copy_flash, pending_action, note_saved)
}

fn mini_badge(ui: &mut egui::Ui, text: &str, color: Color32, tooltip: &str) {
    egui::Frame::none()
        .fill(color.linear_multiply(0.18))
        .stroke(Stroke::new(1.0_f32, color.linear_multiply(0.5)))
        .rounding(Rounding::same(4.0))
        .inner_margin(egui::Margin::symmetric(4.0, 1.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).size(10.5).strong())
                .on_hover_text(tooltip);
        });
}
