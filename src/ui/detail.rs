use crate::actions;
use crate::app::LanPulseApp;
use crate::ui::menu::{port_tooltip, trigger_port_action, RowAction};
use crate::ui::theme::ThemePalette;
use eframe::egui::{self, Color32, CursorIcon, Pos2, RichText, Rounding, Stroke, Vec2};

/// Renders the right-hand Host Detail Inspector Drawer when a host is selected.
pub fn render_detail_drawer(
    app: &mut LanPulseApp,
    ctx: &egui::Context,
    palette: ThemePalette,
) -> (Option<(String, bool)>, Option<RowAction>) {
    let mut toast_to_set: Option<(String, bool)> = None;
    let mut pending_action: Option<RowAction> = None;

    let Some(selected_ip) = app.selected_host else {
        return (None, None);
    };
    let ssh_cmd = app.config.ssh_cmd_template.clone();
    let mut close_drawer = false;

    let Some(host) = app.hosts.get(&selected_ip) else {
        app.selected_host = None;
        return (None, None);
    };

    egui::SidePanel::right("host_detail_drawer")
        .resizable(true)
        .default_width(368.0)
        .min_width(305.0)
        .max_width(540.0)
        .frame(
            egui::Frame::none()
                .fill(palette.card_bg)
                .stroke(Stroke::new(1.0_f32, palette.border))
                .inner_margin(egui::Margin::symmetric(16.0, 14.0)),
        )
        .show(ctx, |ui| {
            // Header
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(host.ip.to_string())
                        .monospace()
                        .size(18.0)
                        .strong()
                        .color(palette.text_primary),
                );
                if host.is_gateway {
                    badge(ui, "GW", palette.accent_amber);
                }
                if host.is_stealth {
                    badge(ui, "禁Ping", palette.text_secondary);
                }
                if host.mac_changed_from.is_some() {
                    badge(ui, "⚠ MAC变更", palette.accent_red);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button("✕ 关闭").clicked() {
                        close_drawer = true;
                    }
                });
            });

            if !host.hostname.is_empty() {
                ui.label(
                    RichText::new(&host.hostname)
                        .size(13.5)
                        .color(palette.text_secondary),
                );
            }

            ui.add_space(8.0);

            // Primary Action Buttons
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                if ui
                    .add(
                        egui::Button::new(
                            RichText::new("深度扫 Top100").color(Color32::WHITE).strong(),
                        )
                        .fill(palette.accent)
                        .rounding(Rounding::same(6.0)),
                    )
                    .clicked()
                {
                    pending_action = Some(RowAction::DeepScanHost(host.ip));
                }
                if ui.button("重新探测").clicked() {
                    pending_action = Some(RowAction::RescanHost(host.ip));
                }
                if !host.mac.is_empty() && ui.button("WoL 唤醒").clicked() {
                    pending_action = Some(RowAction::WakeOnLan {
                        ip: host.ip,
                        mac: host.mac.clone(),
                    });
                }
                if ui.button("Ping -t").clicked() {
                    actions::launch_terminal_command("ping -t {ip}", host.ip, &host.mac);
                }
            });

            ui.add_space(8.0);
            ui.separator();

            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 8.0;

                // MAC Change Alert Card
                if let Some(old_mac) = &host.mac_changed_from {
                    egui::Frame::none()
                        .fill(palette.accent_red.linear_multiply(0.14))
                        .stroke(Stroke::new(
                            1.0_f32,
                            palette.accent_red.linear_multiply(0.5),
                        ))
                        .rounding(Rounding::same(7.0))
                        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("⚠ 检测到 IP-MAC 变更（DHCP 抢占或 ARP 异常）")
                                    .color(palette.accent_red)
                                    .strong()
                                    .size(12.5),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "原 MAC: {} → 现 MAC: {}",
                                    old_mac, host.mac
                                ))
                                .monospace()
                                .size(12.0)
                                .color(palette.text_primary),
                            );
                        });
                }

                // Read-only Security Hygiene Alert Card
                if !host.hygiene_flags.is_empty() {
                    egui::Frame::none()
                        .fill(palette.accent_amber.linear_multiply(0.14))
                        .stroke(Stroke::new(
                            1.0_f32,
                            palette.accent_amber.linear_multiply(0.5),
                        ))
                        .rounding(Rounding::same(7.0))
                        .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("⚠ 安全卫生提示（纯只读合规检查）")
                                    .color(palette.accent_amber)
                                    .strong()
                                    .size(12.5),
                            );
                            for flag in &host.hygiene_flags {
                                ui.label(
                                    RichText::new(format!("• {}", flag))
                                        .size(12.0)
                                        .color(palette.text_primary),
                                );
                            }
                        });
                }

                // Identity section
                section_title(ui, "网络与硬件身份", palette);
                if !host.device_role.is_empty() {
                    kv_row(ui, "设备角色", &host.device_role, palette, false);
                }
                kv_row(
                    ui,
                    "MAC 地址",
                    if host.mac.is_empty() { "-" } else { &host.mac },
                    palette,
                    true,
                );
                kv_row(
                    ui,
                    "厂商 (OUI)",
                    if host.vendor.is_empty() {
                        "-"
                    } else {
                        &host.vendor
                    },
                    palette,
                    false,
                );
                kv_row(
                    ui,
                    "发现方式",
                    if host.discovered_via.is_empty() {
                        "-"
                    } else {
                        &host.discovered_via
                    },
                    palette,
                    false,
                );
                if let Some(ttl) = host.ttl {
                    kv_row(ui, "ICMP TTL", &ttl.to_string(), palette, true);
                }
                if !host.ipv6_addrs.is_empty() {
                    kv_row(ui, "IPv6 (NDP)", &host.ipv6_addrs.join("\n"), palette, true);
                }

                // RTT Sparkline
                if !host.rtt_history.is_empty() {
                    section_title(ui, "延迟历史 (ms)", palette);
                    draw_rtt_sparkline(ui, &host.rtt_history, palette);
                }

                // OS Fingerprint
                section_title(ui, "系统指纹与依据", palette);
                kv_row(
                    ui,
                    "识别系统",
                    if host.os_name.is_empty() {
                        "-"
                    } else {
                        &host.os_name
                    },
                    palette,
                    false,
                );
                if !host.os_evidence.is_empty() {
                    ui.label(
                        RichText::new(&host.os_evidence)
                            .size(12.0)
                            .color(palette.text_secondary),
                    );
                }

                // Protocol Banners & Discovery
                let has_proto = !host.web_fingerprint.is_empty()
                    || !host.ssh_banner.is_empty()
                    || !host.http_server.is_empty()
                    || !host.http_title.is_empty()
                    || !host.tls_subject.is_empty()
                    || !host.smb_info.is_empty()
                    || !host.upnp_info.is_empty()
                    || !host.snmp_info.is_empty()
                    || !host.services.is_empty();
                if has_proto {
                    section_title(ui, "协议指纹与服务详情", palette);
                    if !host.web_fingerprint.is_empty() {
                        kv_row(ui, "Web 指纹", &host.web_fingerprint, palette, false);
                    }
                    if !host.ssh_banner.is_empty() {
                        kv_row(ui, "SSH Banner", &host.ssh_banner, palette, true);
                    }
                    if !host.http_server.is_empty() {
                        kv_row(ui, "HTTP Server", &host.http_server, palette, true);
                    }
                    if !host.http_title.is_empty() {
                        kv_row(ui, "HTTP Title", &host.http_title, palette, false);
                    }
                    if !host.tls_subject.is_empty() {
                        kv_row(ui, "TLS 证书", &host.tls_subject, palette, true);
                    }
                    if !host.smb_info.is_empty() {
                        kv_row(ui, "SMB NTLM", &host.smb_info, palette, true);
                    }
                    if !host.upnp_info.is_empty() {
                        kv_row(ui, "SSDP/WSD", &host.upnp_info, palette, false);
                    }
                    if !host.snmp_info.is_empty() {
                        kv_row(ui, "SNMP v2c", &host.snmp_info, palette, false);
                    }
                    if !host.services.is_empty() {
                        kv_row(ui, "发现服务", &host.services.join(" · "), palette, false);
                    }
                }

                // Open Ports & Port Diff
                section_title(ui, &format!("开放端口 ({})", host.open_ports.len()), palette);
                if !host.added_ports.is_empty() || !host.removed_ports.is_empty() {
                    ui.horizontal_wrapped(|ui| {
                        for &p in &host.added_ports {
                            badge(ui, &format!("+{}", p), palette.accent_green);
                        }
                        for &p in &host.removed_ports {
                            badge(ui, &format!("-{}", p), palette.accent_red);
                        }
                    });
                }
                if host.open_ports.is_empty() {
                    ui.label(
                        RichText::new("暂未发现开放端口（可点击上方“深度扫 Top100”）")
                            .size(12.5)
                            .color(palette.text_secondary),
                    );
                } else {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing = Vec2::new(6.0, 6.0);
                        for &port in &host.open_ports {
                            let chip = ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(port.to_string())
                                            .monospace()
                                            .size(12.5)
                                            .strong()
                                            .color(palette.accent),
                                    )
                                    .fill(palette.accent.linear_multiply(0.14))
                                    .stroke(Stroke::new(
                                        1.0_f32,
                                        palette.accent.linear_multiply(0.35),
                                    ))
                                    .rounding(Rounding::same(5.0)),
                                )
                                .on_hover_text(port_tooltip(port));
                            if chip.hovered() {
                                ctx.set_cursor_icon(CursorIcon::PointingHand);
                            }
                            if chip.clicked() {
                                trigger_port_action(host.ip, &host.mac, port, &ssh_cmd);
                                toast_to_set =
                                    Some((format!("已触发 {}:{} 快捷动作", host.ip, port), false));
                            }
                        }
                    });
                }
            });
        });

    if close_drawer {
        app.selected_host = None;
    }

    (toast_to_set, pending_action)
}

fn section_title(ui: &mut egui::Ui, title: &str, palette: ThemePalette) {
    ui.add_space(4.0);
    ui.label(
        RichText::new(title)
            .size(13.0)
            .strong()
            .color(palette.accent),
    );
}

fn kv_row(ui: &mut egui::Ui, key: &str, val: &str, palette: ThemePalette, mono: bool) {
    ui.horizontal_top(|ui| {
        ui.add_sized(
            Vec2::new(84.0, 18.0),
            egui::Label::new(
                RichText::new(key)
                    .size(12.5)
                    .color(palette.text_secondary),
            ),
        );
        let rt = if mono {
            RichText::new(val)
                .monospace()
                .size(12.5)
                .color(palette.text_primary)
        } else {
            RichText::new(val).size(12.5).color(palette.text_primary)
        };
        ui.add(egui::Label::new(rt).wrap());
    });
}

fn badge(ui: &mut egui::Ui, label: &str, color: Color32) {
    egui::Frame::none()
        .fill(color.linear_multiply(0.16))
        .stroke(Stroke::new(1.0_f32, color.linear_multiply(0.45)))
        .rounding(Rounding::same(5.0))
        .inner_margin(egui::Margin::symmetric(5.0, 1.5))
        .show(ui, |ui| {
            ui.label(RichText::new(label).color(color).size(11.0).strong());
        });
}

fn draw_rtt_sparkline(ui: &mut egui::Ui, samples: &[u32], palette: ThemePalette) {
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 44.0), egui::Sense::hover());
    let painter = ui.painter_at(rect);
    painter.rect(
        rect,
        Rounding::same(6.0),
        palette.elevated_bg,
        Stroke::new(1.0_f32, palette.border),
    );

    let max_val = samples.iter().copied().max().unwrap_or(1).max(1) as f32;
    let pad = 6.0;
    let inner = rect.shrink(pad);

    if samples.len() == 1 {
        let y = inner.bottom() - (samples[0] as f32 / max_val) * inner.height() * 0.7;
        painter.circle_filled(Pos2::new(inner.center().x, y), 3.5, palette.accent_green);
    } else {
        let step = inner.width() / (samples.len() - 1) as f32;
        let pts: Vec<Pos2> = samples
            .iter()
            .enumerate()
            .map(|(i, &v)| {
                let x = inner.left() + i as f32 * step;
                let y = inner.bottom() - (v as f32 / max_val) * inner.height() * 0.85;
                Pos2::new(x, y)
            })
            .collect();
        painter.add(egui::Shape::line(
            pts.clone(),
            Stroke::new(2.0_f32, palette.accent_green),
        ));
        if let Some(&last) = pts.last() {
            painter.circle_filled(last, 3.0, palette.accent);
        }
    }

    let last_ms = samples.last().copied().unwrap_or(0);
    let min_ms = samples.iter().copied().min().unwrap_or(0);
    let max_ms = samples.iter().copied().max().unwrap_or(0);
    ui.label(
        RichText::new(format!(
            "当前 {} ms · 最小 {} ms · 最大 {} ms ({} 次采样)",
            last_ms,
            min_ms,
            max_ms,
            samples.len()
        ))
        .size(11.5)
        .color(palette.text_secondary),
    );
}
