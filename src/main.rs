#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod app;
mod cli;
mod config;
mod network;
mod oui;
mod protocols;
mod scanner;
mod ui;

use app::LanPulseApp;
use eframe::egui;
use std::sync::Arc;

fn main() -> eframe::Result<()> {
    if let Some(code) = cli::try_run_cli() {
        std::process::exit(code);
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!("LanPulse v{} — 现代局域网扫描器", env!("CARGO_PKG_VERSION")))
            .with_inner_size([1420.0, 860.0])
            .with_min_inner_size([1060.0, 620.0])
            .with_icon(Arc::new(generate_app_icon())),
        ..Default::default()
    };

    eframe::run_native(
        "LanPulse",
        options,
        Box::new(|cc| Ok(Box::new(LanPulseApp::new(cc)))),
    )
}

/// Generates a crisp 64x64 radar-pulse RGBA icon for runtime window chrome.
fn generate_app_icon() -> egui::IconData {
    let size = 64usize;
    let mut rgba = vec![0u8; size * size * 4];
    let cx = 31.5f32;
    let cy = 31.5f32;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * size + x) * 4;

            let rx = (x as f32 - cx).abs();
            let ry = (y as f32 - cy).abs();
            let corner_r = 14.0f32;
            let half = 30.0f32;
            let qx = (rx - (half - corner_r)).max(0.0);
            let qy = (ry - (half - corner_r)).max(0.0);
            let inside_bg = (qx * qx + qy * qy).sqrt() <= corner_r;

            if !inside_bg {
                continue;
            }

            let mut r = 15u8;
            let mut g = 23u8;
            let mut b = 42u8;
            let a = 255u8;

            if (dist - 21.0).abs() <= 1.7 {
                r = 14;
                g = 165;
                b = 233;
            } else if (dist - 12.5).abs() <= 1.5 {
                r = 56;
                g = 189;
                b = 248;
            } else if dist <= 5.0 {
                r = 16;
                g = 185;
                b = 129;
            } else if dist < 21.0 && dx > 0.0 && dy < 0.0 && (dx + dy).abs() < 4.0 {
                r = 16;
                g = 185;
                b = 129;
            }

            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = a;
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}
