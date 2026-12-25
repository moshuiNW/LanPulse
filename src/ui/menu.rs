use crate::actions;
use crate::scanner::HostEntry;
use eframe::egui;
use std::net::Ipv4Addr;

pub enum RowAction {
    InspectHost(Ipv4Addr),
    RescanHost(Ipv4Addr),
    DeepScanHost(Ipv4Addr),
    WakeOnLan { ip: Ipv4Addr, mac: String },
}

pub fn port_tooltip(port: u16) -> &'static str {
    match port {
        21 => "FTP — 文件传输服务",
        22 => "SSH — 点击打开终端 SSH",
        23 => "Telnet — 远程终端",
        53 => "DNS — 域名解析服务",
        80 | 8000 | 8080 => "HTTP — 点击在浏览器打开",
        443 | 8443 => "HTTPS — 点击在浏览器打开",
        445 => "SMB — 点击打开网络共享",
        554 => "RTSP — 视频流/摄像头服务",
        1883 => "MQTT — 物联网消息代理",
        3306 => "MySQL — 数据库服务",
        3389 => "RDP — 点击打开远程桌面",
        5000 | 5001 => "Web / NAS 管理端口 — 点击在浏览器打开",
        5555 => "ADB — 点击执行 adb connect",
        5900 => "VNC — 远程桌面服务",
        6379 => "Redis — 内存数据库",
        8006 => "Proxmox VE — 点击在浏览器打开 HTTPS",
        _ => "点击执行快速探测",
    }
}

pub fn trigger_port_action(ip: Ipv4Addr, mac: &str, port: u16, ssh_cmd: &str) {
    match port {
        80 => actions::open_url(&format!("http://{}", ip)),
        443 => actions::open_url(&format!("https://{}", ip)),
        5000 | 8000 | 8080 | 8081 | 8090 | 8123 | 9000 | 9090 => {
            actions::open_url(&format!("http://{}:{}", ip, port))
        }
        5001 | 8006 | 8443 | 9443 => actions::open_url(&format!("https://{}:{}", ip, port)),
        445 => actions::open_smb(ip),
        3389 => actions::launch_rdp(ip),
        22 => actions::launch_terminal_command(ssh_cmd, ip, mac),
        5555 => actions::launch_terminal_command("adb connect {ip}:5555", ip, mac),
        _ => actions::launch_terminal_command(&format!("ping -n 4 {}", ip), ip, mac),
    }
}

pub fn row_context_menu(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    host: &HostEntry,
    ssh_cmd: &str,
    custom_cmd: &str,
    toast: &mut Option<(String, bool)>,
    pending_action: &mut Option<RowAction>,
) {
    let ip = host.ip;
    if ui.button("查看设备详情面板").clicked() {
        *pending_action = Some(RowAction::InspectHost(ip));
        ui.close_menu();
    }
    ui.separator();

    if ui.button(format!("复制 IP ({})", ip)).clicked() {
        ctx.copy_text(ip.to_string());
        *toast = Some((format!("已复制 IP: {}", ip), false));
        ui.close_menu();
    }
    if !host.mac.is_empty() && ui.button(format!("复制 MAC ({})", host.mac)).clicked() {
        ctx.copy_text(host.mac.clone());
        *toast = Some((format!("已复制 MAC: {}", host.mac), false));
        ui.close_menu();
    }
    if ui.button("复制整行摘要").clicked() {
        let ports = host
            .open_ports
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join(",");
        let line = format!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            host.ip, host.os_name, host.hostname, host.mac, host.vendor, ports
        );
        ctx.copy_text(line);
        *toast = Some(("已复制整行信息".to_string(), false));
        ui.close_menu();
    }

    ui.separator();

    if ui.button("重新探测此主机").clicked() {
        *pending_action = Some(RowAction::RescanHost(ip));
        ui.close_menu();
    }
    if ui.button("深度扫描 Top 100 端口").clicked() {
        *pending_action = Some(RowAction::DeepScanHost(ip));
        ui.close_menu();
    }
    if !host.mac.is_empty() && ui.button("网络唤醒 (Wake-on-LAN)").clicked() {
        *pending_action = Some(RowAction::WakeOnLan {
            ip,
            mac: host.mac.clone(),
        });
        ui.close_menu();
    }

    ui.separator();

    if ui.button("浏览器打开 HTTP").clicked() {
        actions::open_url(&format!("http://{}", ip));
        ui.close_menu();
    }
    if ui.button("浏览器打开 HTTPS").clicked() {
        actions::open_url(&format!("https://{}", ip));
        ui.close_menu();
    }
    if ui.button("打开 SMB 共享 (\\\\IP)").clicked() {
        actions::open_smb(ip);
        ui.close_menu();
    }
    if ui.button("远程桌面 (mstsc)").clicked() {
        actions::launch_rdp(ip);
        ui.close_menu();
    }
    if ui.button(format!("终端 SSH ({})", ssh_cmd)).clicked() {
        actions::launch_terminal_command(ssh_cmd, ip, &host.mac);
        ui.close_menu();
    }
    if ui.button("ADB 连接 (IP:5555)").clicked() {
        actions::launch_terminal_command("adb connect {ip}:5555", ip, &host.mac);
        ui.close_menu();
    }
    if ui.button("持续 Ping (ping -t)").clicked() {
        actions::launch_terminal_command("ping -t {ip}", ip, &host.mac);
        ui.close_menu();
    }
    if !custom_cmd.trim().is_empty()
        && custom_cmd.trim() != ssh_cmd.trim()
        && ui.button(format!("自定义命令 ({})", custom_cmd)).clicked()
    {
        actions::launch_terminal_command(custom_cmd, ip, &host.mac);
        ui.close_menu();
    }
}
