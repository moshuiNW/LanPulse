use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub concurrency: usize,
    pub ping_timeout_ms: u32,
    pub tcp_timeout_ms: u64,
    pub resolve_hostname: bool,
    pub detect_os: bool,
    pub exclude_self: bool,
    pub arp_fallback_icmp: bool,
    pub enable_multicast_discovery: bool,
    pub enable_tls_smb_probe: bool,
    pub enable_proxy_check: bool,
    /// Optional read-only SNMP v2c community string (empty = disabled, never guessed).
    pub snmp_community: String,
    /// Auto-rescan interval in seconds when Watch Mode is active.
    pub watch_interval_secs: u64,
    pub watch_sound_alert: bool,
    pub dark_mode: bool,
    pub ssh_cmd_template: String,
    pub custom_cmd_template: String,
    pub custom_ports: String,
    /// Device notes indexed by normalized MAC address (preferred across DHCP IP changes).
    pub notes_by_mac: HashMap<String, String>,
    /// Fallback notes indexed by IPv4 string ONLY when MAC is unavailable (e.g. routed subnets).
    pub notes_by_ip: HashMap<String, String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            concurrency: 128,
            ping_timeout_ms: 260,
            tcp_timeout_ms: 180,
            resolve_hostname: true,
            detect_os: true,
            exclude_self: true,
            arp_fallback_icmp: false,
            enable_multicast_discovery: true,
            enable_tls_smb_probe: true,
            enable_proxy_check: true,
            snmp_community: String::new(),
            watch_interval_secs: 60,
            watch_sound_alert: true,
            dark_mode: true,
            ssh_cmd_template: "ssh root@{ip}".to_string(),
            custom_cmd_template: "nmap -sV {ip}".to_string(),
            custom_ports: "22,80,443,445,3389,5555,8080".to_string(),
            notes_by_mac: HashMap::new(),
            notes_by_ip: HashMap::new(),
        }
    }
}

impl AppConfig {
    pub fn config_path() -> PathBuf {
        // Portable mode: if LanPulse.json already exists next to executable, use it.
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let portable = dir.join("LanPulse.json");
                if portable.exists() {
                    return portable;
                }
            }
        }

        // Standard user config location (%APPDATA%\LanPulse\config.json on Windows)
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("LanPulse").join("config.json");
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("lanpulse")
                .join("config.json");
        }
        PathBuf::from("LanPulse.json")
    }

    pub fn load() -> Self {
        let path = Self::config_path();
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&raw) {
                cfg.concurrency = cfg.concurrency.clamp(16, 256);
                cfg.ping_timeout_ms = cfg.ping_timeout_ms.clamp(80, 2000);
                cfg.tcp_timeout_ms = cfg.tcp_timeout_ms.clamp(50, 1500);
                cfg.watch_interval_secs = cfg.watch_interval_secs.clamp(10, 3600);
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self) {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(path, json);
        }
    }

    /// Reads note: when MAC is known, only trusts MAC-bound notes (prevents stale IP note leaks on DHCP reuse).
    pub fn get_note(&self, mac: &str, ip: Ipv4Addr) -> String {
        if !mac.is_empty() {
            return self.notes_by_mac.get(mac).cloned().unwrap_or_default();
        }
        self.notes_by_ip
            .get(&ip.to_string())
            .cloned()
            .unwrap_or_default()
    }

    /// Saves note: stores exclusively under MAC when available (clearing stale IP fallback),
    /// and under IP only when MAC is absent (routed subnets).
    pub fn set_note(&mut self, mac: &str, ip: Ipv4Addr, note: String) {
        let trimmed = note.trim();
        let ip_key = ip.to_string();
        if !mac.is_empty() {
            if trimmed.is_empty() {
                self.notes_by_mac.remove(mac);
            } else {
                self.notes_by_mac.insert(mac.to_string(), note);
            }
            // Clear any legacy IP-keyed note so a future DHCP tenant on this IP never inherits it
            self.notes_by_ip.remove(&ip_key);
        } else if trimmed.is_empty() {
            self.notes_by_ip.remove(&ip_key);
        } else {
            self.notes_by_ip.insert(ip_key, note);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_note_does_not_leak_across_dhcp_ip_reuse() {
        let mut cfg = AppConfig::default();
        let ip = Ipv4Addr::new(192, 168, 1, 10);
        cfg.set_note("AA:BB:CC:DD:EE:01", ip, "Device A".into());

        // Same device on a new IP keeps its note
        assert_eq!(
            cfg.get_note("AA:BB:CC:DD:EE:01", Ipv4Addr::new(192, 168, 1, 99)),
            "Device A"
        );
        // Different device reusing .10 does NOT inherit Device A's note
        assert_eq!(cfg.get_note("AA:BB:CC:DD:EE:02", ip), "");

        // Routed host without MAC falls back to IP
        let routed_ip = Ipv4Addr::new(10, 20, 30, 40);
        cfg.set_note("", routed_ip, "Remote Server".into());
        assert_eq!(cfg.get_note("", routed_ip), "Remote Server");
    }
}
