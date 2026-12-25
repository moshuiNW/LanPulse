use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;

#[derive(Clone, Debug)]
pub struct NetworkAdapter {
    pub name: String,
    #[allow(dead_code)]
    pub description: String,
    pub ip: Ipv4Addr,
    pub prefix_len: u8,
    pub gateways: Vec<Ipv4Addr>,
    pub is_virtual: bool,
}

impl NetworkAdapter {
    pub fn cidr(&self) -> String {
        let mask = prefix_to_mask(self.prefix_len);
        let net = Ipv4Addr::from(u32::from(self.ip) & mask);
        format!("{}/{}", net, self.prefix_len)
    }

    pub fn display_label(&self) -> String {
        let tag = if self.is_virtual { "[虚拟] " } else { "" };
        format!("{}{}  ({}/{})", tag, self.name, self.ip, self.prefix_len)
    }
}

#[derive(Clone, Debug, Default)]
pub struct NeighborCache {
    /// Cached IPv4 -> MAC entries from OS ARP/neighbor table
    pub ipv4_mac: HashMap<Ipv4Addr, [u8; 6]>,
    /// Cached MAC -> IPv6 addresses from OS IPv6 neighbor table
    pub ipv6_by_mac: HashMap<[u8; 6], Vec<String>>,
}

pub fn prefix_to_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

pub fn is_same_subnet(local_ip: Ipv4Addr, prefix_len: u8, target: Ipv4Addr) -> bool {
    let mask = prefix_to_mask(prefix_len);
    (u32::from(local_ip) & mask) == (u32::from(target) & mask)
}

/// Computes a collision-free hash over the full sorted target list for Diff baseline scoping.
pub fn hash_targets(targets: &[Ipv4Addr]) -> u64 {
    let mut hasher = DefaultHasher::new();
    targets.len().hash(&mut hasher);
    for ip in targets {
        u32::from(*ip).hash(&mut hasher);
    }
    hasher.finish()
}

/// Parses CIDR (`192.168.1.0/24`), short range (`192.168.1.1-254`),
/// full range (`192.168.1.10-192.168.1.50`), single IP, or comma-separated expressions.
pub fn parse_targets(input: &str) -> Result<Vec<Ipv4Addr>, String> {
    const MAX_HOSTS: usize = 65_536;
    let mut results = Vec::new();

    for raw_part in input.split(|c| c == ',' || c == ';' || c == ' ') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }

        if let Some((ip_str, prefix_str)) = part.split_once('/') {
            let base_ip: Ipv4Addr = ip_str
                .trim()
                .parse()
                .map_err(|_| format!("无效 IP 地址: {}", ip_str))?;
            let prefix: u8 = prefix_str
                .trim()
                .parse()
                .map_err(|_| format!("无效掩码长度: /{}", prefix_str))?;
            if prefix > 32 {
                return Err(format!("掩码长度超出范围 (0-32): /{}", prefix));
            }
            if prefix < 16 {
                return Err("单次扫描范围过大（最小支持 /16，最多 65536 个地址）".to_string());
            }

            let mask = prefix_to_mask(prefix);
            let net = u32::from(base_ip) & mask;
            let broadcast = net | !mask;
            let (start, end) = if prefix >= 31 {
                (net, broadcast)
            } else {
                (net + 1, broadcast - 1)
            };

            let count = (end - start) as usize + 1;
            if results.len() + count > MAX_HOSTS {
                return Err(format!("目标 IP 总数超过上限 ({})", MAX_HOSTS));
            }
            for addr in start..=end {
                results.push(Ipv4Addr::from(addr));
            }
        } else if let Some((left, right)) = part.split_once('-') {
            let start_ip: Ipv4Addr = left
                .trim()
                .parse()
                .map_err(|_| format!("无效起始 IP: {}", left))?;
            let end_ip: Ipv4Addr = if right.contains('.') {
                right
                    .trim()
                    .parse()
                    .map_err(|_| format!("无效结束 IP: {}", right))?
            } else {
                let last_octet: u8 = right
                    .trim()
                    .parse()
                    .map_err(|_| format!("无效结束段: {}", right))?;
                let octs = start_ip.octets();
                Ipv4Addr::new(octs[0], octs[1], octs[2], last_octet)
            };

            let start = u32::from(start_ip);
            let end = u32::from(end_ip);
            if end < start {
                return Err(format!("结束 IP 不能小于起始 IP: {}", part));
            }
            let count = (end - start) as usize + 1;
            if results.len() + count > MAX_HOSTS {
                return Err(format!("目标 IP 总数超过上限 ({})", MAX_HOSTS));
            }
            for addr in start..=end {
                results.push(Ipv4Addr::from(addr));
            }
        } else {
            let ip: Ipv4Addr = part
                .parse()
                .map_err(|_| format!("无法解析目标: {}", part))?;
            if results.len() + 1 > MAX_HOSTS {
                return Err(format!("目标 IP 总数超过上限 ({})", MAX_HOSTS));
            }
            results.push(ip);
        }
    }

    if results.is_empty() {
        return Err("请输入有效的 IP、范围或 CIDR 网段".to_string());
    }

    results.sort_unstable();
    results.dedup();
    Ok(results)
}

#[cfg(windows)]
pub fn list_adapters() -> Vec<NetworkAdapter> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, GAA_FLAG_INCLUDE_PREFIX,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, SOCKADDR_IN};

    unsafe fn pwstr_to_string(ptr: *const u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let mut len = 0usize;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        OsString::from_wide(slice).to_string_lossy().into_owned()
    }

    let mut adapters = Vec::new();
    let flags = GAA_FLAG_INCLUDE_PREFIX | GAA_FLAG_INCLUDE_GATEWAYS;
    let mut buf_len: u32 = 32 * 1024;
    let mut buf = vec![0u8; buf_len as usize];

    unsafe {
        let mut ret = GetAdaptersAddresses(
            AF_INET as u32,
            flags,
            std::ptr::null_mut(),
            buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
            &mut buf_len,
        );
        if ret == ERROR_BUFFER_OVERFLOW {
            buf.resize(buf_len as usize, 0);
            ret = GetAdaptersAddresses(
                AF_INET as u32,
                flags,
                std::ptr::null_mut(),
                buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH,
                &mut buf_len,
            );
        }
        if ret != NO_ERROR {
            return adapters;
        }

        let mut curr = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !curr.is_null() {
            let a = &*curr;
            if a.OperStatus == IfOperStatusUp {
                let name = pwstr_to_string(a.FriendlyName);
                let description = pwstr_to_string(a.Description);
                let desc_lower = format!("{} {}", name, description).to_lowercase();
                let is_virtual = [
                    "vmware",
                    "virtual",
                    "vbox",
                    "hyper-v",
                    "wsl",
                    "vethernet",
                    "loopback",
                    "tap-",
                    "wireguard",
                    "tailscale",
                    "zerotier",
                    "wintun",
                    "openvpn",
                    "docker",
                    "npcap",
                    "hamachi",
                    "radmin",
                    "clash",
                    "mihomo",
                    "sing-box",
                    "utun",
                    "nordlynx",
                    "anyconnect",
                ]
                .iter()
                .any(|kw| desc_lower.contains(kw));

                let mut gateways = Vec::new();
                let mut gw = a.FirstGatewayAddress;
                while !gw.is_null() {
                    let g = &*gw;
                    if !g.Address.lpSockaddr.is_null()
                        && (*g.Address.lpSockaddr).sa_family == AF_INET
                    {
                        let sa = &*(g.Address.lpSockaddr as *const SOCKADDR_IN);
                        let octets = sa.sin_addr.S_un.S_addr.to_ne_bytes();
                        let gw_ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
                        if !gw_ip.is_unspecified() && !gateways.contains(&gw_ip) {
                            gateways.push(gw_ip);
                        }
                    }
                    gw = g.Next;
                }

                let mut unicast = a.FirstUnicastAddress;
                while !unicast.is_null() {
                    let u = &*unicast;
                    if !u.Address.lpSockaddr.is_null()
                        && (*u.Address.lpSockaddr).sa_family == AF_INET
                    {
                        let sa = &*(u.Address.lpSockaddr as *const SOCKADDR_IN);
                        let octets = sa.sin_addr.S_un.S_addr.to_ne_bytes();
                        let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
                        if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
                            let prefix_len =
                                if u.OnLinkPrefixLength == 0 || u.OnLinkPrefixLength > 32 {
                                    24
                                } else {
                                    u.OnLinkPrefixLength
                                };
                            adapters.push(NetworkAdapter {
                                name: name.clone(),
                                description: description.clone(),
                                ip,
                                prefix_len,
                                gateways: gateways.clone(),
                                is_virtual,
                            });
                        }
                    }
                    unicast = u.Next;
                }
            }
            curr = a.Next;
        }
    }

    // Physical adapters first, then by name
    adapters.sort_by(|a, b| a.is_virtual.cmp(&b.is_virtual).then(a.name.cmp(&b.name)));
    adapters
}

#[cfg(not(windows))]
pub fn list_adapters() -> Vec<NetworkAdapter> {
    vec![NetworkAdapter {
        name: "Default LAN".to_string(),
        description: "Fallback Adapter".to_string(),
        ip: Ipv4Addr::new(192, 168, 1, 100),
        prefix_len: 24,
        gateways: vec![Ipv4Addr::new(192, 168, 1, 1)],
        is_virtual: false,
    }]
}

/// Reads the Windows OS neighbor cache (IPv4 ARP + IPv6 NDP) via `GetIpNetTable2`.
/// Enables MAC-correlated IPv6 display and passive discovery of hosts that block ICMP/TCP.
#[cfg(windows)]
pub fn read_neighbor_cache() -> NeighborCache {
    use std::net::Ipv6Addr;
    use windows_sys::Win32::Foundation::NO_ERROR;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpNetTable2, MIB_IPNET_ROW2, MIB_IPNET_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, NlnsPermanent, NlnsReachable, NlnsStale,
    };

    let mut cache = NeighborCache::default();
    let mut table_ptr: *mut MIB_IPNET_TABLE2 = std::ptr::null_mut();

    unsafe {
        if GetIpNetTable2(AF_UNSPEC, &mut table_ptr) != NO_ERROR || table_ptr.is_null() {
            return cache;
        }

        let num = (*table_ptr).NumEntries as usize;
        let rows_ptr = (*table_ptr).Table.as_ptr();
        for i in 0..num {
            let row: &MIB_IPNET_ROW2 = &*rows_ptr.add(i);
            if row.PhysicalAddressLength != 6 {
                continue;
            }
            let state = row.State;
            if state != NlnsReachable && state != NlnsStale && state != NlnsPermanent {
                continue;
            }
            let mac = [
                row.PhysicalAddress[0],
                row.PhysicalAddress[1],
                row.PhysicalAddress[2],
                row.PhysicalAddress[3],
                row.PhysicalAddress[4],
                row.PhysicalAddress[5],
            ];
            if mac == [0u8; 6] || mac == [0xFFu8; 6] || (mac[0] & 0x01) != 0 {
                continue;
            }

            let family = row.Address.si_family;
            if family == AF_INET {
                let octets = row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                let ip = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
                if !ip.is_multicast() && !ip.is_broadcast() && !ip.is_unspecified() {
                    cache.ipv4_mac.entry(ip).or_insert(mac);
                }
            } else if family == AF_INET6 {
                let bytes = row.Address.Ipv6.sin6_addr.u.Byte;
                let ip6 = Ipv6Addr::from(bytes);
                if !ip6.is_multicast() && !ip6.is_loopback() && !ip6.is_unspecified() {
                    let s = ip6.to_string();
                    let list = cache.ipv6_by_mac.entry(mac).or_default();
                    if !list.contains(&s) && list.len() < 3 {
                        list.push(s);
                    }
                }
            }
        }
        FreeMibTable(table_ptr as *const _);
    }

    cache
}

#[cfg(not(windows))]
pub fn read_neighbor_cache() -> NeighborCache {
    NeighborCache::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prefix_to_mask() {
        assert_eq!(prefix_to_mask(0), 0);
        assert_eq!(prefix_to_mask(24), 0xFFFF_FF00);
        assert_eq!(prefix_to_mask(32), u32::MAX);
    }

    #[test]
    fn test_is_same_subnet() {
        let local = Ipv4Addr::new(192, 168, 10, 5);
        assert!(is_same_subnet(local, 24, Ipv4Addr::new(192, 168, 10, 254)));
        assert!(!is_same_subnet(local, 24, Ipv4Addr::new(192, 168, 11, 1)));
        assert!(is_same_subnet(local, 16, Ipv4Addr::new(192, 168, 99, 1)));
    }

    #[test]
    fn test_hash_targets_distinguishes_middle_elements() {
        let a = vec![
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(192, 168, 1, 10),
        ];
        let b = vec![
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(192, 168, 1, 10),
        ];
        assert_ne!(hash_targets(&a), hash_targets(&b));
    }

    #[test]
    fn test_parse_targets_cidr_and_ranges() {
        let cidr = parse_targets("192.168.1.0/30").unwrap();
        assert_eq!(
            cidr,
            vec![Ipv4Addr::new(192, 168, 1, 1), Ipv4Addr::new(192, 168, 1, 2)]
        );

        let short = parse_targets("10.0.0.10-12").unwrap();
        assert_eq!(short.len(), 3);
        assert_eq!(short[0], Ipv4Addr::new(10, 0, 0, 10));
        assert_eq!(short[2], Ipv4Addr::new(10, 0, 0, 12));

        let mixed = parse_targets("10.0.0.2, 10.0.0.1, 10.0.0.2").unwrap();
        assert_eq!(
            mixed,
            vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)]
        );

        assert!(parse_targets("10.0.0.0/8").is_err());
        assert!(parse_targets("10.0.0.5-10.0.0.1").is_err());
        assert!(parse_targets("").is_err());
    }
}
