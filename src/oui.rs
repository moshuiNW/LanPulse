/// Offline IEEE/Wireshark OUI vendor lookup supporting both:
/// - v1 format: sorted 24-bit (MA-L) binary table
/// - v2 format ("LPO2"): longest-prefix matching across 36-bit (MA-S), 28-bit (MA-M), and 24-bit (MA-L)
const OUI_DATA: &[u8] = include_bytes!("oui_data.bin");

/// Returns true when the locally administered unicast bit is set (randomized privacy MAC).
pub fn is_locally_administered(mac: [u8; 6]) -> bool {
    (mac[0] & 0x02) != 0 && (mac[0] & 0x01) == 0
}

pub fn lookup_vendor(mac: [u8; 6]) -> String {
    if OUI_DATA.len() >= 16 && &OUI_DATA[0..4] == b"LPO2" {
        if let Some(name) = lookup_v2(OUI_DATA, mac) {
            return name;
        }
    } else if OUI_DATA.len() >= 8 {
        if let Some(name) = lookup_v1(OUI_DATA, mac) {
            return name;
        }
    }

    if is_locally_administered(mac) {
        return "随机 MAC (隐私地址)".to_string();
    }
    String::new()
}

fn lookup_v1(data: &[u8], mac: [u8; 6]) -> Option<String> {
    let num_entries = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let num_names = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let entries_start = 8usize;
    let entries_end = entries_start + num_entries * 5;
    let offsets_start = entries_end;
    let names_start = offsets_start + (num_names + 1) * 4;

    if names_start > data.len() {
        return None;
    }

    let target = [mac[0], mac[1], mac[2]];
    let mut lo = 0usize;
    let mut hi = num_entries;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = entries_start + mid * 5;
        let p = [data[off], data[off + 1], data[off + 2]];
        if p < target {
            lo = mid + 1;
        } else if p > target {
            hi = mid;
        } else {
            let name_id = u16::from_le_bytes([data[off + 3], data[off + 4]]) as usize;
            return read_name(data, offsets_start, names_start, num_names, name_id);
        }
    }
    None
}

/// v2 binary layout ("LPO2"):
/// [0..4]   magic "LPO2"
/// [4..8]   u32 num_24 (MA-L, 5 bytes each: [b0,b1,b2, name_id_lo, name_id_hi])
/// [8..12]  u32 num_28 (MA-M, 6 bytes each: [b0,b1,b2, b3&0xF0, name_id_lo, name_id_hi])
/// [12..16] u32 num_36 (MA-S, 7 bytes each: [b0,b1,b2,b3, b4&0xF0, name_id_lo, name_id_hi])
/// [16..20] u32 num_names
/// followed by sorted 24-bit, 28-bit, 36-bit tables, (num_names+1)*u32 offsets, UTF-8 string pool.
fn lookup_v2(data: &[u8], mac: [u8; 6]) -> Option<String> {
    if data.len() < 20 {
        return None;
    }
    let num_24 = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as usize;
    let num_28 = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let num_36 = u32::from_le_bytes([data[12], data[13], data[14], data[15]]) as usize;
    let num_names = u32::from_le_bytes([data[16], data[17], data[18], data[19]]) as usize;

    let t24_start = 20usize;
    let t28_start = t24_start + num_24 * 5;
    let t36_start = t28_start + num_28 * 6;
    let offsets_start = t36_start + num_36 * 7;
    let names_start = offsets_start + (num_names + 1) * 4;
    if names_start > data.len() {
        return None;
    }

    // 1. Longest prefix first: 36-bit MA-S
    if num_36 > 0 {
        let target = [mac[0], mac[1], mac[2], mac[3], mac[4] & 0xF0];
        if let Some(id) = bsearch_prefix(data, t36_start, num_36, 7, &target) {
            return read_name(data, offsets_start, names_start, num_names, id);
        }
    }
    // 2. 28-bit MA-M
    if num_28 > 0 {
        let target = [mac[0], mac[1], mac[2], mac[3] & 0xF0];
        if let Some(id) = bsearch_prefix(data, t28_start, num_28, 6, &target) {
            return read_name(data, offsets_start, names_start, num_names, id);
        }
    }
    // 3. 24-bit MA-L
    if num_24 > 0 {
        let target = [mac[0], mac[1], mac[2]];
        if let Some(id) = bsearch_prefix(data, t24_start, num_24, 5, &target) {
            return read_name(data, offsets_start, names_start, num_names, id);
        }
    }
    None
}

fn bsearch_prefix(
    data: &[u8],
    start: usize,
    count: usize,
    stride: usize,
    target: &[u8],
) -> Option<usize> {
    let key_len = target.len();
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = start + mid * stride;
        let key = &data[off..off + key_len];
        match key.cmp(target) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let id = u16::from_le_bytes([data[off + key_len], data[off + key_len + 1]]) as usize;
                return Some(id);
            }
        }
    }
    None
}

fn read_name(
    data: &[u8],
    offsets_start: usize,
    names_start: usize,
    num_names: usize,
    name_id: usize,
) -> Option<String> {
    if name_id >= num_names {
        return None;
    }
    let o0 = offsets_start + name_id * 4;
    let o1 = o0 + 4;
    let s0 = u32::from_le_bytes([data[o0], data[o0 + 1], data[o0 + 2], data[o0 + 3]]) as usize;
    let s1 = u32::from_le_bytes([data[o1], data[o1 + 1], data[o1 + 2], data[o1 + 3]]) as usize;
    if names_start + s1 <= data.len() {
        std::str::from_utf8(&data[names_start + s0..names_start + s1])
            .ok()
            .map(|s| s.to_string())
    } else {
        None
    }
}

/// Detects well-known hypervisor/VM/container MAC prefixes for OS fingerprinting.
pub fn virtual_mac_hypervisor(mac: [u8; 6]) -> Option<&'static str> {
    match [mac[0], mac[1], mac[2]] {
        [0x00, 0x50, 0x56] | [0x00, 0x0C, 0x29] | [0x00, 0x05, 0x69] => Some("VMware 虚拟机"),
        [0x00, 0x15, 0x5D] => Some("Hyper-V 虚拟机"),
        [0x08, 0x00, 0x27] => Some("VirtualBox 虚拟机"),
        [0x52, 0x54, 0x00] => Some("QEMU / KVM 虚拟机"),
        [0x00, 0x16, 0x3E] => Some("Xen 虚拟机"),
        [0x00, 0x1C, 0x42] => Some("Parallels 虚拟机"),
        [0x02, 0x42, 0xAC] => Some("Docker 容器"),
        [0xBC, 0x24, 0x11] => Some("Proxmox VE 虚拟机"),
        _ => None,
    }
}

pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_mac() {
        assert_eq!(
            format_mac([0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]),
            "00:1A:2B:3C:4D:5E"
        );
    }

    #[test]
    fn test_virtual_mac_detection() {
        assert_eq!(
            virtual_mac_hypervisor([0x00, 0x50, 0x56, 0x11, 0x22, 0x33]),
            Some("VMware 虚拟机")
        );
        assert_eq!(
            virtual_mac_hypervisor([0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC]),
            Some("QEMU / KVM 虚拟机")
        );
        assert_eq!(
            virtual_mac_hypervisor([0x02, 0x42, 0xAC, 0x11, 0x00, 0x02]),
            Some("Docker 容器")
        );
        assert_eq!(virtual_mac_hypervisor([0xDC, 0xA6, 0x32, 0x01, 0x02, 0x03]), None);
    }

    #[test]
    fn test_lookup_vendor_known_and_randomized() {
        let rpi = lookup_vendor([0xDC, 0xA6, 0x32, 0x01, 0x02, 0x03]);
        assert!(rpi.to_lowercase().contains("raspberry"), "got: {}", rpi);

        let rand_mac = lookup_vendor([0xFE, 0xFF, 0xFE, 0x12, 0x34, 0x56]);
        assert_eq!(rand_mac, "随机 MAC (隐私地址)");
    }

    #[test]
    fn test_lookup_v2_longest_prefix() {
        // Build a synthetic LPO2 buffer with one 24-bit and one 36-bit entry sharing the same OUI
        let mut buf = Vec::new();
        buf.extend_from_slice(b"LPO2");
        buf.extend_from_slice(&1u32.to_le_bytes()); // num_24
        buf.extend_from_slice(&0u32.to_le_bytes()); // num_28
        buf.extend_from_slice(&1u32.to_le_bytes()); // num_36
        buf.extend_from_slice(&2u32.to_le_bytes()); // num_names
        // t24: [AA, BB, CC, name_id=0]
        buf.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0, 0]);
        // t36: [AA, BB, CC, DD, E0, name_id=1]
        buf.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xE0, 1, 0]);
        // offsets: 0, 5, 11
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&5u32.to_le_bytes());
        buf.extend_from_slice(&11u32.to_le_bytes());
        buf.extend_from_slice(b"Base1SubIoT");

        assert_eq!(
            lookup_v2(&buf, [0xAA, 0xBB, 0xCC, 0xDD, 0xE7, 0x11]).as_deref(),
            Some("SubIoT")
        );
        assert_eq!(
            lookup_v2(&buf, [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]).as_deref(),
            Some("Base1")
        );
    }
}
