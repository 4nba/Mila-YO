/// Resolves the effective Autopilot network-profile key.
///
/// `auto` (or empty) detects the current network: Wi-Fi SSID (`wifi:<ssid>`) or the physical
/// uplink alias + default gateway (`lan:<alias>:<gateway>`). Any explicit value is used verbatim
/// so CLI users can still pin a custom profile key.
pub fn resolve_network_key(configured: &str) -> String {
    let trimmed = configured.trim();
    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("auto") {
        return trimmed.to_owned();
    }
    detect_network_key().unwrap_or_else(|| "default".to_owned())
}

/// Current network profile key; `None` when no active uplink could be detected.
pub fn detect_network_key() -> Option<String> {
    #[cfg(windows)]
    {
        if let Some(ssid) = win::current_wifi_ssid() {
            return Some(format!("wifi:{}", sanitize_key_part(&ssid)));
        }
        if let Some(uplink) = win::physical_uplink_key() {
            return Some(format!("lan:{}", sanitize_key_part(&uplink)));
        }
        None
    }
    #[cfg(not(windows))]
    {
        None
    }
}

pub fn sanitize_key_part(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(64));
    let mut last_sep = false;
    for ch in raw.trim().chars() {
        let ch = ch.to_ascii_lowercase();
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ':') {
            out.push(ch);
            last_sep = false;
        } else if !last_sep && !out.is_empty() {
            out.push('_');
            last_sep = true;
        }
        if out.len() >= 64 {
            break;
        }
    }
    out.trim_matches('_').to_owned()
}

#[cfg(windows)]
mod win {
    use std::net::Ipv4Addr;

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIfEntry2, GetIpForwardTable, MIB_IF_ROW2, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::NetworkManagement::WiFi::{
        WLAN_CONNECTION_ATTRIBUTES, WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WlanCloseHandle,
        WlanEnumInterfaces, WlanFreeMemory, WlanOpenHandle, WlanQueryInterface,
        wlan_interface_state_connected, wlan_intf_opcode_current_connection,
    };

    fn decode_utf16_z(buf: &[u16]) -> String {
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    /// Returns the SSID of the first connected WLAN interface (works without elevation).
    pub fn current_wifi_ssid() -> Option<String> {
        unsafe {
            let mut negotiated: u32 = 0;
            let mut handle = windows_sys::Win32::Foundation::HANDLE::default();
            if WlanOpenHandle(2, std::ptr::null(), &mut negotiated, &mut handle) != 0 {
                return None;
            }
            let mut list_ptr: *mut WLAN_INTERFACE_INFO_LIST = std::ptr::null_mut();
            let rc = WlanEnumInterfaces(handle, std::ptr::null(), &mut list_ptr);
            if rc != 0 || list_ptr.is_null() {
                WlanCloseHandle(handle, std::ptr::null());
                return None;
            }
            let count = (*list_ptr).dwNumberOfItems as usize;
            let first = std::ptr::addr_of!((*list_ptr).InterfaceInfo) as *const WLAN_INTERFACE_INFO;
            let mut ssid_found: Option<String> = None;
            for i in 0..count {
                let info = &*first.add(i);
                if info.isState != wlan_interface_state_connected {
                    continue;
                }
                let mut data_size: u32 = 0;
                let mut data: *mut core::ffi::c_void = std::ptr::null_mut();
                let qrc = WlanQueryInterface(
                    handle,
                    &info.InterfaceGuid,
                    wlan_intf_opcode_current_connection,
                    std::ptr::null(),
                    &mut data_size,
                    &mut data,
                    std::ptr::null_mut(),
                );
                if qrc == 0 && !data.is_null() {
                    let attrs = &*(data as *const WLAN_CONNECTION_ATTRIBUTES);
                    let ssid = &attrs.wlanAssociationAttributes.dot11Ssid;
                    let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
                    if len > 0 {
                        let text = String::from_utf8_lossy(&ssid.ucSSID[..len])
                            .trim()
                            .to_owned();
                        if !text.is_empty() {
                            ssid_found = Some(text);
                        }
                    }
                    WlanFreeMemory(data);
                }
                if ssid_found.is_some() {
                    break;
                }
            }
            WlanFreeMemory(list_ptr.cast());
            WlanCloseHandle(handle, std::ptr::null());
            ssid_found
        }
    }

    fn read_ipv4_forward_rows() -> Vec<MIB_IPFORWARDROW> {
        const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
        let mut size: u32 = 0;
        unsafe {
            if GetIpForwardTable(std::ptr::null_mut(), &mut size, 0) != ERROR_INSUFFICIENT_BUFFER
                || size == 0
            {
                return Vec::new();
            }
            let mut buf = vec![0u8; size as usize];
            let table_ptr = buf.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>();
            if GetIpForwardTable(table_ptr, &mut size, 0) != 0 {
                return Vec::new();
            }
            let count = (*table_ptr).dwNumEntries as usize;
            let first_row = std::ptr::addr_of!((*table_ptr).table) as *const MIB_IPFORWARDROW;
            let mut rows = Vec::with_capacity(count);
            for i in 0..count {
                rows.push(std::ptr::read_unaligned(first_row.add(i)));
            }
            rows
        }
    }

    /// Builds `<adapter alias>:<default gateway>` for the current best physical IPv4 uplink,
    /// skipping virtual/VPN TUN adapters so activating Mila YO TUN does not trigger a rescan loop.
    pub fn physical_uplink_key() -> Option<String> {
        let if_index = crate::tun_win::detect_physical_if_index().ok()?;
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceIndex = if_index;
        let alias = if unsafe { GetIfEntry2(&mut row) } == 0 && row.OperStatus == IfOperStatusUp {
            decode_utf16_z(&row.Alias)
        } else {
            String::new()
        };
        if alias.is_empty() {
            return None;
        }
        let gateway = read_ipv4_forward_rows()
            .into_iter()
            .filter(|r| {
                r.dwForwardDest == 0 && r.dwForwardMask == 0 && r.dwForwardIfIndex == if_index
            })
            .min_by_key(|r| r.dwForwardMetric1)
            .map(|r| Ipv4Addr::from(u32::from_be(r.dwForwardNextHop)).to_string())
            .unwrap_or_else(|| "nogw".to_owned());
        Some(format!("{alias}:{gateway}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_network_key_is_preserved() {
        assert_eq!(resolve_network_key("home-wifi"), "home-wifi");
        assert_eq!(resolve_network_key("  AS12389  "), "AS12389");
    }

    #[test]
    fn sanitize_key_part_normalizes_separators_and_length() {
        assert_eq!(sanitize_key_part("  My Wi-Fi / 5G  "), "my_wi-fi_5g");
        assert_eq!(sanitize_key_part("a\tb\nc"), "a_b_c");
        assert!(sanitize_key_part("").is_empty());
        assert!(sanitize_key_part(&"x".repeat(200)).len() <= 64);
    }

    #[test]
    fn auto_key_is_never_empty_and_store_safe() {
        let key = resolve_network_key("auto");
        assert!(!key.is_empty());
        assert!(!key.contains('\t') && !key.contains('\n') && !key.contains(' '));
        eprintln!("detected network key: {key}");
        let key2 = resolve_network_key("");
        assert!(!key2.is_empty());
    }
}
