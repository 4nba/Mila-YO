#![cfg(windows)]

use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use vela_awg::AwgTunnelConfig;
use vela_tun::{TunRouterConfig, TunSharedContext, TunWarpMode, run_tun_packet_router};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetBestInterface, GetIfEntry2, GetIpForwardTable, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211,
    IF_TYPE_PPP, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IF_TYPE_WWANPP, IF_TYPE_WWANPP2,
    MIB_IF_ROW2, MIB_IPFORWARDROW, MIB_IPFORWARDTABLE,
};
use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows_sys::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR, setsockopt,
};

use crate::awg_conf::{
    build_warp_config_from_identity, parse_awg_conf_file, resolve_awg_endpoints,
};
use crate::doctor::find_wintun_dll;
use crate::guard;

/// Local IPv4 assigned to the Windows Wintun adapter (matches `vela-tun` smoltcp `10.10.10.2/30`).
pub const WINTUN_CLIENT_IPV4: Ipv4Addr = Ipv4Addr::new(10, 10, 10, 1);
/// Virtual gateway IP inside `vela-tun` (`smoltcp` AnyIP interface).
pub const WINTUN_GATEWAY_IPV4: Ipv4Addr = Ipv4Addr::new(10, 10, 10, 2);
pub const WINTUN_NETMASK_IPV4: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
/// Local IPv6 ULA assigned to the Wintun adapter (matches `vela-tun` `tun_client_v6`).
pub const WINTUN_CLIENT_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x7665, 0x6c61, 0, 0, 0, 0, 1);
/// Virtual IPv6 gateway inside `vela-tun` (`smoltcp` AnyIP interface).
pub const WINTUN_GATEWAY_IPV6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x7665, 0x6c61, 0, 0, 0, 0, 2);
pub const WINTUN_PREFIX_LEN_IPV6: u8 = 126;
/// Adapter name without spaces so Windows `netsh` never hits quoting edge cases.
pub const DEFAULT_ADAPTER_NAME: &str = "MilaYO";

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const V4_ROUTE_PREFIXES: &[&str] = &["0.0.0.0/1", "128.0.0.0/1"];
const V6_ROUTE_PREFIXES: &[&str] = &["::/1", "8000::/1"];

/// Route list tracked in the guard file and removed on stop / crash recovery.
pub fn installed_route_specs() -> Vec<guard::RouteSpec> {
    let mut routes = Vec::new();
    for prefix in V4_ROUTE_PREFIXES {
        routes.push(guard::RouteSpec {
            family: "ipv4".to_owned(),
            prefix: (*prefix).to_owned(),
            if_index: None,
        });
    }
    routes.push(guard::RouteSpec {
        family: "ipv4".to_owned(),
        prefix: format!("{}/32", vela_dns::VIRTUAL_TUN_DNS_V4),
        if_index: None,
    });
    for prefix in V6_ROUTE_PREFIXES {
        routes.push(guard::RouteSpec {
            family: "ipv6".to_owned(),
            prefix: (*prefix).to_owned(),
            if_index: None,
        });
    }
    routes.push(guard::RouteSpec {
        family: "ipv6".to_owned(),
        prefix: format!("{}/128", vela_dns::VIRTUAL_TUN_DNS_V6),
        if_index: None,
    });
    routes
}

/// Verifies the embedded Authenticode signature of a PE file (trusted chain, not revoked).
pub fn verify_authenticode(path: &Path) -> bool {
    use windows_sys::Win32::Security::WinTrust::{
        WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
        WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
        WinVerifyTrust,
    };

    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
    file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
    file_info.pcwszFilePath = wide_path.as_ptr();
    let mut data: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous.pFile = &mut file_info;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status =
        unsafe { WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast()) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(std::ptr::null_mut(), &mut action, (&raw mut data).cast());
    }
    status == 0
}

static PHYSICAL_IF_INDEX: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunMode {
    /// Local DPI desynchronization + Smart-DNS + Telegram WS (no WARP tunnel).
    Dpi,
    /// Hybrid: YouTube/fast sites via DPI, blocked services & Telegram VoIP via WARP AWG.
    Hybrid,
    /// Full L3 tunnel over WARP / AmneziaWG.
    Warp,
}

impl TunMode {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dpi" => Ok(Self::Dpi),
            "hybrid" | "split" => Ok(Self::Hybrid),
            "warp" | "awg" | "full" => Ok(Self::Warp),
            other => bail!("invalid --tun-mode '{other}' (expected: dpi | hybrid | warp)"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dpi => "dpi",
            Self::Hybrid => "hybrid",
            Self::Warp => "warp",
        }
    }

    pub fn to_vela_warp_mode(self) -> TunWarpMode {
        match self {
            Self::Dpi => TunWarpMode::Disabled,
            Self::Hybrid => TunWarpMode::SelectiveSplit,
            Self::Warp => TunWarpMode::FullTunnel,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunWinConfig {
    pub mode: TunMode,
    pub adapter_name: String,
    pub mtu: usize,
    pub wintun_dll: Option<PathBuf>,
    pub awg_conf: Option<PathBuf>,
    pub custom_warp_split_domains: Vec<String>,
    pub custom_bypass_domains: Vec<String>,
}

impl Default for TunWinConfig {
    fn default() -> Self {
        Self {
            mode: TunMode::Hybrid,
            adapter_name: DEFAULT_ADAPTER_NAME.to_owned(),
            mtu: 1280,
            wintun_dll: None,
            awg_conf: None,
            custom_warp_split_domains: Vec::new(),
            custom_bypass_domains: Vec::new(),
        }
    }
}

fn decode_utf16_z(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[derive(Debug, Clone)]
struct InterfaceMeta {
    alias: String,
    description: String,
    if_type: u32,
    oper_up: bool,
}

fn query_interface_meta(if_index: u32) -> Option<InterfaceMeta> {
    let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = if_index;
    let rc = unsafe { GetIfEntry2(&mut row) };
    if rc != 0 {
        return None;
    }
    Some(InterfaceMeta {
        alias: decode_utf16_z(&row.Alias),
        description: decode_utf16_z(&row.Description),
        if_type: row.Type,
        oper_up: row.OperStatus == IfOperStatusUp,
    })
}

fn is_virtual_or_vpn_interface(meta: &InterfaceMeta) -> bool {
    if meta.if_type == IF_TYPE_SOFTWARE_LOOPBACK || meta.if_type == IF_TYPE_TUNNEL {
        return true;
    }
    let combined = format!(
        "{} {}",
        meta.alias.to_ascii_lowercase(),
        meta.description.to_ascii_lowercase()
    );
    // Keep this list specific to known virtual/VPN adapters. Generic substrings like
    // "miniport"/"vpn"/"bluetooth" wrongly matched real uplinks (PPPoE "WAN Miniport (PPPOE)",
    // USB/Bluetooth tethering), which broke IP_UNICAST_IF binding on those networks.
    const VIRTUAL_MARKERS: &[&str] = &[
        "wintun",
        "wireguard",
        "amnezia",
        "mihomo",
        "meta tunnel",
        "tailscale",
        "milayo",
        "mila yo",
        "clash",
        "sing-box",
        "hyper-v",
        "vethernet",
        "wsl",
        "vmware",
        "virtualbox",
        "vbox",
        "tap-windows",
        "openvpn",
        "zerotier",
        "radmin",
        "hamachi",
        "loopback",
        "teredo",
        "isatap",
        "wan miniport (ip)",
        "wan miniport (ipv6)",
        "wan miniport (l2tp)",
        "wan miniport (pptp)",
        "wan miniport (sstp)",
        "wan miniport (ikev2)",
        "kernel debugger",
    ];
    VIRTUAL_MARKERS.iter().any(|m| combined.contains(m))
}

fn interface_rank(if_type: u32) -> u8 {
    match if_type {
        IF_TYPE_ETHERNET_CSMACD
        | IF_TYPE_IEEE80211
        | IF_TYPE_PPP
        | IF_TYPE_WWANPP
        | IF_TYPE_WWANPP2 => 0,
        _ => 1,
    }
}

pub(crate) fn read_ipv4_forward_rows() -> Vec<MIB_IPFORWARDROW> {
    let mut size: u32 = 0;
    let rc = unsafe { GetIpForwardTable(std::ptr::null_mut(), &mut size, 0) };
    if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
        return Vec::new();
    }
    let mut buf = vec![0u8; size as usize];
    let table_ptr = buf.as_mut_ptr().cast::<MIB_IPFORWARDTABLE>();
    let rc2 = unsafe { GetIpForwardTable(table_ptr, &mut size, 0) };
    if rc2 != 0 {
        return Vec::new();
    }
    let count = unsafe { (*table_ptr).dwNumEntries as usize };
    let first_row = unsafe { std::ptr::addr_of!((*table_ptr).table) as *const MIB_IPFORWARDROW };
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        rows.push(unsafe { std::ptr::read_unaligned(first_row.add(i)) });
    }
    rows
}

/// Detects other active VPN/TUN adapters currently holding global split-default routes
/// (`0.0.0.0/1`, `0.0.0.0/2`, `128.0.0.0/1`), e.g. Clash Verge (`Mihomo`), AmneziaVPN, WireGuard.
pub fn detect_conflicting_tun_adapters() -> Vec<String> {
    let rows = read_ipv4_forward_rows();
    let mut seen = HashSet::new();
    let mut conflicts = Vec::new();
    // Masks in network byte order (`u32::from_ne_bytes`):
    // /1 -> 128.0.0.0, /2 -> 192.0.0.0
    let mask_1 = u32::from_ne_bytes([128, 0, 0, 0]);
    let mask_2 = u32::from_ne_bytes([192, 0, 0, 0]);
    let dest_0 = 0u32;
    let dest_128 = u32::from_ne_bytes([128, 0, 0, 0]);

    for row in rows {
        let is_split_default = (row.dwForwardMask == mask_1
            && (row.dwForwardDest == dest_0 || row.dwForwardDest == dest_128))
            || (row.dwForwardMask == mask_2 && row.dwForwardDest == dest_0);
        if !is_split_default || !seen.insert(row.dwForwardIfIndex) {
            continue;
        }
        let Some(meta) = query_interface_meta(row.dwForwardIfIndex) else {
            continue;
        };
        if !meta.oper_up {
            continue;
        }
        let alias_lower = meta.alias.to_ascii_lowercase();
        if alias_lower.starts_with("milayo") || alias_lower.starts_with("mila yo") {
            continue;
        }
        if is_virtual_or_vpn_interface(&meta) {
            let label = if meta.description.is_empty() || meta.description == meta.alias {
                meta.alias
            } else {
                format!("{} ({})", meta.alias, meta.description)
            };
            conflicts.push(label);
        }
    }
    conflicts
}

/// Detects the Windows physical uplink interface index BEFORE adding Wintun split-default routes.
///
/// Scans IPv4 default routes (`0.0.0.0/0`) via `GetIpForwardTable` + `GetIfEntry2` so virtual VPN
/// adapters (Mihomo/Clash, Tailscale, Amnezia, Hyper-V) are never selected as the physical uplink.
pub fn detect_physical_if_index() -> Result<u32> {
    // 1. Ask the routing table which interface actually reaches the internet. Accept it when it
    //    is a real physical/PPPoE/WWAN/tethering uplink (not another VPN/TUN adapter).
    let dest_ip = u32::from_ne_bytes(Ipv4Addr::new(1, 1, 1, 1).octets());
    let mut best_if_index: u32 = 0;
    let best_status = unsafe { GetBestInterface(dest_ip, &mut best_if_index) };
    if best_status == 0
        && best_if_index != 0
        && let Some(meta) = query_interface_meta(best_if_index)
        && meta.oper_up
        && !is_virtual_or_vpn_interface(&meta)
    {
        info!(
            if_index = best_if_index,
            alias = %meta.alias,
            if_type = meta.if_type,
            "Detected physical uplink interface via GetBestInterface"
        );
        return Ok(best_if_index);
    }

    // 2. Best route is virtual (e.g. Clash/Mihomo TUN active): pick the best default-route
    //    interface that looks like a real uplink.
    let rows = read_ipv4_forward_rows();
    let mut best_physical: Option<(u8, u32, u32, String)> = None; // (rank, metric, if_index, alias)

    for row in rows {
        if row.dwForwardDest != 0 || row.dwForwardMask != 0 || row.dwForwardIfIndex == 0 {
            continue;
        }
        let Some(meta) = query_interface_meta(row.dwForwardIfIndex) else {
            continue;
        };
        if !meta.oper_up || is_virtual_or_vpn_interface(&meta) {
            continue;
        }
        let rank = interface_rank(meta.if_type);
        let metric = row.dwForwardMetric1;
        let replace = match best_physical.as_ref() {
            None => true,
            Some((b_rank, b_metric, _, _)) => (rank, metric) < (*b_rank, *b_metric),
        };
        if replace {
            best_physical = Some((rank, metric, row.dwForwardIfIndex, meta.alias));
        }
    }

    if let Some((_, metric, if_index, alias)) = best_physical {
        info!(if_index, %alias, metric, "Detected physical uplink interface from default routes");
        return Ok(if_index);
    }

    if best_status == 0 && best_if_index != 0 {
        return Ok(best_if_index);
    }
    Err(anyhow!(
        "GetBestInterface(1.1.1.1) failed with Win32 error {best_status} (no active uplink?)"
    ))
}

/// Winsock physical-interface socket protector (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`).
///
/// Prevents outbound sockets created by `vela-dpi`, `vela-dns`, `vela-awg`, `vela-tun`,
/// and `usque-masque` from looping back into the Wintun adapter once `0.0.0.0/1` and `128.0.0.0/1` are active.
pub fn win_socket_protector(raw_sock: u64, is_ipv6: bool) -> bool {
    let if_index = PHYSICAL_IF_INDEX.load(Ordering::Acquire);
    if if_index == 0 {
        return true;
    }
    if is_ipv6 {
        // Windows `IPV6_UNICAST_IF` expects the interface index in host byte order.
        let rc = unsafe {
            setsockopt(
                raw_sock as SOCKET,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                (&raw const if_index).cast(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            debug!(if_index, "IPV6_UNICAST_IF failed (host may be IPv4-only)");
        }
        true
    } else {
        // Windows `IP_UNICAST_IF` requires the interface index in network byte order (big-endian)!
        let if_index_be = if_index.to_be();
        let rc = unsafe {
            setsockopt(
                raw_sock as SOCKET,
                IPPROTO_IP,
                IP_UNICAST_IF,
                (&raw const if_index_be).cast(),
                std::mem::size_of::<u32>() as i32,
            )
        };
        rc != SOCKET_ERROR
    }
}

pub fn install_socket_protectors(if_index: u32) {
    PHYSICAL_IF_INDEX.store(if_index, Ordering::Release);
    vela_dpi::set_win_socket_protector(Some(win_socket_protector));
    vela_awg::set_win_socket_protector(Some(win_socket_protector));
    usque_masque::set_win_socket_protector(Some(win_socket_protector));
}

pub fn clear_socket_protectors() {
    vela_dpi::set_win_socket_protector(None);
    vela_awg::set_win_socket_protector(None);
    usque_masque::set_win_socket_protector(None);
    PHYSICAL_IF_INDEX.store(0, Ordering::Release);
}

fn run_hidden_command(program: &str, args: &[&str]) -> Result<std::process::Output> {
    Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("failed to spawn {program} {}", args.join(" ")))
}

fn looks_like_netsh_error(stdout: &str) -> bool {
    let lower = stdout.to_lowercase();
    [
        "не является правильным",
        "недопустимый синтаксис",
        "параметр задан неверно",
        "синтаксическая ошибка",
        "использование:",
        "is not a valid argument",
        "invalid syntax",
        "the syntax of the command",
        "incorrect parameter",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

pub(crate) fn run_netsh(args: &[&str]) -> Result<()> {
    let out = run_hidden_command("netsh", args)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    // netsh can exit with code 0 even when it prints a syntax error, so check stdout too.
    if !out.status.success() || looks_like_netsh_error(&stdout) {
        bail!(
            "netsh {} failed (exit={:?}): {} {}",
            args.join(" "),
            out.status.code(),
            stdout.trim(),
            stderr.trim()
        );
    }
    Ok(())
}

fn flush_dns_cache() {
    if let Err(err) = run_hidden_command("ipconfig", &["/flushdns"]) {
        debug!(%err, "ipconfig /flushdns failed");
    }
}

fn configure_wintun_interface(adapter_index: u32, adapter_name: &str, mtu: usize) -> Result<()> {
    let name_arg = format!("name={adapter_index}");
    let iface_arg = format!("interface={adapter_index}");
    let name_fallback = format!("name={adapter_name}");
    let iface_fallback = format!("interface={adapter_name}");
    let addr_arg = format!("address={WINTUN_CLIENT_IPV4}");
    let mask_arg = format!("mask={WINTUN_NETMASK_IPV4}");
    let mtu_arg = format!("mtu={mtu}");
    let dns_arg = format!("address={}", vela_dns::VIRTUAL_TUN_DNS_V4);

    // 1. Static IPv4 address (uses numeric interface index so spaces/locale never break netsh).
    run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "address",
        &name_arg,
        "source=static",
        &addr_arg,
        &mask_arg,
        "store=active",
    ])
    .context("failed to assign IPv4 address to Wintun adapter")?;

    // 2. Low interface metric (`metric=1`) so Windows DNS Client prefers Wintun's virtual Smart-DNS,
    //    plus explicit MTU matching `vela-tun` / WARP overhead.
    if let Err(err) = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "interface",
        &iface_arg,
        &mtu_arg,
        "metric=1",
        "store=active",
    ]) {
        warn!(%err, "netsh set interface mtu/metric warning; retrying mtu only");
        let _ = run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "interface",
            &iface_arg,
            &mtu_arg,
            "store=active",
        ]);
    }

    // 3. Assign virtual Smart-DNS (`192.0.2.3`) with `validate=no` (no 5s stall).
    run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "dnsservers",
        &name_arg,
        "source=static",
        &dns_arg,
        "register=none",
        "validate=no",
    ])
    .context("failed to assign virtual Smart-DNS on Wintun adapter")?;

    // 4. IPv6 sinkhole: assign the ULA expected by `vela-tun`, matching MTU/metric and the virtual
    //    IPv6 Smart-DNS. Failures are non-fatal on IPv4-only systems but logged.
    let v6_addr_arg = format!("address={}/{}", WINTUN_CLIENT_IPV6, WINTUN_PREFIX_LEN_IPV6);
    let v6_dns_arg = format!("address={}", vela_dns::VIRTUAL_TUN_DNS_V6);
    // IPv6 addresses are assigned with `add address` (netsh `set address` only edits existing
    // addresses/lifetimes and silently prints a syntax error while returning exit code 0).
    let _ = run_netsh(&[
        "interface",
        "ipv6",
        "delete",
        "address",
        &iface_arg,
        &v6_addr_arg,
        "store=active",
    ]);
    let v6_addr_res = run_netsh(&[
        "interface",
        "ipv6",
        "add",
        "address",
        &iface_arg,
        &v6_addr_arg,
        "store=active",
    ])
    .or_else(|_| {
        run_netsh(&[
            "interface",
            "ipv6",
            "add",
            "address",
            &iface_fallback,
            &v6_addr_arg,
            "store=active",
        ])
    });
    if let Err(err) = v6_addr_res {
        warn!(%err, "netsh IPv6 address assignment on Wintun failed; continuing IPv4-only TUN");
        return Ok(());
    }
    if let Err(err) = run_netsh(&[
        "interface",
        "ipv6",
        "set",
        "interface",
        &iface_arg,
        &mtu_arg,
        "metric=1",
        "store=active",
    ])
    .or_else(|_| {
        run_netsh(&[
            "interface",
            "ipv6",
            "set",
            "interface",
            &iface_fallback,
            &mtu_arg,
            "metric=1",
            "store=active",
        ])
    }) {
        warn!(%err, "netsh IPv6 mtu/metric on Wintun failed");
    }
    if let Err(err) = run_netsh(&[
        "interface",
        "ipv6",
        "set",
        "dnsservers",
        &name_arg,
        "source=static",
        &v6_dns_arg,
        "register=none",
        "validate=no",
    ])
    .or_else(|_| {
        run_netsh(&[
            "interface",
            "ipv6",
            "set",
            "dnsservers",
            &name_fallback,
            "source=static",
            &v6_dns_arg,
            "register=none",
            "validate=no",
        ])
    }) {
        warn!(%err, "netsh IPv6 DNS assignment on Wintun failed");
    }

    Ok(())
}

fn add_route(family: &str, prefix: &str, iface: &str, gw: &str) -> Result<()> {
    let prefix_arg = format!("prefix={prefix}");
    let iface_arg = format!("interface={iface}");
    let gw_arg = format!("nexthop={gw}");
    let _ = run_netsh(&[
        "interface",
        family,
        "delete",
        "route",
        &prefix_arg,
        &iface_arg,
        "store=active",
    ]);
    run_netsh(&[
        "interface",
        family,
        "add",
        "route",
        &prefix_arg,
        &iface_arg,
        &gw_arg,
        "metric=1",
        "store=active",
    ])
    .with_context(|| format!("failed to add {family} route {prefix}"))
}

fn install_split_default_routes(adapter_index: u32) -> Result<()> {
    let iface = adapter_index.to_string();
    let gw_v4 = WINTUN_GATEWAY_IPV4.to_string();
    let gw_v6 = WINTUN_GATEWAY_IPV6.to_string();
    let dns_route_v4 = format!("{}/32", vela_dns::VIRTUAL_TUN_DNS_V4);
    let dns_route_v6 = format!("{}/128", vela_dns::VIRTUAL_TUN_DNS_V6);

    // `store=active` routes live only in the active store; the guard watchdog removes them if the
    // process dies abnormally.
    for prefix in V4_ROUTE_PREFIXES
        .iter()
        .copied()
        .chain([dns_route_v4.as_str()])
    {
        if let Err(err) = add_route("ipv4", prefix, &iface, &gw_v4) {
            remove_split_default_routes(adapter_index);
            return Err(err);
        }
    }
    for prefix in V6_ROUTE_PREFIXES
        .iter()
        .copied()
        .chain([dns_route_v6.as_str()])
    {
        if let Err(err) = add_route("ipv6", prefix, &iface, &gw_v6) {
            // IPv6 may be unavailable on some IPv4-only systems; do not abort the whole TUN.
            warn!(%err, "IPv6 split-default route failed; IPv6 sinkhole is partial");
        }
    }
    Ok(())
}

fn remove_split_default_routes(adapter_index: u32) {
    let iface_arg = format!("interface={adapter_index}");
    for route in installed_route_specs() {
        let prefix_arg = format!("prefix={}", route.prefix);
        let _ = run_netsh(&[
            "interface",
            &route.family,
            "delete",
            "route",
            &prefix_arg,
            &iface_arg,
            "store=active",
        ]);
    }
}

async fn resolve_awg_for_tun(cfg: &TunWinConfig) -> Result<Option<AwgTunnelConfig>> {
    if cfg.mode == TunMode::Dpi {
        return Ok(None);
    }
    if let Some(conf_path) = cfg.awg_conf.as_deref() {
        let mut parsed = parse_awg_conf_file(conf_path)?;
        resolve_awg_endpoints(&mut parsed).await?;
        info!(path = %conf_path.display(), "Loaded AmneziaWG/WireGuard config for Windows TUN");
        return Ok(Some(parsed.config));
    }

    info!(
        "No --awg-conf provided for TUN mode; auto-enrolling anonymous Cloudflare WARP identity..."
    );
    let id = vela_awg::enroll_warp_account("Windows Desktop")
        .await
        .map_err(|e| anyhow!("WARP AWG auto-enroll failed: {e}"))?;
    let awg_cfg = build_warp_config_from_identity(&id, Vec::new())?;
    info!(
        warp_v4 = %awg_cfg.address_v4,
        endpoints = awg_cfg.endpoints.len(),
        "Auto-enrolled Cloudflare WARP AWG identity for Windows TUN"
    );
    Ok(Some(awg_cfg))
}

pub struct WinTunRuntime {
    adapter_name: String,
    adapter_index: u32,
    physical_if_index: u32,
    mode: TunMode,
    ctx: Arc<TunSharedContext>,
    stop_flag: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    session: Arc<wintun_bindings::Session>,
    router_task: Option<JoinHandle<()>>,
    rx_thread: Option<std::thread::JoinHandle<()>>,
    tx_thread: Option<std::thread::JoinHandle<()>>,
    nrpt_rule: Option<String>,
    guard_path: PathBuf,
    _adapter: Arc<wintun_bindings::Adapter>,
}

impl WinTunRuntime {
    pub async fn start(
        cfg: &TunWinConfig,
        router_cfg: TunRouterConfig,
        guard_path: &Path,
    ) -> Result<Self> {
        let dll_path = match cfg.wintun_dll.as_deref() {
            Some(p) if p.is_file() => p.to_path_buf(),
            Some(p) => bail!("specified --wintun-dll does not exist: {}", p.display()),
            None => find_wintun_dll().ok_or_else(|| {
                anyhow!(
                    "wintun.dll not found or signature is invalid. Place a signed wintun.dll (WireGuard/Tailscale/AmneziaVPN) beside MilaYO.exe or pass --wintun-dll <path>"
                )
            })?,
        };
        if !verify_authenticode(&dll_path) {
            bail!(
                "refusing to load {}: Authenticode signature is invalid or untrusted",
                dll_path.display()
            );
        }

        let conflicts = detect_conflicting_tun_adapters();
        if !conflicts.is_empty() {
            warn!(
                ?conflicts,
                "Another VPN TUN adapter holds split-default routes; disable it if traffic does not enter Mila YO"
            );
        }

        // 1. Detect real physical NIC (skipping Mihomo/Tailscale/Hyper-V) and install IP_UNICAST_IF guard.
        let physical_if_index = detect_physical_if_index()?;
        install_socket_protectors(physical_if_index);
        info!(
            physical_if_index,
            wintun_dll = %dll_path.display(),
            mode = cfg.mode.as_str(),
            "Installed Windows IP_UNICAST_IF loop guard"
        );

        // 2. Prepare optional WARP/AWG config while physical routing is still untouched.
        let awg_cfg = match resolve_awg_for_tun(cfg).await {
            Ok(v) => v,
            Err(err) => {
                clear_socket_protectors();
                return Err(err);
            }
        };

        // 3. Load signed wintun.dll and open/create the virtual L3 adapter.
        let dll = unsafe { wintun_bindings::load_from_path(&dll_path) }
            .map_err(|e| anyhow!("failed to load {}: {e}", dll_path.display()));
        let dll = match dll {
            Ok(d) => d,
            Err(err) => {
                clear_socket_protectors();
                return Err(err);
            }
        };

        let adapter = match wintun_bindings::Adapter::create(
            &dll,
            &cfg.adapter_name,
            "MilaYO",
            None,
        )
        .or_else(|_| wintun_bindings::Adapter::open(&dll, &cfg.adapter_name))
        {
            Ok(a) => a,
            Err(e) => {
                clear_socket_protectors();
                bail!(
                    "failed to open/create Wintun adapter '{}': {e} (run as Administrator for TUN mode)",
                    cfg.adapter_name
                );
            }
        };

        let adapter_index = match adapter.get_adapter_index() {
            Ok(idx) => idx,
            Err(e) => {
                clear_socket_protectors();
                bail!("failed to query Wintun adapter index: {e}");
            }
        };

        // 4. Start Wintun ring session FIRST so Windows transitions the interface link state to Up.
        let ring_capacity = (wintun_bindings::MAX_RING_CAPACITY / 4).max(0x40_0000);
        let session = match adapter.start_session(ring_capacity) {
            Ok(s) => s,
            Err(e) => {
                clear_socket_protectors();
                bail!("failed to start Wintun session: {e}");
            }
        };

        // 5. Configure adapter IPv4, MTU, low metric=1, and virtual Smart-DNS by numeric index.
        if let Err(err) = configure_wintun_interface(adapter_index, &cfg.adapter_name, cfg.mtu) {
            let _ = session.shutdown();
            clear_socket_protectors();
            return Err(err);
        }

        // 6. Wire `vela-tun` L3/L4 router context and start packet loops BEFORE redirecting system routes.
        let ctx = Arc::new(TunSharedContext::new(router_cfg));
        if !cfg.custom_bypass_domains.is_empty() {
            ctx.set_custom_bypass_domains(cfg.custom_bypass_domains.clone());
        }
        if cfg.mode != TunMode::Dpi {
            ctx.configure_warp(
                cfg.mode.to_vela_warp_mode(),
                awg_cfg,
                cfg.custom_warp_split_domains.clone(),
            );
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (tun_in_tx, tun_in_rx) = mpsc::channel::<Vec<u8>>(2048);
        let (tun_out_tx, mut tun_out_rx) = mpsc::channel::<Vec<u8>>(2048);
        let stop_flag = Arc::new(AtomicBool::new(false));

        let rx_session = Arc::clone(&session);
        let rx_stop = Arc::clone(&stop_flag);
        let rx_thread = std::thread::Builder::new()
            .name("milayo-wintun-rx".to_owned())
            .spawn(move || {
                while !rx_stop.load(Ordering::Relaxed) {
                    match rx_session.receive_blocking() {
                        Ok(packet) => {
                            let bytes = packet.bytes().to_vec();
                            if tun_in_tx.blocking_send(bytes).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            })
            .context("failed to spawn wintun RX thread")?;

        let tx_session = Arc::clone(&session);
        let tx_stop = Arc::clone(&stop_flag);
        let tx_thread = std::thread::Builder::new()
            .name("milayo-wintun-tx".to_owned())
            .spawn(move || {
                while !tx_stop.load(Ordering::Relaxed) {
                    let Some(bytes) = tun_out_rx.blocking_recv() else {
                        break;
                    };
                    if bytes.is_empty() || bytes.len() > u16::MAX as usize {
                        continue;
                    }
                    match tx_session.allocate_send_packet(bytes.len() as u16) {
                        Ok(mut pkt) => {
                            pkt.bytes_mut().copy_from_slice(&bytes);
                            tx_session.send_packet(pkt);
                        }
                        Err(err) => {
                            debug!(%err, "Wintun ring full; dropping TX packet");
                        }
                    }
                }
            })
            .context("failed to spawn wintun TX thread")?;

        let ctx_for_router = Arc::clone(&ctx);
        let router_task = tokio::spawn(async move {
            run_tun_packet_router(tun_in_rx, tun_out_tx, ctx_for_router, shutdown_rx).await;
        });

        // 7. Install split-default routes (IPv4 + IPv6 sinkhole), record guard state BEFORE NRPT,
        //    install the catch-all NRPT DNS rule, and flush stale OS DNS cache.
        if let Err(err) = install_split_default_routes(adapter_index) {
            stop_flag.store(true, Ordering::SeqCst);
            let _ = shutdown_tx.send(true);
            remove_split_default_routes(adapter_index);
            let _ = session.shutdown();
            let _ = tokio::time::timeout(Duration::from_millis(500), router_task).await;
            let _ = tokio::task::spawn_blocking(move || {
                let _ = rx_thread.join();
                let _ = tx_thread.join();
            })
            .await;
            clear_socket_protectors();
            return Err(err);
        }
        let routes = installed_route_specs();
        guard::update_state(guard_path, |state| {
            state.adapter_index = Some(adapter_index);
            state.routes = routes.clone();
            state.nrpt_rule = None;
        });
        let nrpt_rule = match guard::add_nrpt_rule(&[
            vela_dns::VIRTUAL_TUN_DNS_V4.to_string(),
            vela_dns::VIRTUAL_TUN_DNS_V6.to_string(),
        ]) {
            Ok(rule) => {
                guard::update_state(guard_path, |state| {
                    state.nrpt_rule = Some(rule.clone());
                });
                info!(rule = %rule, "Installed catch-all NRPT DNS rule for Smart-DNS");
                Some(rule)
            }
            Err(err) => {
                warn!(%err, "could not install NRPT DNS rule; relying on Wintun DNS and routes");
                None
            }
        };
        flush_dns_cache();

        info!(
            adapter = %cfg.adapter_name,
            adapter_index,
            physical_if_index,
            ip = %WINTUN_CLIENT_IPV4,
            ipv6 = %WINTUN_CLIENT_IPV6,
            dns = %vela_dns::VIRTUAL_TUN_DNS_V4,
            dns_v6 = %vela_dns::VIRTUAL_TUN_DNS_V6,
            mode = cfg.mode.as_str(),
            "Windows L3 Wintun hybrid router active"
        );

        Ok(Self {
            adapter_name: cfg.adapter_name.clone(),
            adapter_index,
            physical_if_index,
            mode: cfg.mode,
            ctx,
            stop_flag,
            shutdown_tx,
            session,
            router_task: Some(router_task),
            rx_thread: Some(rx_thread),
            tx_thread: Some(tx_thread),
            nrpt_rule,
            guard_path: guard_path.to_path_buf(),
            _adapter: adapter,
        })
    }

    pub fn context(&self) -> &Arc<TunSharedContext> {
        &self.ctx
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    pub fn mode(&self) -> TunMode {
        self.mode
    }

    pub fn physical_if_index(&self) -> u32 {
        self.physical_if_index
    }

    pub fn snapshot_json(&self) -> String {
        let inner = self.ctx.snapshot_json();
        let running = self.ctx.tun_telemetry.running.load(Ordering::Acquire);
        let adapter_json =
            serde_json::to_string(&self.adapter_name).unwrap_or_else(|_| "\"MilaYO\"".to_owned());
        format!(
            "{{\"running\":{running},\"adapter\":{adapter_json},\"adapterIndex\":{},\"physicalIfIndex\":{},\"mode\":\"{}\",\"router\":{}}}",
            self.adapter_index,
            self.physical_if_index,
            self.mode.as_str(),
            inner,
        )
    }

    pub async fn stop(mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        if let Some(rule) = self.nrpt_rule.take() {
            guard::remove_nrpt_rule(&rule);
        }
        remove_split_default_routes(self.adapter_index);
        guard::update_state(&self.guard_path, |state| {
            state.adapter_index = None;
            state.routes.clear();
            state.nrpt_rule = None;
        });
        if let Err(err) = self.session.shutdown() {
            warn!(%err, "Wintun session shutdown returned warning");
        }
        if let Some(handle) = self.router_task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(800), handle).await;
        }
        let rx_t = self.rx_thread.take();
        let tx_t = self.tx_thread.take();
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(h) = rx_t {
                let _ = h.join();
            }
            if let Some(h) = tx_t {
                let _ = h.join();
            }
        })
        .await;
        clear_socket_protectors();
        flush_dns_cache();
        info!(adapter = %self.adapter_name, "Windows L3 Wintun router stopped cleanly");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tun_modes_and_maps_to_vela_warp_mode() {
        assert_eq!(
            TunMode::parse("dpi").unwrap().to_vela_warp_mode(),
            TunWarpMode::Disabled
        );
        assert_eq!(
            TunMode::parse("hybrid").unwrap().to_vela_warp_mode(),
            TunWarpMode::SelectiveSplit
        );
        assert_eq!(
            TunMode::parse("warp").unwrap().to_vela_warp_mode(),
            TunWarpMode::FullTunnel
        );
        assert!(TunMode::parse("unknown").is_err());
    }

    #[test]
    fn authenticode_verification_accepts_signed_system_binary_and_rejects_fake_dll() {
        let signed = Path::new(r"C:\Windows\System32\kernel32.dll");
        if signed.is_file() {
            assert!(
                verify_authenticode(signed),
                "WinVerifyTrust should accept the signed system kernel32.dll"
            );
        }
        let fake =
            std::env::temp_dir().join(format!("milayo-fake-wintun-{}.dll", std::process::id()));
        std::fs::write(&fake, b"MZ this is not a valid signed PE file").unwrap();
        assert!(!verify_authenticode(&fake), "fake DLL must be rejected");
        let _ = std::fs::remove_file(&fake);
    }

    #[test]
    fn installed_route_specs_cover_ipv4_and_ipv6_sinkholes() {
        let specs = installed_route_specs();
        assert!(
            specs
                .iter()
                .any(|r| r.family == "ipv4" && r.prefix == "0.0.0.0/1")
        );
        assert!(
            specs
                .iter()
                .any(|r| r.family == "ipv4" && r.prefix == "128.0.0.0/1")
        );
        assert!(
            specs
                .iter()
                .any(|r| r.family == "ipv6" && r.prefix == "::/1")
        );
        assert!(
            specs
                .iter()
                .any(|r| r.family == "ipv6" && r.prefix == "8000::/1")
        );
        assert!(
            specs
                .iter()
                .any(|r| r.family == "ipv6" && r.prefix.ends_with("/128"))
        );
    }

    #[test]
    fn detects_physical_interface_and_skips_virtual_vpn_tunnels() {
        let synthetic = |alias: &str, description: &str| InterfaceMeta {
            alias: alias.to_owned(),
            description: description.to_owned(),
            if_type: IF_TYPE_ETHERNET_CSMACD,
            oper_up: true,
        };
        assert!(is_virtual_or_vpn_interface(&synthetic(
            "MilaYO",
            "Wintun Userspace Tunnel"
        )));
        assert!(is_virtual_or_vpn_interface(&synthetic(
            "Meta",
            "Meta Tunnel"
        )));
        assert!(is_virtual_or_vpn_interface(&synthetic(
            "Ethernet 3",
            "Microsoft Hyper-V Network Adapter #3"
        )));
        assert!(!is_virtual_or_vpn_interface(&synthetic(
            "Ethernet",
            "Realtek PCIe GbE Family Controller"
        )));

        // Virtualized CI runners (Hyper-V) have no non-virtual default-route uplink; there the
        // detector intentionally falls back to the best route while still preferring a real NIC
        // on physical hosts.
        let has_physical_uplink = read_ipv4_forward_rows().into_iter().any(|row| {
            row.dwForwardDest == 0
                && row.dwForwardMask == 0
                && row.dwForwardIfIndex != 0
                && query_interface_meta(row.dwForwardIfIndex)
                    .is_some_and(|meta| meta.oper_up && !is_virtual_or_vpn_interface(&meta))
        });
        let idx = detect_physical_if_index().expect("active Windows host uplink interface");
        assert!(idx > 0);
        let meta = query_interface_meta(idx).expect("detected interface metadata");
        assert!(meta.oper_up, "detected interface should be operational");
        if has_physical_uplink {
            assert!(
                !is_virtual_or_vpn_interface(&meta),
                "expected physical uplink, got {} ({})",
                meta.alias,
                meta.description
            );
        }
    }
}
