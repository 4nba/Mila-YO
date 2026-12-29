#![cfg(windows)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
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
use windows_sys::Win32::NetworkManagement::IpHelper::GetBestInterface;
use windows_sys::Win32::Networking::WinSock::{
    IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, SOCKET, SOCKET_ERROR, setsockopt,
};

use crate::awg_conf::{
    build_warp_config_from_identity, parse_awg_conf_file, resolve_awg_endpoints,
};
use crate::doctor::find_wintun_dll;

/// Local IPv4 assigned to the Windows Wintun adapter (matches `vela-tun` smoltcp `10.10.10.2/30`).
pub const WINTUN_CLIENT_IPV4: Ipv4Addr = Ipv4Addr::new(10, 10, 10, 1);
/// Virtual gateway IP inside `vela-tun` (`smoltcp` AnyIP interface).
pub const WINTUN_GATEWAY_IPV4: Ipv4Addr = Ipv4Addr::new(10, 10, 10, 2);
pub const WINTUN_NETMASK_IPV4: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 252);
pub const DEFAULT_ADAPTER_NAME: &str = "Mila YO";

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

/// Detects the Windows physical uplink interface index BEFORE adding Wintun split-default routes.
pub fn detect_physical_if_index() -> Result<u32> {
    // `GetBestInterface` takes IPv4 address in network byte order (`u32::from_ne_bytes(octets)`).
    let dest_ip = u32::from_ne_bytes(Ipv4Addr::new(1, 1, 1, 1).octets());
    let mut if_index: u32 = 0;
    let status = unsafe { GetBestInterface(dest_ip, &mut if_index) };
    if status != 0 || if_index == 0 {
        return Err(anyhow!(
            "GetBestInterface(1.1.1.1) failed with Win32 error {status} (no active uplink?)"
        ));
    }
    Ok(if_index)
}

/// Winsock physical-interface socket protector (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`).
///
/// Prevents outbound sockets created by `vela-dpi`, `vela-dns`, `vela-awg`, and `vela-tun`
/// from looping back into the Wintun adapter once `0.0.0.0/1` and `128.0.0.0/1` are active.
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

fn run_netsh(args: &[&str]) -> Result<()> {
    let out = Command::new("netsh")
        .args(args)
        .output()
        .with_context(|| format!("failed to spawn netsh {}", args.join(" ")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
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

fn install_split_default_routes(adapter_index: u32) -> Result<()> {
    let iface = adapter_index.to_string();
    let gw = WINTUN_GATEWAY_IPV4.to_string();
    let dns_route = format!("{}/32", vela_dns::VIRTUAL_TUN_DNS_V4);

    // `store=active` keeps routes strictly in memory: if the process crashes or is killed,
    // tearing down the Wintun adapter automatically removes all routes and restores normal internet.
    for (prefix, metric) in [
        ("0.0.0.0/1", "5"),
        ("128.0.0.0/1", "5"),
        (dns_route.as_str(), "1"),
    ] {
        let prefix_arg = format!("prefix={prefix}");
        let iface_arg = format!("interface={iface}");
        let gw_arg = format!("nexthop={gw}");
        let metric_arg = format!("metric={metric}");
        // Delete any stale active route first (ignore errors if not present).
        let _ = run_netsh(&[
            "interface",
            "ipv4",
            "delete",
            "route",
            &prefix_arg,
            &iface_arg,
            "store=active",
        ]);
        run_netsh(&[
            "interface",
            "ipv4",
            "add",
            "route",
            &prefix_arg,
            &iface_arg,
            &gw_arg,
            &metric_arg,
            "store=active",
        ])?;
    }
    Ok(())
}

fn remove_split_default_routes(adapter_index: u32) {
    let iface_arg = format!("interface={adapter_index}");
    let dns_route = format!("{}/32", vela_dns::VIRTUAL_TUN_DNS_V4);
    for prefix in ["0.0.0.0/1", "128.0.0.0/1", dns_route.as_str()] {
        let prefix_arg = format!("prefix={prefix}");
        let _ = run_netsh(&[
            "interface",
            "ipv4",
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

    info!("No --awg-conf provided for TUN mode; auto-enrolling anonymous Cloudflare WARP identity...");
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
    _adapter: Arc<wintun_bindings::Adapter>,
}

impl WinTunRuntime {
    pub async fn start(cfg: &TunWinConfig, router_cfg: TunRouterConfig) -> Result<Self> {
        let dll_path = match cfg.wintun_dll.as_deref() {
            Some(p) if p.is_file() => p.to_path_buf(),
            Some(p) => bail!("specified --wintun-dll does not exist: {}", p.display()),
            None => find_wintun_dll().ok_or_else(|| {
                anyhow!(
                    "wintun.dll not found. Place signed wintun.dll beside milayo.exe or pass --wintun-dll <path>"
                )
            })?,
        };

        // 1. Detect physical NIC and install `IP_UNICAST_IF` loop guard BEFORE bringing up TUN routes.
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

        let adapter = match wintun_bindings::Adapter::open(&dll, &cfg.adapter_name)
            .or_else(|_| wintun_bindings::Adapter::create(&dll, &cfg.adapter_name, "MilaYO", None))
        {
            Ok(a) => a,
            Err(e) => {
                clear_socket_protectors();
                bail!(
                    "failed to open/create Wintun adapter '{}': {e} (run PowerShell as Administrator for --tun mode)",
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

        // 4. Configure adapter IPv4, MTU, virtual Smart-DNS, and active split-default routes.
        let setup_res = (|| -> Result<()> {
            adapter
                .set_network_addresses_tuple(
                    IpAddr::V4(WINTUN_CLIENT_IPV4),
                    IpAddr::V4(WINTUN_NETMASK_IPV4),
                    None,
                )
                .map_err(|e| anyhow!("failed to assign Wintun IPv4 address: {e}"))?;
            adapter
                .set_mtu(cfg.mtu)
                .map_err(|e| anyhow!("failed to set Wintun MTU {}: {e}", cfg.mtu))?;
            adapter
                .set_dns_servers(&[IpAddr::V4(vela_dns::VIRTUAL_TUN_DNS_V4)])
                .map_err(|e| anyhow!("failed to assign virtual Smart-DNS on Wintun: {e}"))?;
            install_split_default_routes(adapter_index)?;
            Ok(())
        })();

        if let Err(err) = setup_res {
            remove_split_default_routes(adapter_index);
            clear_socket_protectors();
            return Err(err);
        }

        let ring_capacity = (wintun_bindings::MAX_RING_CAPACITY / 4).max(0x40_0000);
        let session = match adapter.start_session(ring_capacity) {
            Ok(s) => s,
            Err(e) => {
                remove_split_default_routes(adapter_index);
                clear_socket_protectors();
                bail!("failed to start Wintun session: {e}");
            }
        };

        // 5. Wire `vela-tun` L3/L4 router context.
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

        info!(
            adapter = %cfg.adapter_name,
            adapter_index,
            physical_if_index,
            ip = %WINTUN_CLIENT_IPV4,
            dns = %vela_dns::VIRTUAL_TUN_DNS_V4,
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
            serde_json::to_string(&self.adapter_name).unwrap_or_else(|_| "\"Mila YO\"".to_owned());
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
        remove_split_default_routes(self.adapter_index);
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
        info!(adapter = %self.adapter_name, "Windows L3 Wintun router stopped cleanly");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tun_modes_and_maps_to_vela_warp_mode() {
        assert_eq!(TunMode::parse("dpi").unwrap().to_vela_warp_mode(), TunWarpMode::Disabled);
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
    fn detects_physical_interface_on_windows_host() {
        let idx = detect_physical_if_index().expect("active Windows host uplink interface");
        assert!(idx > 0);
    }
}
