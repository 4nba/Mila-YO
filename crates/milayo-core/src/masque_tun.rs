#![cfg(windows)]

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use bytes::{Bytes, BytesMut};
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use usque_tunnel_core::{HookEnv, MaintainTunnelConfig, TunnelDevice, TunnelSupervisor};

use crate::doctor::find_wintun_dll;
use crate::guard::{self, RouteSpec};
use crate::masque::{MasqueServerConfig, PreparedMasque, prepare_masque};
use crate::tun_win::{
    DEFAULT_ADAPTER_NAME, TunWinConfig, clear_socket_protectors, detect_conflicting_tun_adapters,
    detect_physical_if_index, install_socket_protectors, run_netsh, verify_authenticode,
};

const MASQUE_MTU_DEFAULT: usize = 1400;
const MASQUE_DNS_V4: &str = "1.1.1.1";
const MASQUE_DNS_V6: &str = "2606:4700:4700::1111";
const MASQUE_V4_ROUTES: &[(&str, &str)] = &[
    ("ipv4", "0.0.0.0/1"),
    ("ipv4", "128.0.0.0/1"),
    ("ipv6", "::/1"),
    ("ipv6", "8000::/1"),
];

pub fn masque_route_specs() -> Vec<RouteSpec> {
    MASQUE_V4_ROUTES
        .iter()
        .map(|(family, prefix)| RouteSpec {
            family: (*family).to_owned(),
            prefix: (*prefix).to_owned(),
            if_index: None,
        })
        .collect()
}

struct MasqueTunStats {
    running: AtomicBool,
    os_to_tunnel_pkts: AtomicU64,
    tunnel_to_os_pkts: AtomicU64,
    os_to_tunnel_bytes: AtomicU64,
    tunnel_to_os_bytes: AtomicU64,
}

impl MasqueTunStats {
    fn new() -> Self {
        Self {
            running: AtomicBool::new(true),
            os_to_tunnel_pkts: AtomicU64::new(0),
            tunnel_to_os_pkts: AtomicU64::new(0),
            os_to_tunnel_bytes: AtomicU64::new(0),
            tunnel_to_os_bytes: AtomicU64::new(0),
        }
    }
}

/// Bridges the Wintun adapter (raw IP packets) with `usque`'s `TunnelSupervisor` (MASQUE
/// Connect-IP session). This is the same data path `usque native-tun` uses on Windows.
struct WintunUsqueDevice {
    inbound: AsyncMutex<UnboundedReceiver<Bytes>>,
    outbound: UnboundedSender<Bytes>,
    stats: Arc<MasqueTunStats>,
}

#[async_trait::async_trait]
impl TunnelDevice for WintunUsqueDevice {
    async fn read_packet(&self, buf: &mut BytesMut) -> std::io::Result<usize> {
        let mut rx = self.inbound.lock().await;
        loop {
            match rx.recv().await {
                Some(packet) => {
                    // Drop link-local / multicast / broadcast noise Windows emits on a fresh
                    // interface (IGMP, MLD, WSD, DHCPv6, hop-limit-1 ND). None of it is routable
                    // through WARP MASQUE and some of it would be rejected by `decrement_ttl`.
                    if is_tunnel_noise(&packet) {
                        continue;
                    }
                    buf.clear();
                    buf.extend_from_slice(&packet);
                    self.stats.os_to_tunnel_pkts.fetch_add(1, Ordering::Relaxed);
                    self.stats
                        .os_to_tunnel_bytes
                        .fetch_add(packet.len() as u64, Ordering::Relaxed);
                    return Ok(packet.len());
                }
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "wintun rx channel closed",
                    ));
                }
            }
        }
    }

    async fn write_packet(&self, packet: Bytes) -> std::io::Result<()> {
        self.stats.tunnel_to_os_pkts.fetch_add(1, Ordering::Relaxed);
        self.stats
            .tunnel_to_os_bytes
            .fetch_add(packet.len() as u64, Ordering::Relaxed);
        self.outbound.send(packet).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::BrokenPipe, "wintun tx channel closed")
        })
    }
}

pub(crate) fn is_tunnel_noise(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(4) => {
            if packet.len() < 20 {
                return true;
            }
            let src = &packet[12..16];
            let dst = &packet[16..20];
            // Multicast (224/4), limited broadcast, and APIPA link-local source noise.
            dst[0] >= 224 || (src[0] == 169 && src[1] == 254)
        }
        Some(6) => {
            if packet.len() < 40 {
                return true;
            }
            let hop_limit = packet[7];
            let src = &packet[8..24];
            let dst = &packet[24..40];
            let ll = |addr: &[u8]| addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80;
            // Link-local source/destination, multicast (ff00::/8) and hop-limit <= 1 (ND/MLD noise).
            hop_limit <= 1 || dst[0] == 0xff || ll(dst) || ll(src)
        }
        _ => true,
    }
}

pub struct MasqueTunRuntime {
    adapter_name: String,
    adapter_index: u32,
    physical_if_index: u32,
    transport: &'static str,
    endpoint: String,
    sni: String,
    ipv4: String,
    ipv6: String,
    stats: Arc<MasqueTunStats>,
    stop_flag: Arc<AtomicBool>,
    session: Arc<wintun_bindings::Session>,
    supervisor_task: Option<JoinHandle<()>>,
    rx_thread: Option<std::thread::JoinHandle<()>>,
    tx_task: Option<JoinHandle<()>>,
    nrpt_rule: Option<String>,
    guard_path: PathBuf,
    _adapter: Arc<wintun_bindings::Adapter>,
}

fn delete_route(family: &str, prefix: &str, adapter_name: &str) {
    let prefix_arg = format!("prefix={prefix}");
    let iface_arg = format!("interface={adapter_name}");
    let _ = run_netsh(&[
        "interface",
        family,
        "delete",
        "route",
        &prefix_arg,
        &iface_arg,
        "store=active",
    ]);
}

fn configure_interface(
    adapter_index: u32,
    adapter_name: &str,
    ipv4: Ipv4Addr,
    ipv6: Option<std::net::Ipv6Addr>,
    mtu: usize,
) -> Result<()> {
    let idx_name = format!("name={adapter_index}");
    let idx_iface = format!("interface={adapter_index}");
    let v4_arg = format!("address={ipv4}");
    let mask = "mask=255.255.255.255";
    let mtu_arg = format!("mtu={mtu}");
    run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "address",
        &idx_name,
        "source=static",
        &v4_arg,
        mask,
        "store=active",
    ])
    .or_else(|_| {
        let name_fb = format!("name={adapter_name}");
        run_netsh(&[
            "interface",
            "ipv4",
            "set",
            "address",
            &name_fb,
            "source=static",
            &v4_arg,
            mask,
            "store=active",
        ])
    })
    .context("failed to assign MASQUE IPv4 address to Wintun adapter")?;
    let _ = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "interface",
        &idx_iface,
        &mtu_arg,
        "metric=1",
        "store=active",
    ]);
    let dns_arg = format!("address={MASQUE_DNS_V4}");
    if let Err(err) = run_netsh(&[
        "interface",
        "ipv4",
        "set",
        "dnsservers",
        &idx_name,
        "source=static",
        &dns_arg,
        "register=none",
        "validate=no",
    ]) {
        warn!(%err, "failed to set IPv4 DNS on MASQUE Wintun adapter");
    }

    if let Some(v6) = ipv6 {
        let v6_arg = format!("address={v6}/128");
        let _ = run_netsh(&[
            "interface",
            "ipv6",
            "delete",
            "address",
            &idx_iface,
            &v6_arg,
            "store=active",
        ]);
        run_netsh(&[
            "interface",
            "ipv6",
            "add",
            "address",
            &idx_iface,
            &v6_arg,
            "store=active",
        ])
        .or_else(|_| {
            let iface_fb = format!("interface={adapter_name}");
            run_netsh(&[
                "interface",
                "ipv6",
                "add",
                "address",
                &iface_fb,
                &v6_arg,
                "store=active",
            ])
        })
        .context("failed to assign MASQUE IPv6 address to Wintun adapter")?;
        let _ = run_netsh(&[
            "interface",
            "ipv6",
            "set",
            "interface",
            &idx_iface,
            &mtu_arg,
            "metric=1",
            "store=active",
        ]);
        let dns6 = format!("address={MASQUE_DNS_V6}");
        if let Err(err) = run_netsh(&[
            "interface",
            "ipv6",
            "set",
            "dnsservers",
            &idx_name,
            "source=static",
            &dns6,
            "register=none",
            "validate=no",
        ]) {
            warn!(%err, "failed to set IPv6 DNS on MASQUE Wintun adapter");
        }
    }
    Ok(())
}

fn install_on_link_routes(adapter_index: u32, adapter_name: &str) -> Result<()> {
    for (family, prefix) in MASQUE_V4_ROUTES {
        let prefix_arg = format!("prefix={prefix}");
        let iface_arg = format!("interface={adapter_index}");
        // Remove stale copies bound by name or index before adding fresh ones.
        delete_route(family, prefix, adapter_name);
        let idx_iface = format!("interface={adapter_index}");
        let _ = run_netsh(&[
            "interface",
            family,
            "delete",
            "route",
            &prefix_arg,
            &idx_iface,
            "store=active",
        ]);
        let iface_name = format!("interface={adapter_name}");
        run_netsh(&[
            "interface",
            family,
            "add",
            "route",
            &prefix_arg,
            &iface_arg,
            "metric=1",
            "store=active",
        ])
        .or_else(|_| {
            run_netsh(&[
                "interface",
                family,
                "add",
                "route",
                &prefix_arg,
                &iface_name,
                "metric=1",
                "store=active",
            ])
        })
        .with_context(|| format!("failed to add MASQUE {family} route {prefix}"))?;
    }
    Ok(())
}

impl MasqueTunRuntime {
    pub async fn start(
        masque_cfg: &MasqueServerConfig,
        tun_cfg: &TunWinConfig,
        guard_path: &Path,
    ) -> Result<Self> {
        let dll_path = match tun_cfg.wintun_dll.as_deref() {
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
                "another VPN TUN adapter holds split-default routes"
            );
        }
        let physical_if_index = detect_physical_if_index()?;
        install_socket_protectors(physical_if_index);
        info!(
            physical_if_index,
            wintun_dll = %dll_path.display(),
            "Installed Windows IP_UNICAST_IF loop guard for MASQUE TUN"
        );
        let prepared = match prepare_masque(masque_cfg).await {
            Ok(p) => p,
            Err(err) => {
                clear_socket_protectors();
                return Err(err);
            }
        };
        let PreparedMasque {
            connect,
            endpoint,
            transport,
            sni,
            ipv4,
            ipv6,
            mtu: masque_mtu,
            ..
        } = prepared;
        let ipv4_addr: Ipv4Addr = ipv4.parse().map_err(|e| {
            clear_socket_protectors();
            anyhow!("invalid WARP MASQUE IPv4 address '{ipv4}': {e}")
        })?;
        let ipv6_addr: Option<std::net::Ipv6Addr> = ipv6.parse().ok();
        let mtu = if masque_mtu == 0 {
            MASQUE_MTU_DEFAULT
        } else {
            masque_mtu
        };
        let adapter_name = format!("{}-Masque", DEFAULT_ADAPTER_NAME);
        let adapter_name = if adapter_name.len() > 100 {
            "MilaYO-Masque".to_owned()
        } else {
            adapter_name
        };

        let dll = match unsafe { wintun_bindings::load_from_path(&dll_path) } {
            Ok(d) => d,
            Err(e) => {
                clear_socket_protectors();
                bail!("failed to load {}: {e}", dll_path.display());
            }
        };
        let adapter = match wintun_bindings::Adapter::create(
            &dll,
            &adapter_name,
            "MilaYO MASQUE",
            None,
        )
        .or_else(|_| wintun_bindings::Adapter::open(&dll, &adapter_name))
        {
            Ok(a) => a,
            Err(e) => {
                clear_socket_protectors();
                bail!(
                    "failed to open/create Wintun adapter '{adapter_name}': {e} (run as Administrator for TUN mode)"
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
        let ring_capacity = (wintun_bindings::MAX_RING_CAPACITY / 4).max(0x40_0000);
        let session = match adapter.start_session(ring_capacity) {
            Ok(s) => s,
            Err(e) => {
                clear_socket_protectors();
                bail!("failed to start Wintun session: {e}");
            }
        };

        if let Err(err) =
            configure_interface(adapter_index, &adapter_name, ipv4_addr, ipv6_addr, mtu)
        {
            let _ = session.shutdown();
            clear_socket_protectors();
            return Err(err);
        }

        let stats = Arc::new(MasqueTunStats::new());
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (in_tx, in_rx) = unbounded_channel::<Bytes>();
        let (out_tx, mut out_rx) = unbounded_channel::<Bytes>();
        let device = Arc::new(WintunUsqueDevice {
            inbound: AsyncMutex::new(in_rx),
            outbound: out_tx,
            stats: Arc::clone(&stats),
        });

        let rx_session = Arc::clone(&session);
        let rx_stop = Arc::clone(&stop_flag);
        let rx_thread = match std::thread::Builder::new()
            .name("milayo-masque-tun-rx".to_owned())
            .spawn(move || {
                while !rx_stop.load(Ordering::Relaxed) {
                    match rx_session.receive_blocking() {
                        Ok(packet) => {
                            let bytes = Bytes::copy_from_slice(packet.bytes());
                            if in_tx.send(bytes).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }) {
            Ok(h) => h,
            Err(err) => {
                let _ = session.shutdown();
                clear_socket_protectors();
                return Err(anyhow!("failed to spawn MASQUE Wintun RX thread: {err}"));
            }
        };

        let tx_session = Arc::clone(&session);
        let tx_task = tokio::spawn(async move {
            while let Some(bytes) = out_rx.recv().await {
                if bytes.is_empty() || bytes.len() > u16::MAX as usize {
                    continue;
                }
                match tx_session.allocate_send_packet(bytes.len() as u16) {
                    Ok(mut pkt) => {
                        pkt.bytes_mut().copy_from_slice(&bytes);
                        tx_session.send_packet(pkt);
                    }
                    Err(err) => debug!(%err, "MASQUE Wintun ring full; dropping TX packet"),
                }
            }
        });

        let maintain_cfg = MaintainTunnelConfig {
            connect,
            mtu,
            reconnect_delay: Duration::from_secs(1),
            always_reconnect: true,
            on_connect: String::new(),
            on_disconnect: String::new(),
            hook_env: HookEnv::default()
                .with("USQUE_MODE", "milayo-tun")
                .with("USQUE_IPV4", &ipv4)
                .with("USQUE_IPV6", &ipv6),
            activity: None,
        };
        let device_for_tunnel = Arc::clone(&device);
        let supervisor_task = tokio::spawn(async move {
            TunnelSupervisor::maintain(maintain_cfg, device_for_tunnel).await;
        });

        if let Err(err) = install_on_link_routes(adapter_index, &adapter_name) {
            stop_flag.store(true, Ordering::SeqCst);
            supervisor_task.abort();
            tx_task.abort();
            let _ = session.shutdown();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = rx_thread.join();
            })
            .await;
            clear_socket_protectors();
            return Err(err);
        }
        guard::update_state(guard_path, |state| {
            state.adapter_index = Some(adapter_index);
            state.routes = masque_route_specs();
            state.nrpt_rule = None;
        });
        let nrpt_rule = match guard::add_nrpt_rule(&[
            MASQUE_DNS_V4.to_owned(),
            MASQUE_DNS_V6.to_owned(),
        ]) {
            Ok(rule) => {
                guard::update_state(guard_path, |state| {
                    state.nrpt_rule = Some(rule.clone());
                });
                info!(rule = %rule, "Installed catch-all NRPT DNS rule for MASQUE TUN (1.1.1.1 / Cloudflare IPv6)");
                Some(rule)
            }
            Err(err) => {
                warn!(%err, "could not install NRPT DNS rule for MASQUE TUN");
                None
            }
        };
        guard::flush_dns_cache();

        info!(
            adapter = %adapter_name,
            adapter_index,
            physical_if_index,
            ip = %ipv4,
            ipv6 = %ipv6,
            transport,
            %endpoint,
            "Windows L3 WARP MASQUE TUN router active"
        );

        Ok(Self {
            adapter_name,
            adapter_index,
            physical_if_index,
            transport,
            endpoint: endpoint.to_string(),
            sni,
            ipv4,
            ipv6,
            stats,
            stop_flag,
            session,
            supervisor_task: Some(supervisor_task),
            rx_thread: Some(rx_thread),
            tx_task: Some(tx_task),
            nrpt_rule,
            guard_path: guard_path.to_path_buf(),
            _adapter: adapter,
        })
    }

    pub fn adapter_name(&self) -> &str {
        &self.adapter_name
    }

    pub fn physical_if_index(&self) -> u32 {
        self.physical_if_index
    }

    pub fn transport(&self) -> &'static str {
        self.transport
    }

    pub fn snapshot_json(&self) -> String {
        let running = self.stats.running.load(Ordering::Acquire);
        serde_json::json!({
            "running": running,
            "adapter": self.adapter_name,
            "adapterIndex": self.adapter_index,
            "physicalIfIndex": self.physical_if_index,
            "mode": "masque",
            "transport": self.transport,
            "endpoint": self.endpoint,
            "sni": self.sni,
            "ipv4": self.ipv4,
            "ipv6": self.ipv6,
            "router": {
                "running": running,
                "activeTcpFlows": 0,
                "dpiFlows": 0,
                "telegramFlows": 0,
                "droppedQuic": 0,
                "dnsQueries": 0,
                "dnsCacheHits": 0,
                "tunRxPkts": self.stats.os_to_tunnel_pkts.load(Ordering::Relaxed),
                "tunTxPkts": self.stats.tunnel_to_os_pkts.load(Ordering::Relaxed),
                "tunRxBytes": self.stats.os_to_tunnel_bytes.load(Ordering::Relaxed),
                "tunTxBytes": self.stats.tunnel_to_os_bytes.load(Ordering::Relaxed),
                "warpMode": "masque",
                "masqueTransport": self.transport,
                "awgConnected": false,
                "awgHandshakes": 0,
                "warpSplitPkts": 0
            }
        })
        .to_string()
    }

    pub async fn stop(mut self) {
        self.stats.running.store(false, Ordering::Release);
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(rule) = self.nrpt_rule.take() {
            guard::remove_nrpt_rule(&rule);
        }
        for (family, prefix) in MASQUE_V4_ROUTES {
            delete_route(family, prefix, &self.adapter_name);
            let prefix_arg = format!("prefix={prefix}");
            let iface_arg = format!("interface={}", self.adapter_index);
            let _ = run_netsh(&[
                "interface",
                family,
                "delete",
                "route",
                &prefix_arg,
                &iface_arg,
                "store=active",
            ]);
        }
        guard::update_state(&self.guard_path, |state| {
            state.adapter_index = None;
            state.routes.clear();
            state.nrpt_rule = None;
        });
        if let Some(handle) = self.supervisor_task.take() {
            handle.abort();
            let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
        }
        if let Some(tx) = self.tx_task.take() {
            tx.abort();
            let _ = tokio::time::timeout(Duration::from_millis(300), tx).await;
        }
        if let Err(err) = self.session.shutdown() {
            warn!(%err, "MASQUE Wintun session shutdown returned warning");
        }
        if let Some(rx) = self.rx_thread.take() {
            let _ = tokio::task::spawn_blocking(move || {
                let _ = rx.join();
            })
            .await;
        }
        clear_socket_protectors();
        guard::flush_dns_cache();
        info!(adapter = %self.adapter_name, "Windows L3 WARP MASQUE TUN router stopped cleanly");
    }
}

#[cfg(test)]
mod tests {
    use super::is_tunnel_noise;

    fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p[16..20].copy_from_slice(&dst);
        p
    }

    fn ipv6(src: [u8; 16], dst: [u8; 16], hop: u8) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[7] = hop;
        p[8..24].copy_from_slice(&src);
        p[24..40].copy_from_slice(&dst);
        p
    }

    #[test]
    fn drops_multicast_link_local_and_hop_limit_one_noise() {
        assert!(is_tunnel_noise(&ipv4([172, 16, 0, 2], [224, 0, 0, 22], 2)));
        assert!(is_tunnel_noise(&ipv4(
            [172, 16, 0, 2],
            [255, 255, 255, 255],
            17
        )));
        assert!(!is_tunnel_noise(&ipv4([172, 16, 0, 2], [1, 1, 1, 1], 17)));
        let v6_src = [
            0x26, 0x06, 0x47, 0x00, 0x01, 0x10, 0x80, 0x22, 0x93, 0x62, 0xe0, 0xfc, 0x55, 0x22,
            0xcc, 0x0e,
        ];
        let mut v6_dst = [0u8; 16];
        v6_dst[0] = 0x26;
        v6_dst[1] = 0x06;
        v6_dst[12] = 0x11;
        v6_dst[13] = 0x11;
        assert!(!is_tunnel_noise(&ipv6(v6_src, v6_dst, 64)));
        assert!(is_tunnel_noise(&ipv6(v6_src, v6_dst, 1)));
        assert!(is_tunnel_noise(&ipv6(v6_src, [0xff; 16], 64)));
        let mut ll_src = v6_src;
        ll_src[0] = 0xfe;
        ll_src[1] = 0x80;
        assert!(is_tunnel_noise(&ipv6(ll_src, v6_dst, 64)));
    }
}
