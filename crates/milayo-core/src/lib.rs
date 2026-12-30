pub mod api;
pub mod awg_conf;
pub mod config;
pub mod dns_server;
pub mod doctor;
pub mod dpi_notes;
pub mod guard;
pub mod masque;
pub mod masque_reg;
#[cfg(windows)]
pub mod masque_tun;
pub mod mixed_proxy;
pub mod network_probe;
pub mod network_profile;
pub mod strategy_batch;
pub mod strategy_catalog;
#[cfg(windows)]
pub mod sys_proxy;
pub mod tg_proxy;
#[cfg(windows)]
pub mod tun_win;
pub mod warpscout;
#[cfg(windows)]
pub mod windivert;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use vela_autopilot::AutopilotController;
use vela_dns::{SmartDnsConfig, SmartDnsResolver};
use vela_dpi::{DpiProfilePreset, DpiProxyController, DpiUserOverrides, set_dpi_user_overrides};

use crate::api::ControlApiServer;
use crate::config::MilaConfig;
use crate::dns_server::SmartDnsServer;
use crate::masque::MasqueSocksServer;
use crate::mixed_proxy::{MixedProxyServer, MixedSmartDns};
#[cfg(windows)]
use crate::sys_proxy::WindowsSystemProxy;
use crate::tg_proxy::{TgProxyInfo, TgWsProxyServer};
#[cfg(windows)]
use crate::tun_win::WinTunRuntime;

/// Installs the process-wide `rustls` `aws-lc-rs` crypto provider once.
///
/// Must run before any `tg-ws-proxy-rs` or `usque-*` TLS client config is created:
/// - `usque-crypto` requires `aws-lc-rs` as the process-wide default provider.
/// - `tg-ws-proxy-rs` gracefully reuses whatever default provider is already installed.
/// - `vela-*` crates explicitly pass `ring` per `ClientConfig` and never conflict.
pub fn init_crypto() {
    usque_crypto::init();
}

pub struct MilaEngine {
    config: MilaConfig,
    dpi: Arc<DpiProxyController>,
    autopilot: Mutex<Option<Arc<AutopilotController>>>,
    autopilot_enabled: AtomicBool,
    last_autopilot_json: Mutex<String>,
    dns_config: Mutex<SmartDnsConfig>,
    dns_resolver: Arc<SmartDnsResolver>,
    dns_server: Mutex<Option<Arc<SmartDnsServer>>>,
    mixed_proxy: Mutex<Option<MixedProxyServer>>,
    tg_server: Mutex<Option<TgWsProxyServer>>,
    masque_server: Mutex<Option<MasqueSocksServer>>,
    #[cfg(windows)]
    tun_runtime: Mutex<Option<WinTunRuntime>>,
    #[cfg(windows)]
    masque_tun: Mutex<Option<crate::masque_tun::MasqueTunRuntime>>,
    #[cfg(windows)]
    sys_proxy: Mutex<Option<WindowsSystemProxy>>,
    tick_shutdown: Mutex<Option<watch::Sender<bool>>>,
    tick_task: Mutex<Option<JoinHandle<()>>>,
    api_server: Mutex<Option<ControlApiServer>>,
    network_key: Mutex<String>,
    guard_path: std::path::PathBuf,
    guard_watchdog_spawned: AtomicBool,
}

fn ai_dot_bootstrap_for_sni(sni: &str) -> Vec<std::net::Ipv4Addr> {
    match sni.trim().to_ascii_lowercase().as_str() {
        "" | "auto" | "dns.malw.link" => Vec::new(),
        "dns.magicdns.ru" => vec![
            std::net::Ipv4Addr::new(109, 120, 187, 249),
            std::net::Ipv4Addr::new(217, 144, 190, 216),
        ],
        "d.webshiftvpn.ru" => vec![std::net::Ipv4Addr::new(31, 31, 207, 68)],
        "dns.bezmezhau.com" => vec![std::net::Ipv4Addr::new(143, 20, 64, 55)],
        "free.pereval.top" => vec![std::net::Ipv4Addr::new(153, 80, 200, 170)],
        "dns.wlrus.cfd" => vec![
            std::net::Ipv4Addr::new(138, 124, 254, 134),
            std::net::Ipv4Addr::new(95, 85, 240, 254),
        ],
        "dns.zapret.moe" => vec![
            std::net::Ipv4Addr::new(104, 21, 15, 208),
            std::net::Ipv4Addr::new(172, 67, 164, 60),
        ],
        "dns.comss.one" => vec![
            std::net::Ipv4Addr::new(91, 107, 124, 176),
            std::net::Ipv4Addr::new(45, 8, 146, 108),
        ],
        _ => Vec::new(),
    }
}

impl MilaEngine {
    pub fn new(config: MilaConfig) -> Arc<Self> {
        init_crypto();

        let ai_dot_sni = {
            let trimmed = config.ai_dot_sni.trim();
            if trimmed.is_empty() {
                SmartDnsConfig::default().ai_dot_sni
            } else {
                trimmed.to_owned()
            }
        };
        let ai_dot_bootstrap_v4 = ai_dot_bootstrap_for_sni(&ai_dot_sni);
        let fallback_udp_ip = {
            let trimmed = config.dns_fallback_ip.trim();
            if trimmed.parse::<std::net::IpAddr>().is_ok() {
                trimmed.to_owned()
            } else {
                SmartDnsConfig::default().fallback_udp_ip
            }
        };
        let smart_dns_cfg = SmartDnsConfig {
            ai_split_enabled: config.ai_smart_dns,
            game_dns_enabled: config.game_smart_dns,
            youtube_eu_doh_enabled: config.youtube_eu_doh,
            doh_provider: config.dns_provider.trim().to_ascii_lowercase(),
            custom_doh_url: config.custom_doh_url.trim().to_owned(),
            ai_dot_sni,
            ai_dot_bootstrap_v4,
            fallback_udp_ip,
            suppress_aaaa_and_https_svcb: config.suppress_aaaa,
            is_mobile: config.is_mobile_profile(),
            ..SmartDnsConfig::default()
        };

        let dpi = Arc::new(DpiProxyController::new());
        let autopilot = Arc::new(AutopilotController::new());
        autopilot.update_dns_config(smart_dns_cfg.clone());
        let dns_resolver = Arc::new(SmartDnsResolver::new(smart_dns_cfg.clone()));
        let guard_path = crate::guard::state_path_for_store(&config.store_path);
        let resolved_network_key = crate::network_profile::resolve_network_key(&config.network_key);

        let engine = Arc::new(Self {
            autopilot_enabled: AtomicBool::new(
                config.autopilot_enabled
                    && config.custom_dsl.as_deref().unwrap_or("").trim().is_empty(),
            ),
            config,
            dpi,
            autopilot: Mutex::new(Some(Arc::clone(&autopilot))),
            last_autopilot_json: Mutex::new("{\"state\":\"idle\"}".to_owned()),
            dns_config: Mutex::new(smart_dns_cfg),
            dns_resolver,
            dns_server: Mutex::new(None),
            mixed_proxy: Mutex::new(None),
            tg_server: Mutex::new(None),
            masque_server: Mutex::new(None),
            #[cfg(windows)]
            tun_runtime: Mutex::new(None),
            #[cfg(windows)]
            masque_tun: Mutex::new(None),
            #[cfg(windows)]
            sys_proxy: Mutex::new(None),
            tick_shutdown: Mutex::new(None),
            tick_task: Mutex::new(None),
            api_server: Mutex::new(None),
            network_key: Mutex::new(resolved_network_key),
            guard_path,
            guard_watchdog_spawned: AtomicBool::new(false),
        });

        // Wire Autopilot cascade callback -> DPI proxy & Windows TUN hot-swap
        {
            let eng_weak = Arc::downgrade(&engine);
            let dpi_ref = Arc::clone(&engine.dpi);
            let is_mobile = engine.config.is_mobile_profile();
            autopilot.set_apply_callback(Arc::new(move |preset, cascade| {
                if vela_dpi::current_dpi_user_overrides().has_custom_dsl() {
                    return;
                }
                let dsl = vela_dpi::format_cascade_as_dsl(cascade);
                match dpi_ref.apply_custom_cascade(preset, is_mobile, cascade.to_vec()) {
                    Ok(()) => info!(preset = preset.as_str(), groups = cascade.len(), %dsl, "Autopilot applied DPI cascade"),
                    Err(err) => warn!(%err, "Autopilot failed to apply DPI cascade"),
                }
                #[cfg(windows)]
                if let Some(eng) = eng_weak.upgrade()
                    && let Some(tun) = eng.tun_runtime.lock().as_ref()
                {
                    let _ = tun
                        .context()
                        .apply_custom_dpi_cascade(preset, cascade.to_vec());
                }
            }));
        }

        // Wire Autopilot diagnosis callback -> structured log & hybrid YouTube WARP failover
        {
            let eng_weak = Arc::downgrade(&engine);
            autopilot.set_diagnosis_callback(Arc::new(move |diag| {
                info!(
                    diagnosis = diag.as_str(),
                    "Autopilot network diagnosis updated"
                );
                #[cfg(windows)]
                if let Some(eng) = eng_weak.upgrade()
                    && let Some(tun) = eng.tun_runtime.lock().as_ref()
                {
                    match diag {
                        vela_autopilot::NetworkDiagnosis::DpiBypassActive => {
                            let _ = tun.context().set_hybrid_youtube_warp_failover(false);
                        }
                        vela_autopilot::NetworkDiagnosis::TspuHardBlock
                        | vela_autopilot::NetworkDiagnosis::TspuThrottled16Kb
                        | vela_autopilot::NetworkDiagnosis::RegionalWhitelist => {
                            let _ = tun.context().set_hybrid_youtube_warp_failover(true);
                        }
                        _ => {}
                    }
                }
            }));
        }

        // Wire Autopilot YouTube proxy callback -> live Smart-DNS & TUN config update
        {
            let eng_weak = Arc::downgrade(&engine);
            autopilot.set_youtube_proxy_callback(Arc::new(move |proxy_ip| {
                if let Some(eng) = eng_weak.upgrade() {
                    let mut cfg = eng.dns_config.lock();
                    cfg.verified_youtube_proxy_v4 = proxy_ip;
                    let updated = cfg.clone();
                    drop(cfg);
                    eng.dns_resolver.update_config(updated);
                    #[cfg(windows)]
                    if let Some(tun) = eng.tun_runtime.lock().as_ref() {
                        let _ = tun.context().set_verified_youtube_proxy_v4(proxy_ip);
                    }
                    info!(?proxy_ip, "Updated Smart-DNS verified YouTube proxy");
                }
            }));
        }

        engine
    }

    fn autopilot(&self) -> Option<Arc<AutopilotController>> {
        self.autopilot.lock().clone()
    }

    pub fn current_network_key(&self) -> String {
        self.network_key.lock().clone()
    }

    fn ensure_guard_watchdog(&self) {
        if !self.guard_watchdog_spawned.swap(true, Ordering::AcqRel) {
            crate::guard::spawn_watchdog(&self.guard_path);
        }
    }

    fn sample_combined_dpi_counters(&self) -> vela_dpi::DpiCounterSample {
        #[allow(unused_mut)]
        let mut s = self.dpi.sample_counters();
        #[cfg(windows)]
        if let Some(tun) = self.tun_runtime.lock().as_ref() {
            let t = tun.context().dpi_telemetry.sample_counters();
            s.total_connections = s.total_connections.saturating_add(t.total_connections);
            s.handshake_ok = s.handshake_ok.saturating_add(t.handshake_ok);
            s.zero_eof_count = s.zero_eof_count.saturating_add(t.zero_eof_count);
            s.tcp_reset_count = s.tcp_reset_count.saturating_add(t.tcp_reset_count);
            s.syn_timeout_count = s.syn_timeout_count.saturating_add(t.syn_timeout_count);
            s.tls_blackhole_count = s.tls_blackhole_count.saturating_add(t.tls_blackhole_count);
            s.throttled_16kb_flows = s
                .throttled_16kb_flows
                .saturating_add(t.throttled_16kb_flows);
            s.rx_bytes = s.rx_bytes.saturating_add(t.rx_bytes);
            s.tx_bytes = s.tx_bytes.saturating_add(t.tx_bytes);
            for i in 0..4 {
                s.group_wins[i] = s.group_wins[i].saturating_add(t.group_wins[i]);
            }
        }
        s
    }

    pub async fn start(self: &Arc<Self>) -> Result<MilaRuntimeEndpoints> {
        match self.start_inner().await {
            Ok(endpoints) => Ok(endpoints),
            Err(err) => {
                // Roll back any subsystems that already started to avoid orphan listeners.
                self.stop().await;
                Err(err)
            }
        }
    }

    async fn start_inner(self: &Arc<Self>) -> Result<MilaRuntimeEndpoints> {
        if let Some(parent) = self.config.store_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(parent);
        }
        {
            let host = self.config.socks_bind_host.trim();
            let loopback = host.is_empty()
                || host.eq_ignore_ascii_case("localhost")
                || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
            if !loopback && self.config.socks_auth.is_none() {
                anyhow::bail!(
                    "refusing to bind the mixed proxy on non-loopback host '{host}' without authentication (set --socks-auth user:password or MilaConfig::socks_auth)"
                );
            }
            if let Some(auth) = self.config.socks_auth.as_ref()
                && (auth.username.trim().is_empty() || auth.password.is_empty())
            {
                anyhow::bail!("proxy authentication requires a non-empty username and password");
            }
        }
        // TUN + WARP MASQUE is supported on Windows via the native `MasqueTunRuntime`
        // (Wintun raw IP packets <-> usque TunnelSupervisor). On other platforms TUN is unavailable.
        // Recover any global OS state (system proxy / NRPT / Wintun routes) left behind by a
        // previous abnormal exit before installing new state.
        if crate::guard::cleanup_state(&self.guard_path) {
            warn!(path = %self.guard_path.display(), "recovered global OS state after previous abnormal exit");
        }

        if let Some(dsl) = self.config.custom_dsl.as_deref()
            && !dsl.trim().is_empty()
        {
            set_dpi_user_overrides(DpiUserOverrides {
                custom_args: dsl.trim().to_owned(),
                ..DpiUserOverrides::default()
            });
        } else {
            set_dpi_user_overrides(DpiUserOverrides::default());
        }

        let preset = self.config.resolve_preset();
        let is_mobile = self.config.is_mobile_profile();

        // 1. Start internal `vela-dpi` SOCKS5 on an ephemeral loopback port; the public
        //    mixed proxy (HTTP CONNECT + HTTP + SOCKS5 + SOCKS4a + Smart-DNS) fronts it.
        let dpi_ref = Arc::clone(&self.dpi);
        let dpi_internal_port =
            tokio::task::spawn_blocking(move || dpi_ref.start("127.0.0.1", 0, preset, is_mobile))
                .await
                .context("DPI proxy start task panicked")?
                .context("failed to start internal Vela DPI SOCKS5 server")?;
        let dpi_internal_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dpi_internal_port);
        info!(
            %dpi_internal_addr,
            preset = preset.as_str(),
            "Internal Vela DPI SOCKS5 engine started"
        );

        let dns_addr = if let Some(bind_addr) = self.config.dns_bind_addr {
            let srv = Arc::new(
                SmartDnsServer::start_with_resolver(bind_addr, Arc::clone(&self.dns_resolver))
                    .await
                    .with_context(|| format!("failed to start Smart-DNS server on {bind_addr}"))?,
            );
            let actual = srv.bind_addr();
            *self.dns_server.lock() = Some(srv);
            Some(actual)
        } else {
            None
        };

        let tg_info = if let Some(tg_cfg_ref) = self.config.tg_proxy.as_ref() {
            let mut tg_cfg = tg_cfg_ref.clone();
            #[cfg(windows)]
            if self.config.tun.is_some() && tg_cfg.socks_port.is_none() {
                // Port 0 allocates an ephemeral loopback port for `vela-tun` Telegram DC routing.
                tg_cfg.socks_port = Some(0);
            }
            // Always route Telegram WS outbound through the protected local `vela-dpi` SOCKS5
            // listener (in both Local Proxy and TUN modes) so Cloudflare proxy domains
            // (`kws*.pclead.co.uk` etc.) bypass ISP TLS throttling and never loop into Wintun.
            let has_outbound_override = tg_cfg.extra_args.as_deref().is_some_and(|a| {
                a.contains("--outbound-proxy") || a.contains("--no-outbound-proxy")
            });
            if !has_outbound_override {
                let mut extra = tg_cfg.extra_args.unwrap_or_default();
                if !extra.is_empty() {
                    extra.push(' ');
                }
                extra.push_str(&format!(
                    "--outbound-proxy socks5://127.0.0.1:{dpi_internal_port}"
                ));
                tg_cfg.extra_args = Some(extra);
            }
            let srv = TgWsProxyServer::start(&tg_cfg)
                .await
                .context("failed to start Telegram MTProto WS proxy")?;
            let info = srv.info();
            *self.tg_server.lock() = Some(srv);
            info
        } else {
            None
        };

        // In TUN mode with `masque: Some(_)` the MASQUE session is owned by `MasqueTunRuntime`
        // (system-wide L3); only start the local MASQUE SOCKS5 server when TUN is not active.
        let tun_owns_masque = {
            #[cfg(windows)]
            {
                self.config.tun.is_some()
            }
            #[cfg(not(windows))]
            {
                false
            }
        };
        let masque_addr = if tun_owns_masque {
            None
        } else if let Some(masque_cfg) = self.config.masque.as_ref() {
            let srv = MasqueSocksServer::start(masque_cfg)
                .await
                .context("failed to start Cloudflare WARP MASQUE proxy")?;
            let addr = srv.bind_addr();
            *self.masque_server.lock() = Some(srv);
            Some(addr)
        } else {
            None
        };

        // Start unified HTTP CONNECT + HTTP + SOCKS5 + SOCKS4a frontend on `socks_bind_host:socks_port`.
        // In Local MASQUE mode it fronts WARP MASQUE so Windows browsers can use HTTP CONNECT directly;
        // otherwise it resolves domains through Smart-DNS (AI Smart-DNS + YouTube EU DoH) and forwards to `vela-dpi`.
        let use_masque_upstream = {
            #[cfg(windows)]
            {
                masque_addr.is_some() && self.config.tun.is_none()
            }
            #[cfg(not(windows))]
            {
                masque_addr.is_some()
            }
        };
        let (mixed_upstream, mixed_dns) = if use_masque_upstream {
            (masque_addr.expect("masque_addr checked"), None)
        } else {
            (
                dpi_internal_addr,
                Some(MixedSmartDns {
                    resolver: Arc::clone(&self.dns_resolver),
                    direct_ai_bypass: self.config.ai_smart_dns,
                    direct_game_bypass: self.config.game_smart_dns,
                    direct_ru_bypass: true,
                    bypass_domains: self.config.bypass_domains.clone(),
                }),
            )
        };
        let mixed_srv = MixedProxyServer::start(
            &self.config.socks_bind_host,
            self.config.socks_port,
            mixed_upstream,
            mixed_dns,
            self.config.socks_auth.clone(),
        )
        .await
        .context("failed to start unified local HTTP/SOCKS5 proxy")?;
        let mixed_bind_addr = mixed_srv.bind_addr();
        *self.mixed_proxy.lock() = Some(mixed_srv);

        #[cfg(windows)]
        let tun_summary = if let Some(tun_cfg) = self.config.tun.as_ref()
            && let Some(masque_cfg) = self.config.masque.as_ref()
        {
            self.ensure_guard_watchdog();
            let rt =
                crate::masque_tun::MasqueTunRuntime::start(masque_cfg, tun_cfg, &self.guard_path)
                    .await
                    .context("failed to start Windows L3 WARP MASQUE TUN router")?;
            let summary = format!(
                "{} (mode=masque-{}, physical_if={})",
                rt.adapter_name(),
                rt.transport(),
                rt.physical_if_index()
            );
            *self.masque_tun.lock() = Some(rt);
            Some(summary)
        } else if let Some(tun_cfg) = self.config.tun.as_ref() {
            let mut dns_cfg = self.dns_config.lock().clone();
            dns_cfg.warp_split_enabled = tun_cfg.mode == crate::tun_win::TunMode::Hybrid;
            dns_cfg.custom_warp_split_domains = tun_cfg.custom_warp_split_domains.clone();
            dns_cfg.custom_bypass_domains = tun_cfg.custom_bypass_domains.clone();
            let mirrly_socks5_port = tg_info
                .as_ref()
                .and_then(|i| i.socks_addr)
                .map(|a| a.port())
                .unwrap_or(0);
            let router_cfg = vela_tun::TunRouterConfig {
                mtu: tun_cfg.mtu,
                dpi_preset: preset,
                is_mobile,
                mirrly_socks5_port,
                drop_quic_on_443: true,
                dns_config: dns_cfg,
            };
            self.ensure_guard_watchdog();
            let rt = WinTunRuntime::start(tun_cfg, router_cfg, &self.guard_path)
                .await
                .context("failed to start Windows L3 Wintun router")?;
            let summary = format!(
                "{} (mode={}, physical_if={})",
                rt.adapter_name(),
                rt.mode().as_str(),
                rt.physical_if_index()
            );
            *self.tun_runtime.lock() = Some(rt);
            Some(summary)
        } else {
            None
        };
        #[cfg(not(windows))]
        let tun_summary: Option<String> = None;

        #[cfg(windows)]
        let system_proxy_addr = if self.config.system_proxy && self.config.tun.is_none() {
            let backup_path = self
                .config
                .store_path
                .parent()
                .map(|p| p.join("sys-proxy-backup.json"));
            self.ensure_guard_watchdog();
            let backup_for_guard = backup_path.clone();
            let guard = WindowsSystemProxy::enable_local_proxy(
                &self.config.socks_bind_host,
                mixed_bind_addr.port(),
                backup_path,
            )
            .context("failed to enable Windows system HTTP/HTTPS proxy")?;
            if let Some(path) = backup_for_guard {
                crate::guard::update_state(&self.guard_path, |state| {
                    state.backup_path = Some(path.display().to_string());
                });
            }
            let active = guard.active_server().to_owned();
            *self.sys_proxy.lock() = Some(guard);
            Some(active)
        } else {
            None
        };
        #[cfg(not(windows))]
        let system_proxy_addr: Option<String> = None;

        if self.autopilot_enabled.load(Ordering::Acquire) {
            self.start_autopilot_probe(self.config.force_rescan);
        }

        let (tx, mut rx) = watch::channel(false);
        *self.tick_shutdown.lock() = Some(tx);
        let eng = Arc::clone(self);
        let auto_network_key = {
            let trimmed = self.config.network_key.trim();
            trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto")
        };
        let tick_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            let mut tick_count: u64 = 0;
            let mut last_wall = SystemTime::now();
            let mut last_mono = Instant::now();
            loop {
                tokio::select! {
                    biased;
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        tick_count = tick_count.wrapping_add(1);

                        // Detect system sleep/hibernation resume (wall clock jumped far ahead of
                        // monotonic ticks) and flush stale DNS / DPI host caches immediately.
                        let now_wall = SystemTime::now();
                        let now_mono = Instant::now();
                        let wall_gap = now_wall
                            .duration_since(last_wall)
                            .unwrap_or_default();
                        let mono_gap = now_mono.saturating_duration_since(last_mono);
                        last_wall = now_wall;
                        last_mono = now_mono;
                        if wall_gap > Duration::from_secs(30) || mono_gap > Duration::from_secs(30) {
                            info!(
                                wall_gap_secs = wall_gap.as_secs(),
                                "System wake from sleep detected; flushing DNS and DPI caches"
                            );
                            eng.dns_resolver.clear_cache();
                            vela_dpi::clear_host_strategy_cache();
                        }

                        // Self-heal internal `vela-dpi` SOCKS5 listener if it ever stopped unexpectedly.
                        if eng.dpi.listen_port() == 0 {
                            let dpi_ref = Arc::clone(&eng.dpi);
                            let p = eng.config.resolve_preset();
                            let mob = eng.config.is_mobile_profile();
                            let target_port = dpi_internal_port;
                            match tokio::task::spawn_blocking(move || {
                                dpi_ref.start("127.0.0.1", target_port, p, mob)
                            })
                            .await
                            {
                                Ok(Ok(bound)) => {
                                    warn!(port = bound, "Internal Vela DPI SOCKS5 listener auto-recovered");
                                }
                                Ok(Err(err)) => {
                                    warn!(%err, "Failed to auto-recover internal Vela DPI SOCKS5 listener");
                                }
                                Err(err) => {
                                    warn!(%err, "DPI auto-recovery task panicked");
                                }
                            }
                        }

                        if let Some(ap) = eng.autopilot() {
                            let sample = eng.sample_combined_dpi_counters();
                            let auto = eng.autopilot_enabled.load(Ordering::Acquire);
                            let snap = ap.tick_and_snapshot_json(sample, auto);
                            *eng.last_autopilot_json.lock() = snap;
                        }
                        // Poll Win32 WLAN/uplink state off the async worker threads every ~15s,
                        // and only when the user did not pin an explicit `--network-key`.
                        if auto_network_key
                            && tick_count.is_multiple_of(5)
                            && let Ok(Some(detected)) =
                                tokio::task::spawn_blocking(crate::network_profile::detect_network_key)
                                    .await
                        {
                            let changed = {
                                let mut cur = eng.network_key.lock();
                                if *cur != detected {
                                    info!(from = %*cur, to = %detected, "Network change detected");
                                    *cur = detected;
                                    true
                                } else {
                                    false
                                }
                            };
                            if changed {
                                eng.dns_resolver.clear_cache();
                                vela_dpi::clear_host_strategy_cache();
                                if eng.autopilot_enabled.load(Ordering::Acquire) {
                                    eng.start_autopilot_probe(true);
                                }
                            }
                        }
                    }
                }
            }
        });
        *self.tick_task.lock() = Some(tick_handle);

        let api_addr = if let Some(bind_addr) = self.config.api_bind_addr {
            let srv =
                ControlApiServer::start(bind_addr, Arc::clone(self), self.config.api_token.clone())
                    .await
                    .with_context(|| format!("failed to start HTTP control API on {bind_addr}"))?;
            let actual = srv.bind_addr();
            *self.api_server.lock() = Some(srv);
            Some(actual)
        } else {
            None
        };

        Ok(MilaRuntimeEndpoints {
            socks_addr: mixed_bind_addr.to_string(),
            dns_addr,
            tg_info,
            masque_addr,
            tun_summary,
            system_proxy_addr,
            api_addr,
        })
    }

    fn start_autopilot_probe(&self, force_rescan: bool) {
        let preset = self.config.resolve_preset();
        let is_mobile = self.config.is_mobile_profile();
        let network_key = self.current_network_key();
        info!(
            network = %network_key,
            isp_asn = %self.config.isp_asn,
            force_rescan,
            "Starting Vela Autopilot canary screening"
        );
        if let Some(ap) = self.autopilot() {
            ap.start_probe(
                &self.config.store_path,
                &network_key,
                &self.config.isp_asn,
                is_mobile,
                preset,
                force_rescan,
            );
        }
    }

    pub fn trigger_rescan(&self) {
        self.autopilot_enabled.store(true, Ordering::Release);
        set_dpi_user_overrides(DpiUserOverrides::default());
        self.dpi.reapply_dpi_config();
        #[cfg(windows)]
        if let Some(tun) = self.tun_runtime.lock().as_ref() {
            tun.context().reapply_dpi_config();
        }
        self.start_autopilot_probe(true);
    }

    pub fn set_custom_dsl(&self, dsl: Option<String>) -> String {
        match dsl {
            Some(raw) if !raw.trim().is_empty() => {
                match vela_dpi::parse_byedpi_strategy(raw.trim()) {
                    Ok(parsed) => {
                        set_dpi_user_overrides(DpiUserOverrides {
                            custom_args: raw.trim().to_owned(),
                            ..DpiUserOverrides::default()
                        });
                        self.autopilot_enabled.store(false, Ordering::Release);
                        if let Some(ap) = self.autopilot() {
                            ap.cancel_probe();
                        }
                        self.dpi.reapply_dpi_config();
                        #[cfg(windows)]
                        if let Some(tun) = self.tun_runtime.lock().as_ref() {
                            tun.context().reapply_dpi_config();
                        }
                        serde_json::json!({
                            "ok": true,
                            "mode": "manual_dsl",
                            "groups": parsed.groups.len(),
                            "warnings": parsed.warnings,
                            "windows_warnings": crate::dpi_notes::windows_dpi_warnings(raw.trim()),
                        })
                        .to_string()
                    }
                    Err(err) => serde_json::json!({
                        "ok": false,
                        "error": err,
                    })
                    .to_string(),
                }
            }
            _ => {
                set_dpi_user_overrides(DpiUserOverrides::default());
                let autopilot_on = self.config.autopilot_enabled;
                self.autopilot_enabled
                    .store(autopilot_on, Ordering::Release);
                self.dpi.reapply_dpi_config();
                #[cfg(windows)]
                if let Some(tun) = self.tun_runtime.lock().as_ref() {
                    tun.context().reapply_dpi_config();
                }
                if autopilot_on {
                    self.start_autopilot_probe(false);
                }
                serde_json::json!({
                    "ok": true,
                    "mode": "autopilot",
                    "autopilot_enabled": autopilot_on,
                })
                .to_string()
            }
        }
    }

    pub fn status_json(&self) -> String {
        let dpi_json = self.dpi.snapshot_telemetry_json();
        let autopilot_json = self.last_autopilot_json.lock().clone();
        let dns_json = self
            .dns_server
            .lock()
            .as_ref()
            .map(|d| d.snapshot_json())
            .unwrap_or_else(|| "{\"running\":false}".to_owned());
        let tg_json = self
            .tg_server
            .lock()
            .as_ref()
            .map(|t| t.snapshot_json())
            .unwrap_or_else(|| "{\"running\":false}".to_owned());
        let masque_json = self
            .masque_server
            .lock()
            .as_ref()
            .map(|m| m.snapshot_json())
            .unwrap_or_else(|| "{\"running\":false}".to_owned());
        #[cfg(windows)]
        let tun_json = if let Some(t) = self.tun_runtime.lock().as_ref() {
            t.snapshot_json()
        } else if let Some(m) = self.masque_tun.lock().as_ref() {
            m.snapshot_json()
        } else {
            "{\"running\":false}".to_owned()
        };
        #[cfg(not(windows))]
        let tun_json = "{\"running\":false}".to_owned();
        #[cfg(windows)]
        let sys_proxy_json = self
            .sys_proxy
            .lock()
            .as_ref()
            .map(|p| {
                serde_json::json!({ "enabled": true, "server": p.active_server() }).to_string()
            })
            .unwrap_or_else(|| "{\"enabled\":false}".to_owned());
        #[cfg(not(windows))]
        let sys_proxy_json = "{\"enabled\":false}".to_owned();
        let warpscout_found =
            crate::warpscout::find_warpscout_binary(self.config.warpscout_bin.as_deref())
                .map(|p| p.display().to_string());

        let parse = |raw: String| {
            serde_json::from_str::<serde_json::Value>(&raw).unwrap_or(serde_json::Value::Null)
        };
        serde_json::json!({
            "service": "Mila YO",
            "version": env!("CARGO_PKG_VERSION"),
            "dpi": parse(dpi_json),
            "autopilot": parse(autopilot_json),
            "dns": parse(dns_json),
            "tg_proxy": parse(tg_json),
            "masque": parse(masque_json),
            "tun": parse(tun_json),
            "system_proxy": parse(sys_proxy_json),
            "warpscout": warpscout_found,
        })
        .to_string()
    }

    pub fn probe_dsl_blocking(&self, raw_args: &str, timeout_ms: u64) -> String {
        match self.autopilot() {
            Some(ap) => {
                ap.probe_custom_strategy_json(raw_args, self.config.is_mobile_profile(), timeout_ms)
            }
            None => "{\"ok\":false,\"error\":\"engine_stopped\"}".to_owned(),
        }
    }

    pub async fn stop(&self) {
        let tick_tx = self.tick_shutdown.lock().take();
        if let Some(tx) = tick_tx {
            let _ = tx.send(true);
        }
        let tick_handle = self.tick_task.lock().take();
        if let Some(handle) = tick_handle {
            let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
        }
        let api = self.api_server.lock().take();
        if let Some(api) = api {
            api.stop().await;
        }
        #[cfg(windows)]
        {
            if let Some(mut sp) = self.sys_proxy.lock().take() {
                sp.restore();
            }
            crate::guard::update_state(&self.guard_path, |state| {
                state.backup_path = None;
            });
            let tun = self.tun_runtime.lock().take();
            if let Some(tun) = tun {
                tun.stop().await;
            }
            let masque_tun = self.masque_tun.lock().take();
            if let Some(masque_tun) = masque_tun {
                masque_tun.stop().await;
            }
        }
        let mixed = self.mixed_proxy.lock().take();
        if let Some(mixed) = mixed {
            mixed.stop().await;
        }
        let masque = self.masque_server.lock().take();
        if let Some(masque) = masque {
            masque.stop().await;
        }
        let tg = self.tg_server.lock().take();
        if let Some(tg) = tg {
            tg.stop().await;
        }
        let dns = self.dns_server.lock().take();
        if let Some(dns) = dns {
            dns.stop().await;
        }
        let ap = self.autopilot.lock().take();
        let dpi_ref = Arc::clone(&self.dpi);
        let _ = tokio::task::spawn_blocking(move || {
            if let Some(ap) = ap {
                ap.cancel_probe();
                drop(ap);
            }
            dpi_ref.stop();
        })
        .await;
        // Remove the guard file once every piece of global OS state has been restored.
        let guard_path = self.guard_path.clone();
        crate::guard::update_state(&guard_path, |state| {
            *state = crate::guard::GuardState::default();
        });
        info!("Mila YO engine stopped cleanly");
    }
}

#[derive(Debug, Clone)]
pub struct MilaRuntimeEndpoints {
    pub socks_addr: String,
    pub dns_addr: Option<SocketAddr>,
    pub tg_info: Option<TgProxyInfo>,
    pub masque_addr: Option<SocketAddr>,
    pub tun_summary: Option<String>,
    pub system_proxy_addr: Option<String>,
    pub api_addr: Option<SocketAddr>,
}

pub fn describe_presets() -> Vec<(&'static str, DpiProfilePreset, String)> {
    [
        ("auto", DpiProfilePreset::AutoBalanced),
        ("home", DpiProfilePreset::HomeIsp),
        ("mobile", DpiProfilePreset::MobileLte),
        ("aggressive16k", DpiProfilePreset::Aggressive16KbBypass),
    ]
    .into_iter()
    .map(|(name, preset)| {
        let dsl = vela_dpi::format_cascade_as_dsl(&preset.build_cascade());
        (name, preset, dsl)
    })
    .collect()
}
