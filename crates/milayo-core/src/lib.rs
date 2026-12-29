pub mod api;
pub mod awg_conf;
pub mod config;
pub mod dns_server;
pub mod doctor;
pub mod masque;
pub mod mixed_proxy;
pub mod network_probe;
#[cfg(windows)]
pub mod sys_proxy;
pub mod tg_proxy;
#[cfg(windows)]
pub mod tun_win;
pub mod warpscout;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use parking_lot::Mutex;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use vela_autopilot::AutopilotController;
use vela_dns::{SmartDnsConfig, SmartDnsResolver};
use vela_dpi::{
    DpiProfilePreset, DpiProxyController, DpiUserOverrides, set_dpi_user_overrides,
};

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
    sys_proxy: Mutex<Option<WindowsSystemProxy>>,
    tick_shutdown: Mutex<Option<watch::Sender<bool>>>,
    tick_task: Mutex<Option<JoinHandle<()>>>,
    api_server: Mutex<Option<ControlApiServer>>,
}

impl MilaEngine {
    pub fn new(config: MilaConfig) -> Arc<Self> {
        init_crypto();

        let smart_dns_cfg = SmartDnsConfig {
            ai_split_enabled: config.ai_smart_dns,
            game_dns_enabled: config.game_smart_dns,
            youtube_eu_doh_enabled: config.youtube_eu_doh,
            is_mobile: config.is_mobile_profile(),
            ..SmartDnsConfig::default()
        };

        let dpi = Arc::new(DpiProxyController::new());
        let autopilot = Arc::new(AutopilotController::new());
        autopilot.update_dns_config(smart_dns_cfg.clone());
        let dns_resolver = Arc::new(SmartDnsResolver::new(smart_dns_cfg.clone()));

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
            sys_proxy: Mutex::new(None),
            tick_shutdown: Mutex::new(None),
            tick_task: Mutex::new(None),
            api_server: Mutex::new(None),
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
                info!(diagnosis = diag.as_str(), "Autopilot network diagnosis updated");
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
            s.throttled_16kb_flows = s.throttled_16kb_flows.saturating_add(t.throttled_16kb_flows);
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
        let dpi_internal_port = tokio::task::spawn_blocking(move || {
            dpi_ref.start("127.0.0.1", 0, preset, is_mobile)
        })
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
            if self.config.tun.is_some() {
                if tg_cfg.socks_port.is_none() {
                    // Port 0 allocates an ephemeral loopback port and avoids conflicts with other proxies.
                    tg_cfg.socks_port = Some(0);
                }
                // Route Telegram WS outbound through protected local DPI SOCKS5 so it never loops into Wintun.
                let has_outbound = tg_cfg
                    .extra_args
                    .as_deref()
                    .is_some_and(|a| a.contains("--outbound-proxy"));
                if !has_outbound {
                    let mut extra = tg_cfg.extra_args.unwrap_or_default();
                    if !extra.is_empty() {
                        extra.push(' ');
                    }
                    extra.push_str(&format!(
                        "--outbound-proxy socks5://127.0.0.1:{dpi_internal_port}"
                    ));
                    tg_cfg.extra_args = Some(extra);
                }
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

        let masque_addr = if let Some(masque_cfg) = self.config.masque.as_ref() {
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
                }),
            )
        };
        let mixed_srv = MixedProxyServer::start(
            &self.config.socks_bind_host,
            self.config.socks_port,
            mixed_upstream,
            mixed_dns,
        )
        .await
        .context("failed to start unified local HTTP/SOCKS5 proxy")?;
        let mixed_bind_addr = mixed_srv.bind_addr();
        *self.mixed_proxy.lock() = Some(mixed_srv);

        #[cfg(windows)]
        let tun_summary = if let Some(tun_cfg) = self.config.tun.as_ref() {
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
            let rt = WinTunRuntime::start(tun_cfg, router_cfg)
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
            let guard = WindowsSystemProxy::enable_local_proxy(
                &self.config.socks_bind_host,
                mixed_bind_addr.port(),
                backup_path,
            )
            .context("failed to enable Windows system HTTP/HTTPS proxy")?;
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
        let tick_handle = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3));
            loop {
                tokio::select! {
                    biased;
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        if let Some(ap) = eng.autopilot() {
                            let sample = eng.sample_combined_dpi_counters();
                            let auto = eng.autopilot_enabled.load(Ordering::Acquire);
                            let snap = ap.tick_and_snapshot_json(sample, auto);
                            *eng.last_autopilot_json.lock() = snap;
                        }
                    }
                }
            }
        });
        *self.tick_task.lock() = Some(tick_handle);

        let api_addr = if let Some(bind_addr) = self.config.api_bind_addr {
            let srv = ControlApiServer::start(bind_addr, Arc::clone(self))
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
        info!(
            network = %self.config.network_key,
            isp_asn = %self.config.isp_asn,
            force_rescan,
            "Starting Vela Autopilot canary screening"
        );
        if let Some(ap) = self.autopilot() {
            ap.start_probe(
                &self.config.store_path,
                &self.config.network_key,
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
                self.autopilot_enabled.store(true, Ordering::Release);
                self.dpi.reapply_dpi_config();
                #[cfg(windows)]
                if let Some(tun) = self.tun_runtime.lock().as_ref() {
                    tun.context().reapply_dpi_config();
                }
                self.start_autopilot_probe(false);
                serde_json::json!({
                    "ok": true,
                    "mode": "autopilot",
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
        let tun_json = self
            .tun_runtime
            .lock()
            .as_ref()
            .map(|t| t.snapshot_json())
            .unwrap_or_else(|| "{\"running\":false}".to_owned());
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
        let warpscout_json =
            serde_json::to_string(&warpscout_found).unwrap_or_else(|_| "null".to_owned());

        format!(
            "{{\"service\":\"Mila YO\",\"version\":\"{}\",\"dpi\":{},\"autopilot\":{},\"dns\":{},\"tg_proxy\":{},\"masque\":{},\"tun\":{},\"system_proxy\":{},\"warpscout\":{}}}",
            env!("CARGO_PKG_VERSION"),
            dpi_json,
            autopilot_json,
            dns_json,
            tg_json,
            masque_json,
            tun_json,
            sys_proxy_json,
            warpscout_json,
        )
    }

    pub fn probe_dsl_blocking(&self, raw_args: &str, timeout_ms: u64) -> String {
        match self.autopilot() {
            Some(ap) => ap.probe_custom_strategy_json(
                raw_args,
                self.config.is_mobile_profile(),
                timeout_ms,
            ),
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
            let tun = self.tun_runtime.lock().take();
            if let Some(tun) = tun {
                tun.stop().await;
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
