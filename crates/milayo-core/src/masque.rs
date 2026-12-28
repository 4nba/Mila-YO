use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;
use tracing::{info, warn};
use usque_cloudflare_api::{self, CloudflareClient};
use usque_config::{
    Config as UsqueConfig, DEFAULT_ENDPOINT_H2_V4, parse_endpoint_v4, parse_endpoint_v6,
};
use usque_crypto::{
    TlsOptions, build_rustls_config, decode_endpoint_public_key, decode_private_key,
    generate_ec_keypair, prepare_quiche_client_credentials,
};
use usque_masque::ConnectOptions;
use usque_proxy_socks::{SocksProxyConfig, run as run_usque_socks};
use usque_tunnel_core::{HookEnv, MaintainTunnelConfig, TunnelSupervisor};
use usque_virtual_net::dns::DnsResolver;
use usque_virtual_net::{ChannelDevice, VirtualStack};

pub const DEFAULT_MASQUE_MTU: usize = 1400;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasqueServerConfig {
    /// Local SOCKS5 bind address exposing the Cloudflare WARP MASQUE tunnel.
    pub bind_addr: SocketAddr,
    /// Path to usque-compatible JSON config file (`private_key`, `endpoint_v4`, `ipv4`, ...).
    pub config_path: PathBuf,
    /// Automatically register a fresh WARP MASQUE account if `config_path` does not exist.
    pub auto_register: bool,
    /// Use HTTP/2 over TCP instead of HTTP/3 over QUIC (fallback when ISP blocks UDP).
    pub use_http2: bool,
    /// Connect using IPv6 endpoint instead of IPv4.
    pub use_ipv6: bool,
    /// Remote Cloudflare MASQUE connect port (default `443`).
    pub connect_port: u16,
    /// Custom SNI address (e.g. discovered via `milayo warpscout -- find-sni`).
    pub sni_address: String,
    /// Optional explicit endpoint override (`ip:port`).
    pub endpoint_override: Option<SocketAddr>,
    /// Disable server public-key pinning (not recommended unless testing custom endpoints).
    pub insecure: bool,
    /// Tunnel MTU (default `1400`).
    pub mtu: usize,
}

impl Default for MasqueServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:10809".parse().expect("valid default masque addr"),
            config_path: PathBuf::from("data/masque-config.json"),
            auto_register: true,
            use_http2: false,
            use_ipv6: false,
            connect_port: 443,
            sni_address: usque_cloudflare_api::CONNECT_SNI.to_owned(),
            endpoint_override: None,
            insecure: false,
            mtu: DEFAULT_MASQUE_MTU,
        }
    }
}

/// Registers a fresh Cloudflare WARP MASQUE ECDSA P-256 identity and saves it to `config_path`.
pub async fn register_masque_account(
    config_path: &Path,
    model: &str,
    locale: &str,
    device_name: Option<&str>,
) -> Result<UsqueConfig> {
    crate::init_crypto();
    if let Some(parent) = config_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let client = CloudflareClient::new();
    let account = usque_cloudflare_api::register(&client, model, locale, None, true).await?;
    let (priv_key, pub_key) = generate_ec_keypair()?;
    let token = account.token.clone().unwrap_or_default();

    let updated = usque_cloudflare_api::enroll_key(
        &client,
        &account.id,
        &token,
        &pub_key,
        device_name.unwrap_or("Mila YO"),
    )
    .await
    .map_err(|e| anyhow::anyhow!("MASQUE key enrollment failed: {e}"))?;

    let peer = updated
        .config
        .peers
        .first()
        .ok_or_else(|| anyhow::anyhow!("missing peer in Cloudflare registration response"))?;

    let cfg = UsqueConfig {
        private_key: STANDARD.encode(priv_key),
        endpoint_v4: parse_endpoint_v4(&peer.endpoint.v4),
        endpoint_v6: parse_endpoint_v6(&peer.endpoint.v6),
        endpoint_h2_v4: DEFAULT_ENDPOINT_H2_V4.to_owned(),
        endpoint_h2_v6: String::new(),
        endpoint_pub_key: peer.public_key.clone(),
        license: updated.account.license,
        id: updated.id,
        access_token: token,
        ipv4: updated.config.interface.addresses.v4,
        ipv6: updated.config.interface.addresses.v6,
    };

    cfg.save(config_path)?;
    info!(path = %config_path.display(), ipv4 = %cfg.ipv4, "Registered and saved WARP MASQUE config");
    Ok(cfg)
}

pub struct MasqueSocksServer {
    bind_addr: SocketAddr,
    endpoint: SocketAddr,
    transport: &'static str,
    sni: String,
    running: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    supervisor_task: JoinHandle<()>,
    socks_task: JoinHandle<()>,
}

impl MasqueSocksServer {
    pub async fn start(cfg: &MasqueServerConfig) -> Result<Self> {
        crate::init_crypto();

        // Fail fast if bind address is already occupied (and resolve port 0 to an actual port).
        let actual_bind_addr = {
            let probe = TcpListener::bind(cfg.bind_addr)
                .await
                .with_context(|| format!("MASQUE SOCKS5 bind address {} is unavailable", cfg.bind_addr))?;
            probe.local_addr()?
        };

        let usque_cfg = match UsqueConfig::load(&cfg.config_path) {
            Ok(loaded) => loaded,
            Err(_) if cfg.auto_register => {
                info!(
                    path = %cfg.config_path.display(),
                    "MASQUE config not found; auto-registering fresh WARP MASQUE identity"
                );
                register_masque_account(
                    &cfg.config_path,
                    usque_cloudflare_api::DEFAULT_MODEL,
                    usque_cloudflare_api::DEFAULT_LOCALE,
                    Some("Mila YO"),
                )
                .await?
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "failed to load MASQUE config {} (run `milayo masque-register` or pass `--masque-auto-register`)",
                        cfg.config_path.display()
                    )
                });
            }
        };

        let signing_key = decode_private_key(&usque_cfg.private_key)?;
        let peer_key = decode_endpoint_public_key(&usque_cfg.endpoint_pub_key)?;
        let alpn = if cfg.use_http2 {
            vec![b"h2".to_vec()]
        } else {
            vec![b"h3".to_vec()]
        };

        let tls_config = build_rustls_config(
            &signing_key,
            TlsOptions {
                sni: cfg.sni_address.clone(),
                insecure: cfg.insecure,
                peer_public_key: peer_key.clone(),
                alpn,
            },
        )?;
        let quiche_credentials = Arc::new(prepare_quiche_client_credentials(&signing_key)?);

        let endpoint = match cfg.endpoint_override {
            Some(ep) => ep,
            None => usque_config::select_endpoint(
                &usque_cfg,
                cfg.use_http2,
                cfg.use_ipv6,
                cfg.connect_port,
            )?,
        };

        let v4: Option<IpAddr> = usque_cfg.ipv4.parse().ok();
        let v6: Option<IpAddr> = usque_cfg.ipv6.parse().ok();

        let (device, to_device, from_device) = ChannelDevice::pair();
        let device = Arc::new(device);
        let activity = Arc::new(Notify::new());
        let stack = Arc::new(VirtualStack::start(
            v4,
            v6,
            cfg.mtu,
            from_device,
            to_device,
            Arc::clone(&activity),
        ));

        let connect = ConnectOptions {
            tls_config,
            quiche_credentials,
            insecure: cfg.insecure,
            peer_public_key: peer_key,
            endpoint,
            sni: cfg.sni_address.clone(),
            use_http2: cfg.use_http2,
            keepalive_period: Duration::from_secs(30),
            initial_packet_size: 0,
            connect_uri: usque_cloudflare_api::CONNECT_URI.to_owned(),
        };

        let maintain_cfg = MaintainTunnelConfig {
            connect,
            mtu: cfg.mtu,
            reconnect_delay: Duration::from_secs(1),
            always_reconnect: true,
            on_connect: String::new(),
            on_disconnect: String::new(),
            hook_env: HookEnv::default()
                .with("USQUE_MODE", "milayo-socks")
                .with("USQUE_IPV4", &usque_cfg.ipv4)
                .with("USQUE_IPV6", &usque_cfg.ipv6),
            activity: Some(activity),
        };

        let device_for_tunnel = Arc::clone(&device);
        let supervisor_task = tokio::spawn(async move {
            TunnelSupervisor::maintain(maintain_cfg, device_for_tunnel).await;
        });

        let resolver = DnsResolver {
            servers: vec![
                "1.1.1.1".parse().unwrap(),
                "9.9.9.9".parse().unwrap(),
                "2606:4700:4700::1111".parse().unwrap(),
            ],
            timeout: Duration::from_secs(2),
            use_os_resolver: false,
            local_dns: false,
            stack: Some(Arc::clone(&stack)),
        };

        let running = Arc::new(AtomicBool::new(true));
        let running_exit = Arc::clone(&running);
        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let last_error_exit = Arc::clone(&last_error);
        let (early_err_tx, early_err_rx) = oneshot::channel::<String>();

        let socks_task = tokio::spawn(async move {
            let socks_cfg = SocksProxyConfig {
                bind: actual_bind_addr,
                username: None,
                password: None,
                resolver,
                udp_timeout: Duration::from_secs(60),
            };
            if let Err(err) = run_usque_socks(socks_cfg, stack).await {
                let msg = err.to_string();
                *last_error_exit.lock() = Some(msg.clone());
                let _ = early_err_tx.send(msg);
                warn!(%err, "WARP MASQUE SOCKS5 server stopped with error");
            }
            running_exit.store(false, Ordering::Release);
        });

        // Give `run_usque_socks` a brief window to surface any immediate bind failure.
        if let Ok(Ok(err_msg)) = tokio::time::timeout(Duration::from_millis(120), early_err_rx).await
        {
            supervisor_task.abort();
            socks_task.abort();
            bail!("WARP MASQUE SOCKS5 failed to bind {actual_bind_addr}: {err_msg}");
        }

        let transport = if cfg.use_http2 { "http2" } else { "http3" };
        info!(
            bind_addr = %actual_bind_addr,
            %endpoint,
            transport,
            sni = %cfg.sni_address,
            "Cloudflare WARP MASQUE SOCKS5 proxy started"
        );

        Ok(Self {
            bind_addr: actual_bind_addr,
            endpoint,
            transport,
            sni: cfg.sni_address.clone(),
            running,
            last_error,
            supervisor_task,
            socks_task,
        })
    }

    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    pub fn snapshot_json(&self) -> String {
        serde_json::json!({
            "running": self.running.load(Ordering::Acquire),
            "listen": self.bind_addr.to_string(),
            "endpoint": self.endpoint.to_string(),
            "transport": self.transport,
            "sni": self.sni,
            "error": self.last_error.lock().clone(),
        })
        .to_string()
    }

    pub async fn stop(self) {
        self.socks_task.abort();
        self.supervisor_task.abort();
        let _ = tokio::time::timeout(Duration::from_millis(300), self.socks_task).await;
        let _ = tokio::time::timeout(Duration::from_millis(300), self.supervisor_task).await;
        self.running.store(false, Ordering::Release);
        info!("Cloudflare WARP MASQUE SOCKS5 proxy stopped");
    }
}
