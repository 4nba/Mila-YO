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
    /// When `use_http2` is false, quickly probe QUIC reachability and fall back to HTTP/2 (TCP)
    /// automatically if the ISP drops UDP/QUIC.
    #[serde(default)]
    pub auto_fallback: bool,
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
            bind_addr: "127.0.0.1:10809"
                .parse()
                .expect("valid default masque addr"),
            config_path: PathBuf::from("data/masque-config.json"),
            auto_register: true,
            use_http2: false,
            auto_fallback: false,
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

    let (priv_key, pub_key) = generate_ec_keypair()?;
    let client = CloudflareClient::new();
    let device_name = device_name.unwrap_or("Mila YO");
    let standard_result: Result<usque_cloudflare_api::AccountData, String> = async {
        let account = usque_cloudflare_api::register(&client, model, locale, None, true)
            .await
            .map_err(|e| format!("register: {e}"))?;
        let token = account
            .token
            .clone()
            .filter(|t| !t.is_empty())
            .ok_or_else(|| "register returned no token".to_owned())?;
        usque_cloudflare_api::enroll_key(&client, &account.id, &token, &pub_key, device_name)
            .await
            .map_err(|e| format!("enroll: {e}"))
    }
    .await;
    let updated = match standard_result {
        Ok(updated) => updated,
        Err(standard_err) => {
            warn!(
                %standard_err,
                "standard WARP MASQUE registration failed; retrying via SNI-less Zero-Trust transport"
            );
            crate::masque_reg::register_masque_no_sni(model, locale, device_name, &pub_key)
                .await
                .map_err(|e| {
                    anyhow::anyhow!(
                        "MASQUE registration failed (standard: {standard_err}; obfuscated: {e:#})"
                    )
                })?
        }
    };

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
        access_token: updated.token.unwrap_or_default(),
        ipv4: updated.config.interface.addresses.v4,
        ipv6: updated.config.interface.addresses.v6,
    };

    cfg.save(config_path)?;
    info!(path = %config_path.display(), ipv4 = %cfg.ipv4, "Registered and saved WARP MASQUE config");
    Ok(cfg)
}

/// Prepared MASQUE client configuration returned by [`prepare_masque`].
pub struct PreparedMasque {
    pub connect: ConnectOptions,
    pub endpoint: SocketAddr,
    pub use_http2: bool,
    pub transport: &'static str,
    pub sni: String,
    pub ipv4: String,
    pub ipv6: String,
    pub mtu: usize,
}

/// Loads (or auto-registers) the WARP MASQUE config, selects the endpoint, probes QUIC for the
/// automatic HTTP/2 fallback and builds the `ConnectOptions` used by both the SOCKS5 proxy and
/// the native Windows TUN runtime.
pub async fn prepare_masque(cfg: &MasqueServerConfig) -> Result<PreparedMasque> {
    crate::init_crypto();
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

    let mut use_http2 = cfg.use_http2;
    let mut endpoint = match cfg.endpoint_override {
        Some(ep) => ep,
        None => {
            usque_config::select_endpoint(&usque_cfg, use_http2, cfg.use_ipv6, cfg.connect_port)?
        }
    };
    // Automatic SNI fallback: on ISPs that block the default `consumer-masque.cloudflareclient.com`
    // SNI (handshake timeout/reset), the same MASQUE endpoint and pinned WARP key accept
    // `www.cloudflare.com` as SNI. Probe the configured SNI when it is the default one.
    let mut sni_address = cfg.sni_address.clone();
    if sni_address
        .trim()
        .eq_ignore_ascii_case(usque_cloudflare_api::CONNECT_SNI)
    {
        let probe_ep = endpoint;
        let default_sni = sni_address.clone();
        let default_ok =
            tls_handshake_reachable(probe_ep, &default_sni, Duration::from_millis(2_500)).await;
        if !default_ok {
            let fallback_ok = tls_handshake_reachable(
                probe_ep,
                FALLBACK_MASQUE_SNI,
                Duration::from_millis(2_500),
            )
            .await;
            if fallback_ok {
                warn!(
                    from = %default_sni,
                    to = FALLBACK_MASQUE_SNI,
                    "default WARP MASQUE SNI is blocked; automatically switched to fallback SNI"
                );
                sni_address = FALLBACK_MASQUE_SNI.to_owned();
            } else {
                warn!(
                    sni = %default_sni,
                    "WARP MASQUE SNI TLS probe failed and fallback SNI is also unreachable"
                );
            }
        }
    }
    if !use_http2 && cfg.auto_fallback {
        let probe_endpoint = endpoint;
        let quic_reachable = tokio::task::spawn_blocking(move || probe_quic_udp(probe_endpoint))
            .await
            .unwrap_or(false);
        if !quic_reachable {
            use_http2 = true;
            if cfg.endpoint_override.is_none() {
                endpoint = usque_config::select_endpoint(
                    &usque_cfg,
                    true,
                    cfg.use_ipv6,
                    cfg.connect_port,
                )?;
            }
            info!(
                %endpoint,
                "QUIC/HTTP3 probe failed; automatically falling back to WARP MASQUE HTTP/2 (TCP)"
            );
        }
    }
    let alpn = if use_http2 {
        vec![b"h2".to_vec()]
    } else {
        vec![b"h3".to_vec()]
    };
    let tls_config = build_rustls_config(
        &signing_key,
        TlsOptions {
            sni: sni_address.clone(),
            insecure: cfg.insecure,
            peer_public_key: peer_key.clone(),
            alpn,
        },
    )?;
    let quiche_credentials = Arc::new(prepare_quiche_client_credentials(&signing_key)?);
    let connect = ConnectOptions {
        tls_config,
        quiche_credentials,
        insecure: cfg.insecure,
        peer_public_key: peer_key,
        endpoint,
        sni: sni_address.clone(),
        use_http2,
        keepalive_period: Duration::from_secs(30),
        initial_packet_size: 0,
        connect_uri: usque_cloudflare_api::CONNECT_URI.to_owned(),
    };
    Ok(PreparedMasque {
        connect,
        endpoint,
        use_http2,
        transport: if use_http2 { "http2" } else { "http3" },
        sni: sni_address,
        ipv4: usque_cfg.ipv4.clone(),
        ipv6: usque_cfg.ipv6.clone(),
        mtu: cfg.mtu,
    })
}

const FALLBACK_MASQUE_SNI: &str = "www.cloudflare.com";

/// Performs a TCP TLS 1.3/1.2 handshake (ALPN h2) to `endpoint` with the given SNI and root
/// verification, returning true when the handshake completes within `timeout`.
async fn tls_handshake_reachable(endpoint: SocketAddr, sni: &str, timeout: Duration) -> bool {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};

    // The probe only answers "does the TLS handshake with this SNI complete at all?" (SNI-blocking
    // detection). The real MASQUE session authenticates the endpoint with the pinned WARP key, so
    // the probe accepts any certificate while still performing real TLS 1.3 handshake processing.
    #[derive(Debug)]
    struct ProbeNoVerify(Arc<rustls::crypto::CryptoProvider>);
    impl ServerCertVerifier for ProbeNoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, TlsError> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            rustls::crypto::verify_tls12_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, TlsError> {
            rustls::crypto::verify_tls13_signature(
                message,
                cert,
                dss,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let Ok(versions) = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
    else {
        return false;
    };
    let mut cfg = versions
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ProbeNoVerify(provider)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let sni_owned = sni.to_owned();
    let fut = async move {
        let sock = if endpoint.is_ipv6() {
            tokio::net::TcpSocket::new_v6().ok()?
        } else {
            tokio::net::TcpSocket::new_v4().ok()?
        };
        #[cfg(windows)]
        if !endpoint.ip().is_loopback() {
            use std::os::windows::io::AsRawSocket;
            let _ =
                vela_dpi::protect_win_socket_if_needed(sock.as_raw_socket(), endpoint.is_ipv6());
        }
        let stream = sock.connect(endpoint).await.ok()?;
        let _ = stream.set_nodelay(true);
        let server_name = ServerName::try_from(sni_owned).ok()?;
        let _tls = connector.connect(server_name, stream).await.ok()?;
        Some(())
    };
    matches!(tokio::time::timeout(timeout, fut).await, Ok(Some(())))
}

/// Sends a minimal QUIC long-header packet with a greased version to `endpoint` and checks for a
/// Version Negotiation reply. Used by `auto_fallback` to detect UDP/QUIC blocking quickly.
fn probe_quic_udp(endpoint: SocketAddr) -> bool {
    use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};

    let bind_addr = if endpoint.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return false;
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1_200)));
    let mut pkt = [0u8; 1200];
    pkt[0] = 0xC0;
    pkt[1..5].copy_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
    pkt[5] = 8;
    pkt[14] = 8;
    if sock.send_to(&pkt, endpoint).is_err() {
        return false;
    }
    let mut rx = [0u8; 2048];
    match sock.recv_from(&mut rx) {
        Ok((n, _)) => n >= 7 && (rx[0] & 0x80) != 0 && rx[1..5] == [0, 0, 0, 0],
        Err(_) => false,
    }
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
            let probe = TcpListener::bind(cfg.bind_addr).await.with_context(|| {
                format!(
                    "MASQUE SOCKS5 bind address {} is unavailable",
                    cfg.bind_addr
                )
            })?;
            probe.local_addr()?
        };

        let prepared = prepare_masque(cfg).await?;
        let PreparedMasque {
            connect,
            endpoint,
            transport,
            sni,
            ipv4,
            ipv6,
            ..
        } = prepared;
        let usque_cfg = UsqueConfig {
            private_key: String::new(),
            endpoint_v4: String::new(),
            endpoint_v6: String::new(),
            endpoint_h2_v4: String::new(),
            endpoint_h2_v6: String::new(),
            endpoint_pub_key: String::new(),
            license: String::new(),
            id: String::new(),
            access_token: String::new(),
            ipv4: ipv4.clone(),
            ipv6: ipv6.clone(),
        };
        let v4: Option<IpAddr> = ipv4.parse().ok();
        let v6: Option<IpAddr> = ipv6.parse().ok();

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
        if let Ok(Ok(err_msg)) =
            tokio::time::timeout(Duration::from_millis(120), early_err_rx).await
        {
            supervisor_task.abort();
            socks_task.abort();
            bail!("WARP MASQUE SOCKS5 failed to bind {actual_bind_addr}: {err_msg}");
        }

        info!(
            bind_addr = %actual_bind_addr,
            %endpoint,
            transport,
            sni = %sni,
            "Cloudflare WARP MASQUE SOCKS5 proxy started"
        );

        Ok(Self {
            bind_addr: actual_bind_addr,
            endpoint,
            transport,
            sni,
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
