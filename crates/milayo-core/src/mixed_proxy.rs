use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use vela_dns::SmartDnsResolver;

use crate::config::ProxyAuth;

const MAX_CONCURRENT_CLIENTS: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const SMART_DNS_TIMEOUT: Duration = Duration::from_millis(2_500);
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyTarget {
    Ip(IpAddr, u16),
    Domain(String, u16),
}

/// Optional Smart-DNS integration for `MixedProxyServer`.
///
/// When `direct_ai_bypass` or `direct_game_bypass` is enabled, domains routed to Smart-DNS
/// SNI-proxies are dialed directly (skipping DPI TLS fragmentation that SNI-proxies may reset),
/// with automatic fallback to the DPI SOCKS5 upstream if direct TCP dial fails.
#[derive(Clone)]
pub struct MixedSmartDns {
    pub resolver: Arc<SmartDnsResolver>,
    pub direct_ai_bypass: bool,
    pub direct_game_bypass: bool,
    /// Connect directly (skipping DPI TLS fragmentation) for Russian domestic, banking,
    /// government, and Russian Trusted Root CA (Минцифры) domains.
    pub direct_ru_bypass: bool,
    /// Extra domains (exact or subdomain suffix) that always connect directly, skipping DPI.
    pub bypass_domains: Vec<String>,
}

/// Non-`.ru` Russian ecosystem, banking, broker, and CDN domains that should bypass DPI
/// fragmentation alongside `.ru`, `.su`, and `.рф` (`xn--p1ai`).
const EXTRA_RU_DIRECT_DOMAINS: &[&str] = &[
    "sberbank.com",
    "sber.com",
    "moex.com",
    "tinkoff.com",
    "ozon.com",
    "ozonusercontent.com",
    "bitrix.info",
    "wildberries.by",
    "wildberries.kz",
    "wbstatic.net",
    "yandex.com",
    "mycdn.me",
    "2gis.com",
    "kaspersky.com",
    "drweb.com",
];

pub fn is_russian_bypass_domain(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if vela_dns::is_russian_domestic_direct_domain(&clean) {
        return true;
    }
    EXTRA_RU_DIRECT_DOMAINS.iter().any(|sfx| {
        clean == *sfx
            || (clean.len() > sfx.len()
                && clean.ends_with(sfx)
                && clean.as_bytes()[clean.len() - sfx.len() - 1] == b'.')
    })
}

fn host_matches_domain_list(host: &str, domains: &[String]) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    domains.iter().any(|raw| {
        let d = raw
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        !d.is_empty() && (clean == d || clean.ends_with(&format!(".{d}")))
    })
}

fn classify_bypass_flags(host: &str, cfg: &MixedSmartDns) -> (bool, bool) {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let is_ai_domain = cfg.direct_ai_bypass && vela_dns::is_ai_geo_restricted_domain(&clean);
    let is_non_ai_bypass = (cfg.direct_game_bypass && vela_dns::is_game_smart_dns_domain(&clean))
        || (cfg.direct_ru_bypass && is_russian_bypass_domain(&clean))
        || host_matches_domain_list(&clean, &cfg.bypass_domains);
    (is_ai_domain, is_non_ai_bypass)
}

#[cfg(test)]
fn should_bypass_dpi(host: &str, cfg: &MixedSmartDns) -> bool {
    let (is_ai, is_non_ai) = classify_bypass_flags(host, cfg);
    is_ai || is_non_ai
}

fn is_usable_direct_ip(ip: IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
}

/// Returns true when an IP belongs to Cloudflare or Google origin CDN ranges that ISPs commonly
/// throttle/blackhole without DPI desync. Used to ensure an AI Smart-DNS domain only bypasses
/// `vela-dpi` when the resolver actually returned an SNI-proxy IP rather than an unproxied CDN IP.
fn is_origin_cdn_requiring_dpi(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    let [a, b, c, _] = v4.octets();
    // Cloudflare anycast ranges
    let is_cf = (a == 104 && (16..=31).contains(&b))
        || (a == 172 && (64..=71).contains(&b))
        || (a == 188 && b == 114 && (96..=99).contains(&c))
        || (a == 162 && (158..=159).contains(&b))
        || (a == 198 && b == 41 && c >= 128);
    // Google origin ranges
    let is_google = (a == 142 && (250..=251).contains(&b))
        || (a == 172 && b == 217)
        || (a == 216 && b == 58 && (192..=223).contains(&c))
        || (a == 74 && b == 125)
        || (a == 64 && b == 233 && (160..=191).contains(&c))
        || (a == 108 && b == 177 && c < 128)
        || (a == 173 && b == 194)
        || (a == 209 && b == 85 && c >= 128);
    is_cf || is_google
}

/// Unified local proxy accepting **HTTP CONNECT**, **plain HTTP proxy**, **SOCKS5**, and **SOCKS4/4a**
/// on a single port, resolving domains through `SmartDnsResolver` (AI Smart-DNS + YouTube EU no-ECS)
/// when configured, and forwarding streams either directly (for Smart-DNS SNI-proxy targets) or into
/// the internal `vela-dpi` / `WARP MASQUE` SOCKS5 upstream.
pub struct MixedProxyServer {
    bind_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl MixedProxyServer {
    pub async fn start(
        bind_host: &str,
        preferred_port: u16,
        upstream_socks5: SocketAddr,
        smart_dns: Option<MixedSmartDns>,
        auth: Option<ProxyAuth>,
    ) -> io::Result<Self> {
        let host = if bind_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            bind_host.trim()
        };
        if !is_loopback_bind_host(host) && auth.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to expose the mixed proxy on a non-loopback address without authentication",
            ));
        }
        if let Some(a) = auth.as_ref()
            && (a.username.trim().is_empty() || a.password.is_empty())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "proxy authentication requires a non-empty username and password",
            ));
        }

        let listener = TcpListener::bind(format!("{host}:{preferred_port}"))
            .await
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("mixed proxy port {host}:{preferred_port} is unavailable: {e}"),
                )
            })?;
        let bind_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        info!(
            %bind_addr,
            %upstream_socks5,
            smart_dns = smart_dns.is_some(),
            auth = auth.is_some(),
            "Mixed HTTP/SOCKS5/SOCKS4a local proxy listening"
        );

        let task = tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accept = listener.accept() => {
                        match accept {
                            Ok((stream, _peer)) => {
                                let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                                    drop(stream);
                                    continue;
                                };
                                let dns = smart_dns.clone();
                                let auth = auth.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = stream.set_nodelay(true);
                                    if let Err(err) =
                                        handle_client(stream, upstream_socks5, dns, auth).await
                                    {
                                        debug!(%err, "mixed proxy client closed");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(%err, "mixed proxy accept error");
                                tokio::time::sleep(Duration::from_millis(15)).await;
                            }
                        }
                    }
                }
            }
            info!("Mixed local proxy stopped");
        });

        Ok(Self {
            bind_addr,
            shutdown_tx,
            task: Some(task),
        })
    }

    pub fn bind_addr(&self) -> SocketAddr {
        self.bind_addr
    }

    pub async fn stop(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
        }
    }
}

fn is_loopback_bind_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn auth_matches(auth: &ProxyAuth, username: &[u8], password: &[u8]) -> bool {
    let user_ok = constant_time_eq(auth.username.as_bytes(), username);
    let pass_ok = constant_time_eq(auth.password.as_bytes(), password);
    user_ok && pass_ok
}

async fn handle_client(
    mut client: TcpStream,
    upstream_socks5: SocketAddr,
    smart_dns: Option<MixedSmartDns>,
    auth: Option<ProxyAuth>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy greeting timeout"))??;

    match first[0] {
        0x05 => handle_socks5(client, upstream_socks5, smart_dns, auth).await,
        0x04 => {
            if auth.is_some() {
                let _ = client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS4 is disabled while proxy authentication is enabled",
                ));
            }
            handle_socks4(client, upstream_socks5, smart_dns).await
        }
        b if b.is_ascii_alphabetic() => {
            handle_http(client, b, upstream_socks5, smart_dns, auth).await
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported proxy protocol byte 0x{other:02x}"),
        )),
    }
}

struct ResolvedTargets {
    primary: ProxyTarget,
    direct_candidates: Vec<IpAddr>,
    try_direct: bool,
    is_ai_domain: bool,
}

async fn resolve_via_smart_dns(
    target: &ProxyTarget,
    smart_dns: Option<&MixedSmartDns>,
) -> ResolvedTargets {
    let ProxyTarget::Domain(host, port) = target else {
        return ResolvedTargets {
            primary: target.clone(),
            direct_candidates: Vec::new(),
            try_direct: false,
            is_ai_domain: false,
        };
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ResolvedTargets {
            primary: ProxyTarget::Ip(ip, *port),
            direct_candidates: Vec::new(),
            try_direct: false,
            is_ai_domain: false,
        };
    }
    let Some(cfg) = smart_dns else {
        return ResolvedTargets {
            primary: target.clone(),
            direct_candidates: Vec::new(),
            try_direct: false,
            is_ai_domain: false,
        };
    };
    let (is_ai_domain, is_non_ai_bypass) = classify_bypass_flags(host, cfg);
    let try_direct = is_ai_domain || is_non_ai_bypass;
    if let Ok(ips) = tokio::time::timeout(
        SMART_DNS_TIMEOUT,
        cfg.resolver.resolve_diverse_ipv4_addrs(host),
    )
    .await
        && let Some(&first_ip) = ips.first()
    {
        let direct_candidates: Vec<IpAddr> = if try_direct {
            ips.into_iter()
                .map(IpAddr::V4)
                .filter(|ip| {
                    is_usable_direct_ip(*ip)
                        && (is_non_ai_bypass || !is_origin_cdn_requiring_dpi(*ip))
                })
                .collect()
        } else {
            Vec::new()
        };
        return ResolvedTargets {
            primary: ProxyTarget::Ip(IpAddr::V4(first_ip), *port),
            try_direct: !direct_candidates.is_empty(),
            direct_candidates,
            is_ai_domain,
        };
    }
    ResolvedTargets {
        primary: target.clone(),
        direct_candidates: Vec::new(),
        try_direct: false,
        is_ai_domain,
    }
}

async fn connect_direct_tcp(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let sock = if addr.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    #[cfg(unix)]
    if !addr.ip().is_loopback() {
        use std::os::fd::AsRawFd;
        if !vela_dpi::protect_fd_if_needed(sock.as_raw_fd()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket protector rejected direct Smart-DNS TCP connection",
            ));
        }
    }
    #[cfg(windows)]
    if !addr.ip().is_loopback() {
        use std::os::windows::io::AsRawSocket;
        if !vela_dpi::protect_win_socket_if_needed(sock.as_raw_socket(), addr.is_ipv6()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Windows socket protector rejected direct Smart-DNS TCP connection",
            ));
        }
    }
    let _ = sock.set_nodelay(true);
    tokio::time::timeout(timeout, sock.connect(addr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "direct Smart-DNS TCP timeout"))?
}

async fn dial_direct_candidates(
    candidates: &[IpAddr],
    port: u16,
    target: &ProxyTarget,
    smart_dns: Option<&MixedSmartDns>,
) -> (Option<TcpStream>, Vec<IpAddr>) {
    let mut failed = Vec::new();
    for &ip in candidates {
        let addr = SocketAddr::new(ip, port);
        match connect_direct_tcp(addr, HANDSHAKE_TIMEOUT).await {
            Ok(stream) => {
                debug!(
                    ?target,
                    %addr,
                    "Connected directly to Smart-DNS / bypass target (DPI bypassed)"
                );
                return (Some(stream), failed);
            }
            Err(err) => {
                failed.push(ip);
                if let Some(cfg) = smart_dns
                    && cfg.direct_ai_bypass
                    && let IpAddr::V4(v4) = ip
                    && cfg.resolver.ai_proxy_ips.contains(v4)
                {
                    cfg.resolver.mark_ai_proxy_dead(v4);
                }
                debug!(
                    ?target,
                    %addr,
                    %err,
                    "Direct Smart-DNS connect failed; trying next candidate"
                );
            }
        }
    }
    (None, failed)
}

async fn dial_upstream_socks5(
    upstream_socks5: SocketAddr,
    target: &ProxyTarget,
    smart_dns: Option<&MixedSmartDns>,
) -> io::Result<TcpStream> {
    let resolved = resolve_via_smart_dns(target, smart_dns).await;
    let port = match target {
        ProxyTarget::Ip(_, p) | ProxyTarget::Domain(_, p) => *p,
    };

    if resolved.try_direct {
        let (stream, failed_first) =
            dial_direct_candidates(&resolved.direct_candidates, port, target, smart_dns).await;
        if let Some(s) = stream {
            return Ok(s);
        }

        // If all IPs from the primary AI Smart-DNS provider (e.g. MagicDNS) failed and were marked
        // dead, re-resolve once so the cascade fails over to the next provider (Webshift / backups)
        // instead of forwarding the same dead IP into `vela-dpi`.
        if resolved.is_ai_domain
            && let (ProxyTarget::Domain(host, _), Some(cfg)) = (target, smart_dns)
            && let Ok(retry_ips) = tokio::time::timeout(
                SMART_DNS_TIMEOUT,
                cfg.resolver.resolve_diverse_ipv4_addrs(host),
            )
            .await
        {
            let retry_candidates: Vec<IpAddr> = retry_ips
                .into_iter()
                .map(IpAddr::V4)
                .filter(|ip| {
                    is_usable_direct_ip(*ip)
                        && !is_origin_cdn_requiring_dpi(*ip)
                        && !failed_first.contains(ip)
                })
                .collect();
            if !retry_candidates.is_empty() {
                let (stream2, _) =
                    dial_direct_candidates(&retry_candidates, port, target, smart_dns).await;
                if let Some(s) = stream2 {
                    return Ok(s);
                }
            }
        }

        // Avoid sending an already-failed direct IP into `vela-dpi`; pass the original target.
        return dial_socks5_addr(upstream_socks5, target).await;
    }

    dial_socks5_addr(upstream_socks5, &resolved.primary).await
}

/// Connects to an upstream SOCKS5 server (`vela-dpi`, WARP MASQUE or a custom one) and issues
/// a TCP CONNECT for `target` (IP or domain name, resolved remotely by the upstream).
async fn dial_socks5_addr(
    upstream_socks5: SocketAddr,
    target: &ProxyTarget,
) -> io::Result<TcpStream> {
    let mut up = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(upstream_socks5))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "upstream SOCKS5 connect timeout")
        })??;
    let _ = up.set_nodelay(true);

    // 1. SOCKS5 greeting: VER=5, NMETHODS=1, NO_AUTH=0
    up.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut method_resp = [0u8; 2];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, up.read_exact(&mut method_resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream SOCKS5 auth timeout"))??;
    if method_resp != [0x05, 0x00] {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "upstream SOCKS5 rejected NO_AUTH",
        ));
    }

    // 2. SOCKS5 TCP CONNECT request
    let mut req = Vec::with_capacity(32);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        ProxyTarget::Ip(IpAddr::V4(v4), port) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        ProxyTarget::Ip(IpAddr::V6(v6), port) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        ProxyTarget::Domain(host, port) => {
            let hb = host.as_bytes();
            if hb.is_empty() || hb.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid domain length for SOCKS5",
                ));
            }
            req.push(0x03);
            req.push(hb.len() as u8);
            req.extend_from_slice(hb);
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    up.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, up.read_exact(&mut hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream SOCKS5 reply timeout"))??;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(io::Error::other(format!(
            "upstream SOCKS5 CONNECT failed with reply 0x{:02x}",
            hdr[1]
        )));
    }
    let skip_len = match hdr[3] {
        0x01 => 6,
        0x04 => 18,
        0x03 => {
            let mut l = [0u8; 1];
            tokio::time::timeout(HANDSHAKE_TIMEOUT, up.read_exact(&mut l))
                .await
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upstream SOCKS5 domain len timeout",
                    )
                })??;
            l[0] as usize + 2
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid upstream SOCKS5 ATYP",
            ));
        }
    };
    let mut discard = vec![0u8; skip_len];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, up.read_exact(&mut discard))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream SOCKS5 bind timeout"))??;
    Ok(up)
}

async fn socks5_userpass_auth(client: &mut TcpStream, auth: &ProxyAuth) -> io::Result<()> {
    let mut head = [0u8; 2];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 auth header timeout"))??;
    if head[0] != 0x01 {
        let _ = client.write_all(&[0x01, 0x01]).await;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported SOCKS5 auth version",
        ));
    }
    let ulen = head[1] as usize;
    let mut uname = vec![0u8; ulen];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut uname))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 username timeout"))??;
    let mut plen_b = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut plen_b))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 password len timeout"))??;
    let mut pass = vec![0u8; plen_b[0] as usize];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut pass))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 password timeout"))??;
    if auth_matches(auth, &uname, &pass) {
        client.write_all(&[0x01, 0x00]).await?;
        client.flush().await?;
        Ok(())
    } else {
        let _ = client.write_all(&[0x01, 0x01]).await;
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 username/password rejected",
        ))
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    upstream_socks5: SocketAddr,
    smart_dns: Option<MixedSmartDns>,
    auth: Option<ProxyAuth>,
) -> io::Result<()> {
    let mut nmethods_b = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut nmethods_b))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 nmethods timeout"))??;
    let nmethods = nmethods_b[0] as usize;
    if nmethods == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "0 SOCKS5 methods",
        ));
    }
    let mut methods = vec![0u8; nmethods];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut methods))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 methods timeout"))??;
    if let Some(auth) = auth.as_ref() {
        if !methods.contains(&0x02) {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 username/password auth not offered",
            ));
        }
        client.write_all(&[0x05, 0x02]).await?;
        client.flush().await?;
        socks5_userpass_auth(&mut client, auth).await?;
    } else {
        if !methods.contains(&0x00) {
            let _ = client.write_all(&[0x05, 0xFF]).await;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 NO_AUTH not offered",
            ));
        }
        client.write_all(&[0x05, 0x00]).await?;
    }

    let mut req_head = [0u8; 4];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut req_head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 request timeout"))??;
    if req_head[0] != 0x05 || !matches!(req_head[1], 0x01 | 0x03) {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported SOCKS5 command",
        ));
    }

    let target = match req_head[3] {
        0x01 => {
            let mut b = [0u8; 6];
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut b))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 IPv4 timeout"))??;
            ProxyTarget::Ip(
                IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])),
                u16::from_be_bytes([b[4], b[5]]),
            )
        }
        0x03 => {
            let mut l = [0u8; 1];
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut l))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 domain len timeout")
                })??;
            let dlen = l[0] as usize;
            if dlen == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "empty domain"));
            }
            let mut b = vec![0u8; dlen + 2];
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut b))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 domain timeout"))??;
            let host = String::from_utf8(b[..dlen].to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid domain UTF-8"))?;
            let port = u16::from_be_bytes([b[dlen], b[dlen + 1]]);
            ProxyTarget::Domain(host, port)
        }
        0x04 => {
            let mut b = [0u8; 18];
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut b))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 IPv6 timeout"))??;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[..16]);
            ProxyTarget::Ip(
                IpAddr::V6(Ipv6Addr::from(oct)),
                u16::from_be_bytes([b[16], b[17]]),
            )
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad ATYP"));
        }
    };

    if req_head[1] == 0x03 {
        return handle_socks5_udp_associate(client, smart_dns).await;
    }

    let mut upstream =
        match dial_upstream_socks5(upstream_socks5, &target, smart_dns.as_ref()).await {
            Ok(u) => u,
            Err(err) => {
                let _ = client
                    .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(err);
            }
        };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    client.flush().await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// Parses a SOCKS5 UDP request datagram (`RSV(2) FRAG ATYP DST.ADDR DST.PORT DATA`).
/// Fragmented datagrams (`FRAG != 0`) are rejected.
fn parse_socks5_udp_request(buf: &[u8]) -> Option<(ProxyTarget, usize)> {
    if buf.len() < 7 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
        return None;
    }
    match buf[3] {
        0x01 => {
            if buf.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            Some((ProxyTarget::Ip(IpAddr::V4(ip), port), 10))
        }
        0x04 => {
            if buf.len() < 22 {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[4..20]);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            Some((ProxyTarget::Ip(IpAddr::V6(Ipv6Addr::from(oct)), port), 22))
        }
        0x03 => {
            let dlen = buf[4] as usize;
            let header_len = 5 + dlen + 2;
            if dlen == 0 || buf.len() < header_len {
                return None;
            }
            let host = String::from_utf8_lossy(&buf[5..5 + dlen]).into_owned();
            let port = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
            Some((ProxyTarget::Domain(host, port), header_len))
        }
        _ => None,
    }
}

fn write_socks5_addr(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

fn build_socks5_udp_header(addr: SocketAddr) -> Vec<u8> {
    let mut out = vec![0x00, 0x00, 0x00];
    out.extend_from_slice(&write_socks5_addr(addr));
    out
}

async fn resolve_udp_target(
    target: ProxyTarget,
    smart_dns: Option<&MixedSmartDns>,
) -> io::Result<SocketAddr> {
    let resolved = resolve_via_smart_dns(&target, smart_dns).await.primary;
    match resolved {
        ProxyTarget::Ip(ip, port) => Ok(SocketAddr::new(ip, port)),
        ProxyTarget::Domain(host, port) => {
            let mut addrs = tokio::time::timeout(
                SMART_DNS_TIMEOUT,
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP target DNS timeout"))??
            .collect::<Vec<_>>();
            addrs.drain(..).next().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "UDP target resolved to no addresses",
                )
            })
        }
    }
}

/// RFC 1928 UDP ASSOCIATE relay. Datagrams are relayed directly (not through the DPI TCP
/// desynchronizer); domain targets are resolved through Smart-DNS when available. The association
/// lives as long as the TCP control connection stays open (idle timeout 300 s).
async fn handle_socks5_udp_associate(
    mut client: TcpStream,
    smart_dns: Option<MixedSmartDns>,
) -> io::Result<()> {
    use tokio::net::UdpSocket;

    let local_ip = client.local_addr()?.ip();
    let tcp_peer_ip = client.peer_addr()?.ip();
    let std_sock = std::net::UdpSocket::bind(SocketAddr::new(local_ip, 0))?;
    #[cfg(unix)]
    if !local_ip.is_loopback() {
        use std::os::fd::AsRawFd;
        if !vela_dpi::protect_fd_if_needed(std_sock.as_raw_fd()) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "socket protector rejected UDP relay socket",
            ));
        }
    }
    #[cfg(windows)]
    if !local_ip.is_loopback() {
        use std::os::windows::io::AsRawSocket;
        let _ =
            vela_dpi::protect_win_socket_if_needed(std_sock.as_raw_socket(), local_ip.is_ipv6());
    }
    std_sock.set_nonblocking(true)?;
    let udp = UdpSocket::from_std(std_sock)?;
    let relay_addr = udp.local_addr()?;

    let mut reply = vec![0x05, 0x00, 0x00];
    reply.extend_from_slice(&write_socks5_addr(relay_addr));
    client.write_all(&reply).await?;
    client.flush().await?;

    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut tcp_buf = [0u8; 64];
    let mut udp_buf = vec![0u8; 65_536];
    let idle = Duration::from_secs(300);
    loop {
        let step = tokio::time::timeout(idle, async {
            tokio::select! {
                tcp_res = client.read(&mut tcp_buf) => {
                    match tcp_res {
                        Ok(0) | Err(_) => false,
                        Ok(_) => true,
                    }
                }
                recv_res = udp.recv_from(&mut udp_buf) => {
                    let Ok((n, src)) = recv_res else { return true; };
                    if let Some(ca) = client_udp_addr {
                        if src == ca {
                            if let Some((target, offset)) = parse_socks5_udp_request(&udp_buf[..n])
                                && let Ok(dst) = resolve_udp_target(target, smart_dns.as_ref()).await
                            {
                                let _ = udp.send_to(&udp_buf[offset..n], dst).await;
                            }
                        } else {
                            let mut out = build_socks5_udp_header(src);
                            out.extend_from_slice(&udp_buf[..n]);
                            let _ = udp.send_to(&out, ca).await;
                        }
                    } else if src.ip() == tcp_peer_ip {
                        client_udp_addr = Some(src);
                        if let Some((target, offset)) = parse_socks5_udp_request(&udp_buf[..n])
                            && let Ok(dst) = resolve_udp_target(target, smart_dns.as_ref()).await
                        {
                            let _ = udp.send_to(&udp_buf[offset..n], dst).await;
                        }
                    }
                    true
                }
            }
        })
        .await;
        match step {
            Ok(true) => {}
            Ok(false) | Err(_) => break,
        }
    }
    Ok(())
}

async fn read_nul_terminated(stream: &mut TcpStream, max_len: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(32);
    let mut b = [0u8; 1];
    loop {
        tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut b))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS4 field timeout"))??;
        if b[0] == 0 {
            return Ok(out);
        }
        if out.len() >= max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS4 field too long",
            ));
        }
        out.push(b[0]);
    }
}

async fn handle_socks4(
    mut client: TcpStream,
    upstream_socks5: SocketAddr,
    smart_dns: Option<MixedSmartDns>,
) -> io::Result<()> {
    let mut head = [0u8; 7]; // CMD(1), PORT(2), IP(4)
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS4 header timeout"))??;
    if head[0] != 0x01 {
        let _ = client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "unsupported SOCKS4 command",
        ));
    }
    let port = u16::from_be_bytes([head[1], head[2]]);
    let ip_bytes = [head[3], head[4], head[5], head[6]];
    let _userid = read_nul_terminated(&mut client, 256).await?;

    let target = if ip_bytes[0] == 0 && ip_bytes[1] == 0 && ip_bytes[2] == 0 && ip_bytes[3] != 0 {
        let host_bytes = read_nul_terminated(&mut client, 255).await?;
        let host = String::from_utf8(host_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS4a domain"))?;
        ProxyTarget::Domain(host, port)
    } else {
        ProxyTarget::Ip(IpAddr::V4(Ipv4Addr::from(ip_bytes)), port)
    };

    let mut upstream =
        match dial_upstream_socks5(upstream_socks5, &target, smart_dns.as_ref()).await {
            Ok(u) => u,
            Err(err) => {
                let _ = client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
                return Err(err);
            }
        };

    client.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await?;
    client.flush().await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<ProxyTarget> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_str, after) = rest.split_once(']')?;
        let ip = ip_str.parse::<Ipv6Addr>().ok()?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else {
            default_port
        };
        return Some(ProxyTarget::Ip(IpAddr::V6(ip), port));
    }
    let (host, port) = match trimmed.rsplit_once(':') {
        Some((h, p)) => (h.trim(), p.trim().parse::<u16>().ok()?),
        None => (trimmed, default_port),
    };
    if host.is_empty() {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        Some(ProxyTarget::Ip(ip, port))
    } else {
        Some(ProxyTarget::Domain(host.to_owned(), port))
    }
}

fn parse_plain_http_request(header_text: &str) -> Option<(ProxyTarget, String)> {
    let mut lines = header_text.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let uri = parts.next()?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    let mut host_header: Option<&str> = None;
    let mut filtered_headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("host") {
                host_header = Some(val.trim());
            }
            if name.eq_ignore_ascii_case("proxy-connection")
                || name.eq_ignore_ascii_case("proxy-authorization")
                || name.eq_ignore_ascii_case("connection")
            {
                continue;
            }
        }
        filtered_headers.push(line);
    }

    let (authority, origin_path) = if let Some(rest) = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("HTTP://"))
    {
        match rest.find(['/', '?']) {
            Some(idx) if rest.as_bytes()[idx] == b'?' => {
                (&rest[..idx], format!("/{}", &rest[idx..]))
            }
            Some(idx) => (&rest[..idx], rest[idx..].to_owned()),
            None => (rest, "/".to_owned()),
        }
    } else {
        (host_header?, uri.to_owned())
    };

    let target = parse_host_port(authority, 80)?;
    let mut rewritten = String::with_capacity(header_text.len() + 32);
    rewritten.push_str(method);
    rewritten.push(' ');
    rewritten.push_str(&origin_path);
    rewritten.push(' ');
    rewritten.push_str(version);
    rewritten.push_str("\r\n");
    for h in filtered_headers {
        rewritten.push_str(h);
        rewritten.push_str("\r\n");
    }
    // Only the first request on a plain-HTTP proxy connection is parsed/rewritten, so force
    // `Connection: close` and let the client open a fresh connection for the next request.
    rewritten.push_str("Connection: close\r\n\r\n");
    Some((target, rewritten))
}

fn http_auth_ok(header_text: &str, auth: Option<&ProxyAuth>) -> bool {
    let Some(auth) = auth else {
        return true;
    };
    let mut expected = Vec::with_capacity(auth.username.len() + auth.password.len() + 1);
    expected.extend_from_slice(auth.username.as_bytes());
    expected.push(b':');
    expected.extend_from_slice(auth.password.as_bytes());
    for line in header_text.split("\r\n").skip(1) {
        if let Some((name, val)) = line.split_once(':')
            && name.eq_ignore_ascii_case("proxy-authorization")
        {
            let val = val.trim();
            let Some((scheme, token)) = val.split_once(' ') else {
                continue;
            };
            if !scheme.eq_ignore_ascii_case("basic") {
                continue;
            }
            let Ok(decoded) = BASE64.decode(token.trim()) else {
                continue;
            };
            if constant_time_eq(&decoded, &expected) {
                return true;
            }
        }
    }
    false
}

const PROXY_AUTH_REQUIRED_RESPONSE: &[u8] =
    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Mila YO\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

async fn handle_http(
    mut client: TcpStream,
    first_byte: u8,
    upstream_socks5: SocketAddr,
    smart_dns: Option<MixedSmartDns>,
    auth: Option<ProxyAuth>,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(2048);
    buf.push(first_byte);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            let _ = client
                .write_all(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP proxy headers exceed 32 KiB",
            ));
        }
        let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP proxy header timeout"))??;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    if !http_auth_ok(&header_text, auth.as_ref()) {
        let _ = client.write_all(PROXY_AUTH_REQUIRED_RESPONSE).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HTTP proxy authentication required",
        ));
    }
    let first_line = header_text.split("\r\n").next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target_str = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some(target) = parse_host_port(target_str, 443) else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid HTTP CONNECT target",
            ));
        };
        let mut upstream =
            match dial_upstream_socks5(upstream_socks5, &target, smart_dns.as_ref()).await {
                Ok(u) => u,
                Err(err) => {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await;
                    return Err(err);
                }
            };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        client.flush().await?;
        if header_end < buf.len() {
            upstream.write_all(&buf[header_end..]).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    } else {
        let Some((target, rewritten_headers)) = parse_plain_http_request(&header_text) else {
            let _ = client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
                .await;
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid plain HTTP proxy request",
            ));
        };
        let mut upstream =
            match dial_upstream_socks5(upstream_socks5, &target, smart_dns.as_ref()).await {
                Ok(u) => u,
                Err(err) => {
                    let _ = client
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                        .await;
                    return Err(err);
                }
            };
        upstream.write_all(rewritten_headers.as_bytes()).await?;
        if header_end < buf.len() {
            upstream.write_all(&buf[header_end..]).await?;
        }
        upstream.flush().await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_mock_socks5_echo() -> (SocketAddr, JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut g = [0u8; 3];
                    if s.read_exact(&mut g).await.is_err() {
                        return;
                    }
                    let _ = s.write_all(&[0x05, 0x00]).await;
                    let mut req = [0u8; 4];
                    if s.read_exact(&mut req).await.is_err() {
                        return;
                    }
                    let target_desc = match req[3] {
                        0x01 => {
                            let mut b = [0u8; 6];
                            let _ = s.read_exact(&mut b).await;
                            format!(
                                "{}.{}.{}.{}:{}",
                                b[0],
                                b[1],
                                b[2],
                                b[3],
                                u16::from_be_bytes([b[4], b[5]])
                            )
                        }
                        0x03 => {
                            let mut l = [0u8; 1];
                            let _ = s.read_exact(&mut l).await;
                            let mut b = vec![0u8; l[0] as usize + 2];
                            let _ = s.read_exact(&mut b).await;
                            let h = String::from_utf8_lossy(&b[..l[0] as usize]).into_owned();
                            let p = u16::from_be_bytes([b[l[0] as usize], b[l[0] as usize + 1]]);
                            format!("{h}:{p}")
                        }
                        _ => return,
                    };
                    let _ = s
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    let mut payload = [0u8; 256];
                    if let Ok(n) = s.read(&mut payload).await {
                        let reply = format!(
                            "UP={target_desc}|{}",
                            String::from_utf8_lossy(&payload[..n])
                        );
                        let _ = s.write_all(reply.as_bytes()).await;
                    }
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn supports_http_connect_plain_http_socks4a_and_socks5() {
        let (up_addr, up_handle) = spawn_mock_socks5_echo().await;
        let proxy = MixedProxyServer::start("127.0.0.1", 0, up_addr, None, None)
            .await
            .unwrap();
        let paddr = proxy.bind_addr();

        // 1. HTTP CONNECT
        {
            let mut c = TcpStream::connect(paddr).await.unwrap();
            c.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                .await
                .unwrap();
            let mut resp = [0u8; 64];
            let n = c.read(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));
            c.write_all(b"HELLO").await.unwrap();
            let n2 = c.read(&mut resp).await.unwrap();
            assert_eq!(&resp[..n2], b"UP=example.com:443|HELLO");
        }

        // 2. Plain HTTP proxy
        {
            let mut c = TcpStream::connect(paddr).await.unwrap();
            c.write_all(
                b"GET http://test.local/ping HTTP/1.1\r\nHost: test.local\r\nProxy-Connection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
            let mut resp = [0u8; 256];
            let n = c.read(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp[..n]);
            assert!(text.starts_with("UP=test.local:80|GET /ping HTTP/1.1\r\n"));
            assert!(!text.contains("Proxy-Connection"));
        }

        // 3. SOCKS4a
        {
            let mut c = TcpStream::connect(paddr).await.unwrap();
            let mut pkt = vec![0x04, 0x01, 0x01, 0xBB, 0x00, 0x00, 0x00, 0x01, 0x00];
            pkt.extend_from_slice(b"socks4a.test\0");
            c.write_all(&pkt).await.unwrap();
            let mut rep = [0u8; 8];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x5A);
            c.write_all(b"S4").await.unwrap();
            let mut out = [0u8; 64];
            let n = c.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], b"UP=socks4a.test:443|S4");
        }

        // 4. SOCKS5
        {
            let mut c = TcpStream::connect(paddr).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x00]);
            c.write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);
            c.write_all(b"S5").await.unwrap();
            let mut out = [0u8; 64];
            let n = c.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], b"UP=1.1.1.1:443|S5");
        }

        proxy.stop().await;
        up_handle.abort();
    }

    #[test]
    fn bypasses_dpi_only_for_enabled_smart_dns_categories() {
        let resolver = Arc::new(SmartDnsResolver::new(vela_dns::SmartDnsConfig::default()));
        let ai_only = MixedSmartDns {
            resolver: Arc::clone(&resolver),
            direct_ai_bypass: true,
            direct_game_bypass: false,
            direct_ru_bypass: false,
            bypass_domains: Vec::new(),
        };
        assert!(should_bypass_dpi("Gemini.Google.Com.", &ai_only));
        assert!(should_bypass_dpi("chatgpt.com", &ai_only));
        assert!(should_bypass_dpi("claude.ai", &ai_only));
        assert!(!should_bypass_dpi("www.youtube.com", &ai_only));
        assert!(!should_bypass_dpi("brawlstars.com", &ai_only));

        let game_only = MixedSmartDns {
            resolver: Arc::clone(&resolver),
            direct_ai_bypass: false,
            direct_game_bypass: true,
            direct_ru_bypass: false,
            bypass_domains: Vec::new(),
        };
        assert!(!should_bypass_dpi("gemini.google.com", &game_only));
        assert!(should_bypass_dpi("brawlstars.com", &game_only));

        let ru_only = MixedSmartDns {
            resolver: Arc::clone(&resolver),
            direct_ai_bypass: false,
            direct_game_bypass: false,
            direct_ru_bypass: true,
            bypass_domains: Vec::new(),
        };
        assert!(should_bypass_dpi("online.sberbank.ru", &ru_only));
        assert!(should_bypass_dpi("gosuslugi.ru", &ru_only));
        assert!(should_bypass_dpi("lkfl2.nalog.gov.ru", &ru_only));
        assert!(should_bypass_dpi("президент.xn--p1ai", &ru_only));
        assert!(should_bypass_dpi("vk.com", &ru_only));
        assert!(should_bypass_dpi("moex.com", &ru_only));
        assert!(should_bypass_dpi("cdn1.ozonusercontent.com", &ru_only));
        assert!(should_bypass_dpi("bitrix.info", &ru_only));
        assert!(!should_bypass_dpi("www.youtube.com", &ru_only));
        assert!(!should_bypass_dpi("discord.com", &ru_only));

        let custom = MixedSmartDns {
            resolver,
            direct_ai_bypass: false,
            direct_game_bypass: false,
            direct_ru_bypass: false,
            bypass_domains: vec!["sberbank.ru".to_owned(), "*.gosuslugi.ru".to_owned()],
        };
        assert!(should_bypass_dpi("sberbank.ru", &custom));
        assert!(should_bypass_dpi("online.sberbank.ru.", &custom));
        assert!(should_bypass_dpi("lk.gosuslugi.ru", &custom));
        assert!(!should_bypass_dpi("notsberbank.ru", &custom));
    }

    #[test]
    fn origin_cdn_filter_keeps_sni_proxies_direct_and_routes_cf_google_via_dpi() {
        for proxy_ip in [
            "109.120.187.249",
            "217.144.190.216",
            "31.31.207.68",
            "143.20.64.55",
            "31.58.216.201",
            "162.35.51.215",
        ] {
            assert!(
                !is_origin_cdn_requiring_dpi(proxy_ip.parse().unwrap()),
                "SNI-proxy IP {proxy_ip} must stay direct"
            );
        }
        for cdn_ip in [
            "104.21.51.36",
            "172.67.220.122",
            "188.114.97.1",
            "142.250.74.46",
            "172.217.16.14",
            "64.233.163.101",
        ] {
            assert!(
                is_origin_cdn_requiring_dpi(cdn_ip.parse().unwrap()),
                "unproxied CDN IP {cdn_ip} must stay on DPI"
            );
        }
    }

    #[test]
    fn parses_plain_http_url_with_query_and_no_slash() {
        let raw = "GET http://example.com?a=1&b=2 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (target, rewritten) = parse_plain_http_request(raw).expect("valid request");
        assert_eq!(target, ProxyTarget::Domain("example.com".to_owned(), 80));
        assert!(rewritten.starts_with("GET /?a=1&b=2 HTTP/1.1\r\n"));
        assert!(rewritten.ends_with("Connection: close\r\n\r\n"));
    }

    #[tokio::test]
    async fn refuses_non_loopback_bind_without_authentication() {
        let up: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let err = MixedProxyServer::start("0.0.0.0", 0, up, None, None)
            .await
            .err()
            .expect("non-loopback bind without auth must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn enforces_socks5_and_http_basic_authentication() {
        let (up_addr, up_handle) = spawn_mock_socks5_echo().await;
        let auth = ProxyAuth {
            username: "milayo".to_owned(),
            password: "s3cret".to_owned(),
        };
        let proxy = MixedProxyServer::start("127.0.0.1", 0, up_addr, None, Some(auth))
            .await
            .unwrap();
        let paddr = proxy.bind_addr();

        // SOCKS5 without username/password method is rejected.
        {
            let mut c = TcpStream::connect(paddr).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0xFF]);
        }

        // SOCKS5 with RFC 1929 credentials succeeds.
        {
            let mut c = TcpStream::connect(paddr).await.unwrap();
            c.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut m = [0u8; 2];
            c.read_exact(&mut m).await.unwrap();
            assert_eq!(m, [0x05, 0x02]);
            let mut auth_pkt = vec![0x01, 6];
            auth_pkt.extend_from_slice(b"milayo");
            auth_pkt.push(6);
            auth_pkt.extend_from_slice(b"s3cret");
            c.write_all(&auth_pkt).await.unwrap();
            let mut ar = [0u8; 2];
            c.read_exact(&mut ar).await.unwrap();
            assert_eq!(ar, [0x01, 0x00]);
            c.write_all(&[0x05, 0x01, 0x00, 0x01, 1, 1, 1, 1, 0x01, 0xBB])
                .await
                .unwrap();
            let mut rep = [0u8; 10];
            c.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);
            c.write_all(b"AUTH").await.unwrap();
            let mut out = [0u8; 64];
            let n = c.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], b"UP=1.1.1.1:443|AUTH");
        }

        // HTTP CONNECT without Proxy-Authorization -> 407.
        {
            let mut c = TcpStream::connect(paddr).await.unwrap();
            c.write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
                .await
                .unwrap();
            let mut resp = [0u8; 256];
            let n = c.read(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp[..n]);
            assert!(text.starts_with("HTTP/1.1 407"), "unexpected: {text}");
            assert!(text.contains("Proxy-Authenticate: Basic"));
        }

        // HTTP CONNECT with valid Basic credentials succeeds.
        {
            let mut c = TcpStream::connect(paddr).await.unwrap();
            let cred = BASE64.encode("milayo:s3cret");
            let req = format!(
                "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\nProxy-Authorization: Basic {cred}\r\n\r\n"
            );
            c.write_all(req.as_bytes()).await.unwrap();
            let mut resp = [0u8; 64];
            let n = c.read(&mut resp).await.unwrap();
            assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 200"));
        }

        proxy.stop().await;
        up_handle.abort();
    }

    #[tokio::test]
    async fn reports_busy_port_instead_of_silent_fallback() {
        let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = held.local_addr().unwrap().port();
        let upstream: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let err = MixedProxyServer::start("127.0.0.1", port, upstream, None, None)
            .await
            .err()
            .expect("busy port must fail");
        assert!(err.to_string().contains("unavailable"), "err: {err}");
        drop(held);
    }

    #[tokio::test]
    async fn supports_socks5_udp_associate_relay() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            if let Ok((n, src)) = echo.recv_from(&mut b).await {
                let _ = echo.send_to(&b[..n], src).await;
            }
        });
        let upstream: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let proxy = MixedProxyServer::start("127.0.0.1", 0, upstream, None, None)
            .await
            .unwrap();
        let paddr = proxy.bind_addr();
        let mut c = TcpStream::connect(paddr).await.unwrap();
        c.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut m = [0u8; 2];
        c.read_exact(&mut m).await.unwrap();
        assert_eq!(m, [0x05, 0x00]);
        c.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        c.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[1], 0x00);
        assert_eq!(rep[3], 0x01);
        let relay = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7])),
            u16::from_be_bytes([rep[8], rep[9]]),
        );
        let cli = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![0, 0, 0, 1, 127, 0, 0, 1];
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"PING-UDP");
        cli.send_to(&pkt, relay).await.unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), cli.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..4], &[0, 0, 0, 1]);
        assert_eq!(&buf[10..n], b"PING-UDP");

        drop(c);
        proxy.stop().await;
        let _ = echo_task.await;
    }

    #[tokio::test]
    async fn direct_candidates_fail_over_to_second_reachable_ip() {
        // Bind a local listener on an ephemeral port; first candidate is an unreachable port on
        // loopback (simulated dead IP) and second is the live listener.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move { listener.accept().await.ok() });
        let target = ProxyTarget::Domain("gemini.google.com".to_owned(), live_port);
        // 127.0.0.2:live_port is unreachable (listener bound only to 127.0.0.1), so candidate #1
        // fails fast and candidate #2 (127.0.0.1) succeeds.
        let candidates = [
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ];
        let (stream, failed) = dial_direct_candidates(&candidates, live_port, &target, None).await;
        assert!(stream.is_some(), "expected failover to second candidate");
        assert_eq!(failed, vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))]);
        drop(stream);
        let _ = accept_task.await;
    }
}
