use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use vela_dns::SmartDnsResolver;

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
}

fn should_bypass_dpi(host: &str, cfg: &MixedSmartDns) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    (cfg.direct_ai_bypass && vela_dns::is_ai_geo_restricted_domain(&clean))
        || (cfg.direct_game_bypass && vela_dns::is_game_smart_dns_domain(&clean))
}

fn is_usable_direct_ip(ip: IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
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
    ) -> io::Result<Self> {
        let host = if bind_host.trim().is_empty() {
            "127.0.0.1"
        } else {
            bind_host.trim()
        };

        let candidates = if preferred_port == 0 {
            vec![0]
        } else {
            vec![preferred_port, 10808, 10818, 0]
        };

        let mut listener = None;
        let mut last_err = None;
        for port in candidates {
            match TcpListener::bind(format!("{host}:{port}")).await {
                Ok(l) => {
                    listener = Some(l);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let listener =
            listener.ok_or_else(|| last_err.unwrap_or_else(|| io::Error::other("bind failed")))?;
        let bind_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        info!(
            %bind_addr,
            %upstream_socks5,
            smart_dns = smart_dns.is_some(),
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
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    let _ = stream.set_nodelay(true);
                                    if let Err(err) = handle_client(stream, upstream_socks5, dns).await {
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

async fn handle_client(
    mut client: TcpStream,
    upstream_socks5: SocketAddr,
    smart_dns: Option<MixedSmartDns>,
) -> io::Result<()> {
    let mut first = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy greeting timeout"))??;

    match first[0] {
        0x05 => handle_socks5(client, upstream_socks5, smart_dns).await,
        0x04 => handle_socks4(client, upstream_socks5, smart_dns).await,
        b if b.is_ascii_alphabetic() => handle_http(client, b, upstream_socks5, smart_dns).await,
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported proxy protocol byte 0x{other:02x}"),
        )),
    }
}

async fn resolve_via_smart_dns(
    target: &ProxyTarget,
    smart_dns: Option<&MixedSmartDns>,
) -> (ProxyTarget, bool) {
    let ProxyTarget::Domain(host, port) = target else {
        return (target.clone(), false);
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return (ProxyTarget::Ip(ip, *port), false);
    }
    let Some(cfg) = smart_dns else {
        return (target.clone(), false);
    };
    let try_direct = should_bypass_dpi(host, cfg);
    if let Ok(ips) = tokio::time::timeout(
        SMART_DNS_TIMEOUT,
        cfg.resolver.resolve_diverse_ipv4_addrs(host),
    )
    .await
        && let Some(&first_ip) = ips.first()
    {
        let ip = IpAddr::V4(first_ip);
        return (ProxyTarget::Ip(ip, *port), try_direct && is_usable_direct_ip(ip));
    }
    (target.clone(), false)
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

async fn dial_upstream_socks5(
    upstream_socks5: SocketAddr,
    target: &ProxyTarget,
    smart_dns: Option<&MixedSmartDns>,
) -> io::Result<TcpStream> {
    let (resolved, try_direct) = resolve_via_smart_dns(target, smart_dns).await;
    if try_direct && let ProxyTarget::Ip(ip, port) = resolved {
        let addr = SocketAddr::new(ip, port);
        match connect_direct_tcp(addr, HANDSHAKE_TIMEOUT).await {
            Ok(stream) => {
                debug!(?target, %addr, "Connected directly to Smart-DNS SNI-proxy (DPI bypassed)");
                return Ok(stream);
            }
            Err(err) => {
                debug!(?target, %addr, %err, "Direct Smart-DNS connect failed; falling back to DPI upstream");
            }
        }
    }

    let mut up = tokio::time::timeout(HANDSHAKE_TIMEOUT, TcpStream::connect(upstream_socks5))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "upstream SOCKS5 connect timeout"))??;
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
    match resolved {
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
                    io::Error::new(io::ErrorKind::TimedOut, "upstream SOCKS5 domain len timeout")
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

async fn handle_socks5(
    mut client: TcpStream,
    upstream_socks5: SocketAddr,
    smart_dns: Option<MixedSmartDns>,
) -> io::Result<()> {
    let mut nmethods_b = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut nmethods_b))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 nmethods timeout"))??;
    let nmethods = nmethods_b[0] as usize;
    if nmethods == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "0 SOCKS5 methods"));
    }
    let mut methods = vec![0u8; nmethods];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut methods))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 methods timeout"))??;
    if !methods.contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SOCKS5 NO_AUTH not offered",
        ));
    }
    client.write_all(&[0x05, 0x00]).await?;

    let mut req_head = [0u8; 4];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut req_head))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 request timeout"))??;
    if req_head[0] != 0x05 || req_head[1] != 0x01 {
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
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 domain len timeout"))??;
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

    let mut upstream = match dial_upstream_socks5(upstream_socks5, &target, smart_dns.as_ref()).await {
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

    let mut upstream = match dial_upstream_socks5(upstream_socks5, &target, smart_dns.as_ref()).await {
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
    rewritten.push_str("\r\n");
    Some((target, rewritten))
}

async fn handle_http(
    mut client: TcpStream,
    first_byte: u8,
    upstream_socks5: SocketAddr,
    smart_dns: Option<MixedSmartDns>,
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
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n")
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
        let mut upstream = match dial_upstream_socks5(upstream_socks5, &target, smart_dns.as_ref()).await {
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
        let mut upstream = match dial_upstream_socks5(upstream_socks5, &target, smart_dns.as_ref()).await {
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
                        let reply = format!("UP={target_desc}|{}", String::from_utf8_lossy(&payload[..n]));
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
        let proxy = MixedProxyServer::start("127.0.0.1", 0, up_addr, None)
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
        };
        assert!(should_bypass_dpi("Gemini.Google.Com.", &ai_only));
        assert!(should_bypass_dpi("chatgpt.com", &ai_only));
        assert!(should_bypass_dpi("claude.ai", &ai_only));
        assert!(!should_bypass_dpi("www.youtube.com", &ai_only));
        assert!(!should_bypass_dpi("brawlstars.com", &ai_only));

        let game_only = MixedSmartDns {
            resolver,
            direct_ai_bypass: false,
            direct_game_bypass: true,
        };
        assert!(!should_bypass_dpi("gemini.google.com", &game_only));
        assert!(should_bypass_dpi("brawlstars.com", &game_only));
    }

    #[test]
    fn parses_plain_http_url_with_query_and_no_slash() {
        let raw = "GET http://example.com?a=1&b=2 HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (target, rewritten) = parse_plain_http_request(raw).expect("valid request");
        assert_eq!(target, ProxyTarget::Domain("example.com".to_owned(), 80));
        assert!(rewritten.starts_with("GET /?a=1&b=2 HTTP/1.1\r\n"));
    }
}
