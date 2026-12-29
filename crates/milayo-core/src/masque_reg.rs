use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsConnector;
use tracing::{debug, info};
use usque_cloudflare_api::{
    API_VERSION, AccountData, DeviceUpdate, KEY_TYPE_MASQUE, KEY_TYPE_WG, Registration,
    TUN_TYPE_MASQUE, TUN_TYPE_WG,
};

/// Zero-Trust WARP API endpoint that accepts SNI-less TLS 1.3 (same trick `vela-awg` uses to
/// register WireGuard identities on networks where `api.cloudflareclient.com` is SNI-blocked).
const ZERO_TRUST_HOST: &str = "zero-trust-client.cloudflareclient.com";
const STANDARD_HOST: &str = "api.cloudflareclient.com";
const ZERO_TRUST_BOOTSTRAP_V4: &[[u8; 4]] = &[[162, 159, 137, 105], [162, 159, 138, 105]];
const VERIFIED_CF_REG_BOOTSTRAP_V4: &[[u8; 4]] = &[
    [162, 159, 197, 3],
    [162, 159, 197, 4],
    [162, 159, 36, 1],
    [162, 159, 46, 1],
];
const ATTEMPT_TIMEOUT: Duration = Duration::from_millis(6_500);
const MAX_RESPONSE_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug)]
struct Route {
    addr: SocketAddr,
    split: bool,
    no_sni: bool,
    host: &'static str,
}

impl Route {
    fn label(&self) -> String {
        format!(
            "{} {} {}",
            self.addr.ip(),
            if self.no_sni { "No-SNI" } else { "SNI" },
            if self.split { "Split" } else { "Plain" }
        )
    }
}

fn candidate_routes() -> Vec<Route> {
    let mut routes = Vec::new();
    for ip in ZERO_TRUST_BOOTSTRAP_V4 {
        routes.push(Route {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*ip)), 443),
            split: false,
            no_sni: true,
            host: ZERO_TRUST_HOST,
        });
    }
    for ip in ZERO_TRUST_BOOTSTRAP_V4 {
        routes.push(Route {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*ip)), 443),
            split: true,
            no_sni: true,
            host: ZERO_TRUST_HOST,
        });
    }
    for ip in VERIFIED_CF_REG_BOOTSTRAP_V4 {
        routes.push(Route {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::from(*ip)), 443),
            split: false,
            no_sni: false,
            host: STANDARD_HOST,
        });
    }
    routes
}

/// Splits the very first TLS write (2 bytes, the start of the ClientHello record header) so DPI
/// systems that only inspect the first TCP segment do not see the full SNI/hello.
struct SplitFirstWriteStream {
    inner: TcpStream,
    did_split_first: bool,
}

impl SplitFirstWriteStream {
    fn new(inner: TcpStream, enable_split: bool) -> Self {
        Self {
            inner,
            did_split_first: !enable_split,
        }
    }
}

impl AsyncRead for SplitFirstWriteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for SplitFirstWriteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if !self.did_split_first && buf.len() >= 10 {
            match Pin::new(&mut self.inner).poll_write(cx, &buf[..2]) {
                Poll::Ready(Ok(n)) => {
                    self.did_split_first = true;
                    Poll::Ready(Ok(n))
                }
                other => other,
            }
        } else {
            self.did_split_first = true;
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn build_connectors() -> Result<(TlsConnector, TlsConnector)> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut no_sni_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("TLS config error: {e}"))?
        .with_root_certificates(root_store.clone())
        .with_no_client_auth();
    no_sni_cfg.enable_sni = false;
    let std_cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("TLS config error: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok((
        TlsConnector::from(Arc::new(no_sni_cfg)),
        TlsConnector::from(Arc::new(std_cfg)),
    ))
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_line = String::from_utf8_lossy(&data[..pos]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_hex, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            out.extend_from_slice(data);
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

fn parse_http_response(raw: &[u8]) -> Result<String> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        bail!("missing HTTP header terminator ({} bytes)", raw.len());
    };
    let head = String::from_utf8_lossy(&raw[..hdr_end]);
    let status_line = head.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("invalid HTTP status line: {status_line}"))?;
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let body_bytes = &raw[hdr_end + 4..];
    let body = if chunked {
        decode_chunked(body_bytes)
    } else {
        body_bytes.to_vec()
    };
    let body_text = String::from_utf8_lossy(&body).into_owned();
    if !(200..300).contains(&status) {
        let preview: String = body_text.chars().take(300).collect();
        bail!("HTTP {status}: {preview}");
    }
    Ok(body_text)
}

async fn https_json_once(
    route: Route,
    no_sni: &TlsConnector,
    standard: &TlsConnector,
    method: &str,
    path: &str,
    auth_token: Option<&str>,
    body: &str,
) -> Result<String> {
    let fut = async {
        let sock = TcpSocket::new_v4()?;
        #[cfg(windows)]
        if !route.addr.ip().is_loopback() {
            use std::os::windows::io::AsRawSocket;
            let _ = vela_dpi::protect_win_socket_if_needed(sock.as_raw_socket(), false);
        }
        let stream = sock.connect(route.addr).await?;
        let _ = stream.set_nodelay(true);
        let wrapped = SplitFirstWriteStream::new(stream, route.split);
        let server_name = ServerName::try_from(route.host.to_owned())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad server name"))?;
        let connector = if route.no_sni { no_sni } else { standard };
        let mut tls = connector.connect(server_name, wrapped).await?;

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: WARP for Android\r\nCF-Client-Version: a-6.35-4471\r\nAccept: application/json\r\nContent-Type: application/json; charset=UTF-8\r\nContent-Length: {}\r\nConnection: close\r\n",
            route.host,
            body.len()
        );
        if let Some(token) = auth_token.filter(|t| !t.is_empty()) {
            req.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        tls.write_all(req.as_bytes()).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(4096);
        let mut buf = [0u8; 4096];
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len() + n > MAX_RESPONSE_BYTES {
                        raw.extend_from_slice(&buf[..n.min(MAX_RESPONSE_BYTES - raw.len())]);
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
                Err(e) => return Err(e),
            }
        }
        if raw.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "empty response",
            ));
        }
        Ok::<Vec<u8>, io::Error>(raw)
    };
    let raw = tokio::time::timeout(ATTEMPT_TIMEOUT, fut)
        .await
        .map_err(|_| anyhow!("{}: timeout", route.label()))?
        .map_err(|e| anyhow!("{}: {e}", route.label()))?;
    parse_http_response(&raw).map_err(|e| anyhow!("{}: {e}", route.label()))
}

async fn request_via_any_route(
    routes: &[Route],
    no_sni: &TlsConnector,
    standard: &TlsConnector,
    method: &str,
    path: &str,
    auth_token: Option<&str>,
    body: &str,
) -> Result<(String, Route)> {
    let mut last_err = String::from("no routes attempted");
    for route in routes {
        match https_json_once(*route, no_sni, standard, method, path, auth_token, body).await {
            Ok(resp) => return Ok((resp, *route)),
            Err(err) => {
                debug!(route = %route.label(), %err, "Cloudflare WARP API attempt failed");
                last_err = err.to_string();
            }
        }
    }
    bail!(last_err)
}

fn civil_from_secs(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (
        (rem / 3600) as u32,
        ((rem / 60) % 60) as u32,
        (rem % 60) as u32,
    );
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, d, h, m, s)
}

fn cf_time_utc_now() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let (y, mo, d, h, mi, s) = civil_from_secs(now.as_secs());
    format!(
        "{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{:03}+00:00",
        now.subsec_millis()
    )
}

/// Registers a WARP MASQUE device without requiring SNI to `api.cloudflareclient.com`: uses
/// SNI-less TLS 1.3 to Cloudflare's Zero-Trust WARP API bootstrap endpoints (and a standard
/// SNI fallback), then enrolls a P-256 MASQUE key with the returned bearer token.
pub async fn register_masque_no_sni(
    model: &str,
    locale: &str,
    device_name: &str,
    public_key: &[u8],
) -> Result<AccountData> {
    let (no_sni, standard) = build_connectors()?;
    let routes = candidate_routes();

    let mut key_bytes = [0u8; 32];
    let mut serial = [0u8; 8];
    getrandom::getrandom(&mut key_bytes).map_err(|e| anyhow!("getrandom: {e}"))?;
    getrandom::getrandom(&mut serial).map_err(|e| anyhow!("getrandom: {e}"))?;
    let serial_hex: String = serial.iter().map(|b| format!("{b:02x}")).collect();

    let registration = Registration {
        key: STANDARD.encode(key_bytes),
        install_id: String::new(),
        fcm_token: String::new(),
        tos: cf_time_utc_now(),
        model: model.to_owned(),
        serial: serial_hex,
        os_version: String::new(),
        key_type: KEY_TYPE_WG.to_owned(),
        tun_type: TUN_TYPE_WG.to_owned(),
        locale: locale.to_owned(),
    };
    let reg_body = serde_json::to_string(&registration)?;
    let reg_path = format!("/{API_VERSION}/reg");
    let (reg_resp, good_route) = request_via_any_route(
        &routes, &no_sni, &standard, "POST", &reg_path, None, &reg_body,
    )
    .await
    .map_err(|e| anyhow!("WARP /reg failed on all transports: {e}"))?;
    let account: AccountData = serde_json::from_str(&reg_resp)
        .map_err(|e| anyhow!("WARP /reg response parse error: {e}"))?;
    info!(route = %good_route.label(), device_id = %account.id, "WARP MASQUE /reg ok via obfuscated transport");

    let token = account
        .token
        .clone()
        .filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow!("WARP /reg returned no token"))?;
    let update = DeviceUpdate {
        key: STANDARD.encode(public_key),
        key_type: KEY_TYPE_MASQUE.to_owned(),
        tun_type: TUN_TYPE_MASQUE.to_owned(),
        name: device_name.to_owned(),
    };
    let enroll_body = serde_json::to_string(&update)?;
    let enroll_path = format!("/{API_VERSION}/reg/{}", account.id);
    let mut ordered = vec![good_route];
    ordered.extend(routes.into_iter().filter(|r| {
        r.addr != good_route.addr || r.split != good_route.split || r.no_sni != good_route.no_sni
    }));
    let (enroll_resp, enroll_route) = request_via_any_route(
        &ordered,
        &no_sni,
        &standard,
        "PATCH",
        &enroll_path,
        Some(&token),
        &enroll_body,
    )
    .await
    .map_err(|e| anyhow!("WARP MASQUE key enrollment failed on all transports: {e}"))?;
    let updated: AccountData = serde_json::from_str(&enroll_resp)
        .map_err(|e| anyhow!("WARP MASQUE enroll response parse error: {e}"))?;
    info!(route = %enroll_route.label(), device_id = %updated.id, "WARP MASQUE key enrolled via obfuscated transport");
    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_response_and_chunked_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
        assert_eq!(parse_http_response(raw).unwrap(), "{\"ok\":true}");

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        assert_eq!(parse_http_response(chunked).unwrap(), "hello world");

        let err = parse_http_response(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\nbad")
            .unwrap_err();
        assert!(err.to_string().contains("HTTP 400"));
    }

    #[test]
    fn cf_time_is_rfc3339_like() {
        let t = cf_time_utc_now();
        assert_eq!(t.len(), 29, "unexpected timestamp: {t}");
        assert!(t.ends_with("+00:00"));
        assert_eq!(&t[4..5], "-");
        assert_eq!(&t[10..11], "T");
    }
}
