use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use vela_autopilot::AutopilotController;

use crate::awg_conf::{
    build_warp_config_from_identity, parse_awg_conf_file, resolve_awg_endpoints,
};

const DEFAULT_FAST_DPI_ARGS: &str =
    "-d 1 -s 1+s -s 3+s -s 0+sm -s 0+se -At,r,s -r 1+s -s 0+sm -s 0+se";
const MASQUE_H3_ENDPOINTS: &[([u8; 4], u16)] =
    &[([162, 159, 198, 1], 443), ([162, 159, 198, 2], 443)];
const MASQUE_H2_ENDPOINTS: &[([u8; 4], u16)] =
    &[([162, 159, 198, 1], 443), ([162, 159, 198, 1], 8443)];
const RUNET_CONTROL_ENDPOINTS: &[([u8; 4], u16)] =
    &[([77, 88, 8, 8], 443), ([77, 88, 55, 242], 443)];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeChannelStatus {
    pub ok: bool,
    pub rtt_ms: u32,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProbeOptions {
    pub is_mobile: bool,
    pub dpi_strategy: Option<String>,
    pub awg_conf: Option<PathBuf>,
    pub masque_sni: String,
    /// Optional path to a reusable WARP AWG identity (avoids registering a new Cloudflare device
    /// on every channel-probe run).
    #[serde(default)]
    pub warp_identity_path: Option<PathBuf>,
}

impl Default for NetworkProbeOptions {
    fn default() -> Self {
        Self {
            is_mobile: false,
            dpi_strategy: None,
            awg_conf: None,
            masque_sni: usque_cloudflare_api::CONNECT_SNI.to_owned(),
            warp_identity_path: None,
        }
    }
}

fn load_cached_identity(path: &Path) -> Option<vela_awg::AwgEnrolledIdentity> {
    let raw = std::fs::read_to_string(path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    let reserved = v.get("reserved")?.as_array()?;
    if reserved.len() != 3 {
        return None;
    }
    let r: Vec<u8> = reserved
        .iter()
        .map(|x| x.as_u64().map(|n| n as u8))
        .collect::<Option<Vec<u8>>>()?;
    let v4 = v.get("addressV4")?.as_str()?.parse().ok()?;
    let v6 = v
        .get("addressV6")
        .and_then(|x| x.as_str())
        .and_then(|s| s.parse().ok());
    Some(vela_awg::AwgEnrolledIdentity {
        private_key_b64: v.get("privateKey")?.as_str()?.to_owned(),
        public_key_b64: v.get("publicKey")?.as_str()?.to_owned(),
        peer_public_key_b64: v.get("peerPublicKey")?.as_str()?.to_owned(),
        client_id_b64: v.get("clientId")?.as_str()?.to_owned(),
        client_id_reserved: [r[0], r[1], r[2]],
        address_v4: v4,
        address_v6: v6,
        reg_id: v.get("regId")?.as_str()?.to_owned(),
        token: v.get("token")?.as_str()?.to_owned(),
        account_type: v.get("accountType")?.as_str()?.to_owned(),
    })
}

fn save_cached_identity(path: &Path, id: &vela_awg::AwgEnrolledIdentity) {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(path, id.to_json_string());
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProbeReport {
    pub dpi: ProbeChannelStatus,
    pub awg: ProbeChannelStatus,
    pub masque: ProbeChannelStatus,
    pub runet_ok: Option<bool>,
    /// Recommended Mila YO routing mode: `"hybrid" | "dpi" | "warp" | "masque"` or `None`.
    pub recommended_mode: Option<String>,
    /// Whether MASQUE should prefer HTTP/2 TCP over HTTP/3 QUIC.
    pub recommend_masque_http2: bool,
    pub reason_code: String,
    pub reason_ru: String,
    pub elapsed_ms: u64,
}

#[derive(Debug, Deserialize)]
struct CustomProbeDomainJson {
    #[serde(default)]
    ok: bool,
    #[serde(default, rename = "rttMs")]
    rtt_ms: u32,
}

#[derive(Debug, Deserialize)]
struct CustomProbeJson {
    #[serde(default)]
    ok: bool,
    #[serde(default, rename = "handshakeMs")]
    handshake_ms: u32,
    #[serde(default, rename = "totalMs")]
    total_ms: u64,
    #[serde(default, rename = "domainsPassed")]
    domains_passed: u32,
    #[serde(default, rename = "domainsTotal")]
    domains_total: u32,
    #[serde(default)]
    error: String,
    #[serde(default)]
    domains: Vec<CustomProbeDomainJson>,
}

/// Validates a QUIC Version Negotiation reply (long header bit `0x80` + version `0x00000000`).
pub fn is_valid_quic_version_negotiation(buf: &[u8]) -> bool {
    buf.len() >= 7
        && (buf[0] & 0x80) != 0
        && buf[1] == 0
        && buf[2] == 0
        && buf[3] == 0
        && buf[4] == 0
}

/// Pure recommendation engine matching VelaMirel's `NetworkModeProbe.recommend`, adapted for Desktop.
pub fn recommend_mode(
    dpi_ok: bool,
    awg_ok: bool,
    masque_ok: bool,
    masque_detail: &str,
    runet_ok: bool,
) -> (Option<String>, bool, &'static str, &'static str) {
    let masque_h2 = masque_detail.eq_ignore_ascii_case("H2");
    match (dpi_ok, awg_ok, masque_ok) {
        (true, true, _) => (
            Some("hybrid".to_owned()),
            false,
            "dpi_and_awg",
            "Доступны и DPI, и WARP AWG — оптимален режим «Гибрид» (YouTube напрямую через DPI, заблокированные через WARP).",
        ),
        (true, false, true) => (
            Some("dpi".to_owned()),
            masque_h2,
            "dpi_fast_masque_backup",
            "DPI пробивает YouTube напрямую, UDP/AWG ограничен, но доступен WARP MASQUE как резерв.",
        ),
        (true, false, false) => (
            Some("dpi".to_owned()),
            false,
            "dpi_only",
            "Работает локальный DPI-обход; внешние туннели WARP сейчас заблокированы провайдером.",
        ),
        (false, true, _) => (
            Some("warp".to_owned()),
            false,
            "awg_only",
            "Прямой DPI не прошёл, но WARP AWG отвечает по UDP — выбирайте полный туннель WARP AWG.",
        ),
        (false, false, true) => (
            Some("masque".to_owned()),
            masque_h2,
            if masque_h2 {
                "masque_h2_only"
            } else {
                "masque_only"
            },
            if masque_h2 {
                "UDP и прямой DPI ограничены, но пробивается WARP MASQUE по HTTP/2 (TCP) — включите MASQUE с HTTP/2."
            } else {
                "Прямой DPI и AWG недоступны, но отвечает WARP MASQUE (HTTP/3)."
            },
        ),
        (false, false, false) if runet_ok => (
            None,
            true,
            "regional_whitelist",
            "Рунет доступен, но внешние каналы (DPI/AWG/MASQUE) режутся. Попробуйте свой .conf или MASQUE HTTP/2 с другим SNI.",
        ),
        (false, false, false) => (
            None,
            false,
            "all_blocked",
            "Не удалось достучаться ни до одного канала. Проверьте подключение к интернету.",
        ),
    }
}

async fn probe_dpi_youtube(strategy: Option<String>, is_mobile: bool) -> ProbeChannelStatus {
    let args = strategy
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_FAST_DPI_ARGS.to_owned());

    let raw_res = tokio::task::spawn_blocking(move || {
        let controller = AutopilotController::new();
        controller.probe_custom_strategy_json(&args, is_mobile, 5_000)
    })
    .await;

    let Ok(raw_json) = raw_res else {
        return ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "probe_panicked".to_owned(),
        };
    };

    let Ok(parsed) = serde_json::from_str::<CustomProbeJson>(&raw_json) else {
        return ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "parse_error".to_owned(),
        };
    };

    let ok = parsed.ok || parsed.domains_passed > 0;
    let domain_min_rtt = parsed
        .domains
        .iter()
        .filter(|d| d.ok && d.rtt_ms > 0)
        .map(|d| d.rtt_ms)
        .min();
    let rtt_ms = domain_min_rtt
        .or_else(|| (parsed.handshake_ms > 0).then_some(parsed.handshake_ms))
        .unwrap_or_else(|| parsed.total_ms.min(u32::MAX as u64) as u32);
    let detail = if ok {
        if parsed.domains_total > 0 {
            format!(
                "{}/{} OK",
                parsed.domains_passed.max(1),
                parsed.domains_total
            )
        } else {
            "TLS OK".to_owned()
        }
    } else if !parsed.error.is_empty() {
        parsed.error
    } else {
        "blocked".to_owned()
    };

    ProbeChannelStatus { ok, rtt_ms, detail }
}

async fn probe_awg_udp(
    conf_path: Option<PathBuf>,
    identity_path: Option<PathBuf>,
) -> ProbeChannelStatus {
    let awg_cfg = if let Some(path) = conf_path {
        let mut parsed = match parse_awg_conf_file(&path) {
            Ok(p) => p,
            Err(err) => {
                return ProbeChannelStatus {
                    ok: false,
                    rtt_ms: 0,
                    detail: format!("conf_error: {err}"),
                };
            }
        };
        if let Err(err) = resolve_awg_endpoints(&mut parsed).await {
            return ProbeChannelStatus {
                ok: false,
                rtt_ms: 0,
                detail: format!("dns_error: {err}"),
            };
        }
        parsed.config
    } else {
        let cached = identity_path.as_deref().and_then(load_cached_identity);
        let id = match cached {
            Some(id) => id,
            None => {
                let enrolled = match tokio::time::timeout(
                    Duration::from_secs(5),
                    vela_awg::enroll_warp_account("Windows Desktop"),
                )
                .await
                {
                    Ok(Ok(id)) => id,
                    Ok(Err(err)) => {
                        return ProbeChannelStatus {
                            ok: false,
                            rtt_ms: 0,
                            detail: format!("enroll_failed: {err}"),
                        };
                    }
                    Err(_) => {
                        return ProbeChannelStatus {
                            ok: false,
                            rtt_ms: 0,
                            detail: "enroll_timeout".to_owned(),
                        };
                    }
                };
                if let Some(path) = identity_path.as_deref() {
                    save_cached_identity(path, &enrolled);
                }
                enrolled
            }
        };
        match build_warp_config_from_identity(&id, Vec::new()) {
            Ok(cfg) => cfg,
            Err(err) => {
                return ProbeChannelStatus {
                    ok: false,
                    rtt_ms: 0,
                    detail: format!("warp_cfg_error: {err}"),
                };
            }
        }
    };

    match vela_awg::probe_awg_handshake(&awg_cfg, Duration::from_millis(4_500)).await {
        Ok((ep, rtt_ms)) => ProbeChannelStatus {
            ok: true,
            rtt_ms,
            detail: ep.to_string(),
        },
        Err(err) => ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: if err.is_empty() {
                "udp_blocked".to_owned()
            } else {
                err
            },
        },
    }
}

async fn probe_masque_quic_h3(ip: [u8; 4], port: u16) -> ProbeChannelStatus {
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port);
    let Ok(std_udp) =
        std::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    else {
        return ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "bind_failed".to_owned(),
        };
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        let _ = vela_dpi::protect_win_socket_if_needed(std_udp.as_raw_socket(), false);
    }
    if std_udp.set_nonblocking(true).is_err() {
        return ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "nonblock_failed".to_owned(),
        };
    }
    let Ok(udp) = UdpSocket::from_std(std_udp) else {
        return ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "tokio_udp_failed".to_owned(),
        };
    };

    // Craft QUIC Initial with grease version `0x0a0a0a0a` to elicit Version Negotiation from Cloudflare.
    let mut pkt = [0u8; 1200];
    pkt[0] = 0xC0;
    pkt[1] = 0x0A;
    pkt[2] = 0x0A;
    pkt[3] = 0x0A;
    pkt[4] = 0x0A;
    pkt[5] = 8;
    pkt[14] = 8;

    let started = Instant::now();
    if udp.send_to(&pkt, target).await.is_err() {
        return ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "send_failed".to_owned(),
        };
    }
    let mut rx = [0u8; 2048];
    match tokio::time::timeout(Duration::from_millis(2_200), udp.recv_from(&mut rx)).await {
        Ok(Ok((n, _))) if is_valid_quic_version_negotiation(&rx[..n]) => ProbeChannelStatus {
            ok: true,
            rtt_ms: started.elapsed().as_millis().max(1) as u32,
            detail: "H3".to_owned(),
        },
        Ok(Ok(_)) => ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "blocked".to_owned(),
        },
        Ok(Err(_)) => ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "unreachable".to_owned(),
        },
        Err(_) => ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "timeout".to_owned(),
        },
    }
}

/// Builds a minimal RFC 5246/8446 TLS ClientHello carrying the given SNI and ALPN `h2`
/// so we can verify real TLS ServerHello reachability without needing a pinned cert match.
fn build_minimal_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let mut exts = Vec::with_capacity(64 + sni_bytes.len());

    // Extension: server_name (0x0000)
    if !sni_bytes.is_empty() && sni_bytes.len() <= 253 {
        let name_len = sni_bytes.len() as u16;
        let list_len = name_len + 3;
        let ext_len = list_len + 2;
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&ext_len.to_be_bytes());
        exts.extend_from_slice(&list_len.to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&name_len.to_be_bytes());
        exts.extend_from_slice(sni_bytes);
    }

    // Extension: supported_groups (0x000a): x25519 (0x001d), secp256r1 (0x0017)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // Extension: signature_algorithms (0x000d)
    exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x08, 0x00, 0x06, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
    ]);
    // Extension: ALPN (0x0010): "h2"
    exts.extend_from_slice(&[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'2']);
    // Extension: supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // Extension: key_share (0x0033): dummy 32-byte x25519 share
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]);
    exts.extend_from_slice(&[0x42; 32]);

    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&[0x5a; 32]); // random
    body.push(0x00); // session_id len = 0
    // Cipher suites (TLS 1.3 + TLS 1.2 ECDHE)
    let suites: [u8; 10] = [0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2f, 0xc0, 0x2b];
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(&suites);
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let mut hs = Vec::with_capacity(4 + hs_len);
    hs.push(0x01); // ClientHello
    hs.push(((hs_len >> 16) & 0xff) as u8);
    hs.push(((hs_len >> 8) & 0xff) as u8);
    hs.push((hs_len & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

async fn connect_tcp_protected(
    target: SocketAddr,
    timeout: Duration,
) -> std::io::Result<TcpStream> {
    let sock = if target.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    #[cfg(unix)]
    if !target.ip().is_loopback() {
        use std::os::fd::AsRawFd;
        if !vela_dpi::protect_fd_if_needed(sock.as_raw_fd()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "socket protector rejected TCP probe",
            ));
        }
    }
    #[cfg(windows)]
    if !target.ip().is_loopback() {
        use std::os::windows::io::AsRawSocket;
        if !vela_dpi::protect_win_socket_if_needed(sock.as_raw_socket(), target.is_ipv6()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "Windows socket protector rejected TCP probe",
            ));
        }
    }
    let _ = sock.set_nodelay(true);
    tokio::time::timeout(timeout, sock.connect(target))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TCP probe timed out"))?
}

async fn probe_masque_tls_h2(ip: [u8; 4], port: u16, sni: &str) -> ProbeChannelStatus {
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port);
    let started = Instant::now();
    let mut stream = match connect_tcp_protected(target, Duration::from_millis(2_200)).await {
        Ok(s) => s,
        Err(err) => {
            return ProbeChannelStatus {
                ok: false,
                rtt_ms: 0,
                detail: if err.kind() == std::io::ErrorKind::TimedOut {
                    "timeout".to_owned()
                } else {
                    "tcp_refused".to_owned()
                },
            };
        }
    };

    let hello = build_minimal_tls_client_hello(sni);
    if stream.write_all(&hello).await.is_err() {
        return ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "write_failed".to_owned(),
        };
    }

    let mut hdr = [0u8; 6];
    match tokio::time::timeout(Duration::from_millis(2_400), stream.read(&mut hdr)).await {
        // ContentType::Handshake (0x16), TLS version 0x03**, HandshakeType::ServerHello (0x02)
        Ok(Ok(n)) if n >= 6 && hdr[0] == 0x16 && hdr[1] == 0x03 && hdr[5] == 0x02 => {
            ProbeChannelStatus {
                ok: true,
                rtt_ms: started.elapsed().as_millis().max(1) as u32,
                detail: "H2".to_owned(),
            }
        }
        Ok(Ok(0)) => ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "tls_eof".to_owned(),
        },
        Ok(Ok(_)) => ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "tls_rejected".to_owned(),
        },
        Ok(Err(_)) => ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "tls_reset".to_owned(),
        },
        Err(_) => ProbeChannelStatus {
            ok: false,
            rtt_ms: 0,
            detail: "tls_timeout".to_owned(),
        },
    }
}

async fn probe_masque(sni: String) -> ProbeChannelStatus {
    let sni_clean = if sni.trim().is_empty() {
        usque_cloudflare_api::CONNECT_SNI.to_owned()
    } else {
        sni.trim().to_owned()
    };

    let (h3_a, h3_b, h2_a, h2_b) = tokio::join!(
        probe_masque_quic_h3(MASQUE_H3_ENDPOINTS[0].0, MASQUE_H3_ENDPOINTS[0].1),
        probe_masque_quic_h3(MASQUE_H3_ENDPOINTS[1].0, MASQUE_H3_ENDPOINTS[1].1),
        probe_masque_tls_h2(
            MASQUE_H2_ENDPOINTS[0].0,
            MASQUE_H2_ENDPOINTS[0].1,
            &sni_clean
        ),
        probe_masque_tls_h2(
            MASQUE_H2_ENDPOINTS[1].0,
            MASQUE_H2_ENDPOINTS[1].1,
            &sni_clean
        ),
    );

    // Prefer fastest working H3; if H3 is blocked, fall back to fastest working H2 (TCP).
    let best_h3 = [h3_a, h3_b]
        .into_iter()
        .filter(|r| r.ok)
        .min_by_key(|r| r.rtt_ms);
    if let Some(ok) = best_h3 {
        return ok;
    }

    let h2_list = [h2_a, h2_b];
    if let Some(ok) = h2_list.iter().filter(|r| r.ok).min_by_key(|r| r.rtt_ms) {
        return ok.clone();
    }

    let detail = h2_list
        .into_iter()
        .map(|r| r.detail)
        .find(|d| !d.is_empty())
        .unwrap_or_else(|| "timeout".to_owned());
    ProbeChannelStatus {
        ok: false,
        rtt_ms: 0,
        detail,
    }
}

async fn probe_runet_control() -> bool {
    for &(ip, port) in RUNET_CONTROL_ENDPOINTS {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port);
        if connect_tcp_protected(addr, Duration::from_millis(1_600))
            .await
            .is_ok()
        {
            return true;
        }
    }
    false
}

/// Runs a parallel 1-click channel probe across DPI (YouTube), WARP AWG (UDP), and WARP MASQUE (H3/H2),
/// returning per-channel RTTs and a recommended routing mode for the current ISP.
pub async fn run_network_probe(opts: NetworkProbeOptions) -> NetworkProbeReport {
    crate::init_crypto();
    let started = Instant::now();

    let (dpi, awg, masque) = tokio::join!(
        probe_dpi_youtube(opts.dpi_strategy, opts.is_mobile),
        probe_awg_udp(opts.awg_conf, opts.warp_identity_path),
        probe_masque(opts.masque_sni),
    );

    let runet_ok = if !dpi.ok && !awg.ok && !masque.ok {
        Some(probe_runet_control().await)
    } else {
        None
    };

    let (recommended_mode, recommend_masque_http2, reason_code, reason_ru) = recommend_mode(
        dpi.ok,
        awg.ok,
        masque.ok,
        &masque.detail,
        runet_ok.unwrap_or(false),
    );

    NetworkProbeReport {
        dpi,
        awg,
        masque,
        runet_ok,
        recommended_mode,
        recommend_masque_http2,
        reason_code: reason_code.to_owned(),
        reason_ru: reason_ru.to_owned(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_version_negotiation_validation() {
        assert!(is_valid_quic_version_negotiation(&[0x80, 0, 0, 0, 0, 8, 1]));
        assert!(!is_valid_quic_version_negotiation(&[
            0x40, 0, 0, 0, 0, 8, 1
        ]));
        assert!(!is_valid_quic_version_negotiation(&[
            0x80, 0, 0, 0, 1, 8, 1
        ]));
        assert!(!is_valid_quic_version_negotiation(&[0x80, 0, 0]));
    }

    #[test]
    fn recommendation_matrix_matches_channel_availability() {
        let (mode, h2, code, _) = recommend_mode(true, true, true, "H3", false);
        assert_eq!(mode.as_deref(), Some("hybrid"));
        assert!(!h2);
        assert_eq!(code, "dpi_and_awg");

        let (mode, h2, code, _) = recommend_mode(false, false, true, "H2", false);
        assert_eq!(mode.as_deref(), Some("masque"));
        assert!(h2);
        assert_eq!(code, "masque_h2_only");

        let (mode, _, code, _) = recommend_mode(false, false, false, "timeout", true);
        assert!(mode.is_none());
        assert_eq!(code, "regional_whitelist");
    }

    #[test]
    fn builds_well_formed_tls_client_hello() {
        let hello = build_minimal_tls_client_hello("consumer-masque.cloudflareclient.com");
        assert_eq!(hello[0], 0x16);
        assert_eq!(hello[5], 0x01);
        let rec_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(rec_len + 5, hello.len());
    }
}
