use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use anyhow::{Context, Result, bail};
use vela_awg::{
    AwgEnrolledIdentity, AwgI1Preset, AwgTunnelConfig, decode_b64_key32, parse_client_id_reserved,
};

#[derive(Debug, Clone)]
pub struct ParsedAwgConf {
    pub config: AwgTunnelConfig,
    pub endpoint_raw: Option<String>,
    pub unresolved_endpoint: Option<String>,
    pub dns_servers: Vec<String>,
    pub mtu: Option<u16>,
}

/// Parses a WireGuard / AmneziaWG `.conf` file (including `Jc`, `Jmin`, `Jmax`, `S1`, `S2`,
/// `H1..H4`, `I1..I5`, `PresharedKey`, and Cloudflare `Reserved` / `ClientID`).
pub fn parse_awg_conf_file(path: &Path) -> Result<ParsedAwgConf> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("failed to read AWG config {}", path.display()))?;
    parse_awg_conf_str(&raw)
}

pub fn parse_awg_conf_str(raw: &str) -> Result<ParsedAwgConf> {
    let mut section = String::new();
    let mut private_key: Option<[u8; 32]> = None;
    let mut peer_public_key: Option<[u8; 32]> = None;
    let mut preshared_key: [u8; 32] = [0u8; 32];
    let mut has_psk = false;
    let mut address_v4 = Ipv4Addr::new(172, 16, 0, 2);
    let mut address_v6: Option<Ipv6Addr> = None;
    let mut endpoints: Vec<SocketAddr> = Vec::new();
    let mut endpoint_raw: Option<String> = None;
    let mut unresolved_endpoint: Option<String> = None;
    let mut dns_servers: Vec<String> = Vec::new();
    let mut mtu: Option<u16> = None;
    let mut warp_reserved: [u8; 3] = [0u8; 3];

    let mut jc: u8 = 0;
    let mut jmin: u16 = 0;
    let mut jmax: u16 = 0;
    let mut s1: u16 = 0;
    let mut s2: u16 = 0;
    let mut h1: u32 = 1;
    let mut h2: u32 = 2;
    let mut h3: u32 = 3;
    let mut h4: u32 = 4;
    let mut custom_i_packets: Vec<String> = Vec::new();

    for (line_idx, line) in raw.lines().enumerate() {
        let line_no = line_idx + 1;
        let stripped = line.split('#').next().unwrap_or("").trim();
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with('[') && stripped.ends_with(']') {
            section = stripped[1..stripped.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = stripped.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();

        match (section.as_str(), key.as_str()) {
            ("interface", "privatekey") => {
                private_key = Some(
                    decode_b64_key32(val)
                        .map_err(|e| anyhow::anyhow!("line {line_no}: invalid PrivateKey: {e}"))?,
                );
            }
            ("interface", "address") => {
                for part in val.split(',') {
                    let ip_part = part.trim().split('/').next().unwrap_or("").trim();
                    if let Ok(ip) = ip_part.parse::<IpAddr>() {
                        match ip {
                            IpAddr::V4(v4) => address_v4 = v4,
                            IpAddr::V6(v6) => address_v6 = Some(v6),
                        }
                    }
                }
            }
            ("interface", "dns") => {
                for part in val.split(',') {
                    let s = part.trim();
                    if !s.is_empty() {
                        dns_servers.push(s.to_owned());
                    }
                }
            }
            ("interface", "mtu") => {
                mtu = Some(
                    val.parse::<u16>()
                        .with_context(|| format!("line {line_no}: invalid MTU '{val}'"))?,
                );
            }
            ("interface", "jc") => {
                jc = val
                    .parse::<u8>()
                    .with_context(|| format!("line {line_no}: invalid Jc '{val}'"))?;
            }
            ("interface", "jmin") => {
                jmin = val
                    .parse::<u16>()
                    .with_context(|| format!("line {line_no}: invalid Jmin '{val}'"))?;
            }
            ("interface", "jmax") => {
                jmax = val
                    .parse::<u16>()
                    .with_context(|| format!("line {line_no}: invalid Jmax '{val}'"))?;
            }
            ("interface", "s1") => {
                s1 = val
                    .parse::<u16>()
                    .with_context(|| format!("line {line_no}: invalid S1 '{val}'"))?;
            }
            ("interface", "s2") => {
                s2 = val
                    .parse::<u16>()
                    .with_context(|| format!("line {line_no}: invalid S2 '{val}'"))?;
            }
            ("interface", "h1") => {
                h1 = parse_awg_header_id(val)
                    .with_context(|| format!("line {line_no}: invalid H1 '{val}'"))?;
            }
            ("interface", "h2") => {
                h2 = parse_awg_header_id(val)
                    .with_context(|| format!("line {line_no}: invalid H2 '{val}'"))?;
            }
            ("interface", "h3") => {
                h3 = parse_awg_header_id(val)
                    .with_context(|| format!("line {line_no}: invalid H3 '{val}'"))?;
            }
            ("interface", "h4") => {
                h4 = parse_awg_header_id(val)
                    .with_context(|| format!("line {line_no}: invalid H4 '{val}'"))?;
            }
            ("interface", "i1" | "i2" | "i3" | "i4" | "i5") => {
                if !val.is_empty() {
                    custom_i_packets.push(val.to_owned());
                }
            }
            ("interface" | "peer", "reserved" | "clientid") => {
                let parsed = parse_reserved_value(val).ok_or_else(|| {
                    anyhow::anyhow!("line {line_no}: invalid Reserved/ClientID '{val}'")
                })?;
                warp_reserved = parsed;
            }
            ("peer", "publickey") => {
                peer_public_key = Some(
                    decode_b64_key32(val)
                        .map_err(|e| anyhow::anyhow!("line {line_no}: invalid PublicKey: {e}"))?,
                );
            }
            ("peer", "presharedkey") => {
                let psk = decode_b64_key32(val)
                    .map_err(|e| anyhow::anyhow!("line {line_no}: invalid PresharedKey: {e}"))?;
                preshared_key = psk;
                has_psk = psk.iter().any(|&b| b != 0);
            }
            ("peer", "endpoint") => {
                endpoint_raw = Some(val.to_owned());
                if let Ok(sock) = val.parse::<SocketAddr>() {
                    endpoints.push(sock);
                } else if !val.is_empty() {
                    unresolved_endpoint = Some(val.to_owned());
                }
            }
            _ => {}
        }
    }

    let local_private_key =
        private_key.ok_or_else(|| anyhow::anyhow!("missing [Interface] PrivateKey"))?;
    let peer_public_key =
        peer_public_key.ok_or_else(|| anyhow::anyhow!("missing [Peer] PublicKey"))?;

    let is_cf_hostname = unresolved_endpoint
        .as_deref()
        .is_some_and(|e| e.to_ascii_lowercase().contains("cloudflareclient.com"));

    // Only default to Cloudflare WARP Anycast endpoints when Endpoint was omitted or is a CF WARP hostname.
    // Never silently overwrite a custom VPS hostname endpoint with Cloudflare WARP IPs.
    if endpoints.is_empty() && unresolved_endpoint.is_some() && !is_cf_hostname {
        // Keep `endpoints` empty so the caller can resolve `unresolved_endpoint` via DNS
        // or report a clear error if offline.
    }

    let is_cf_anycast = if !endpoints.is_empty() {
        endpoints.iter().all(|ep| is_cloudflare_warp_ip(ep.ip()))
    } else {
        unresolved_endpoint.is_none() || is_cf_hostname
    };

    let has_custom_awg =
        has_psk || s1 > 0 || s2 > 0 || h1 != 1 || h2 != 2 || h3 != 3 || h4 != 4;
    let is_cloudflare_anycast = is_cf_anycast && !has_custom_awg;

    let final_endpoints = if !endpoints.is_empty() {
        endpoints
    } else if unresolved_endpoint.is_none() || is_cf_hostname {
        AwgTunnelConfig::default_ru_endpoints()
    } else {
        Vec::new()
    };

    let config = AwgTunnelConfig {
        endpoints: final_endpoints,
        local_private_key,
        peer_public_key,
        preshared_key,
        warp_reserved,
        address_v4,
        address_v6,
        network_key: "windows-lan".to_owned(),
        is_cloudflare_anycast,
        s1,
        s2,
        jc,
        jmin,
        jmax,
        h1,
        h2,
        h3,
        h4,
        screen_on: true,
        i1_preset: AwgI1Preset::Auto,
        custom_i_packets,
        disable_i1_decoy: false,
        disable_junk: jc == 0 && jmax == 0,
    };

    Ok(ParsedAwgConf {
        config,
        endpoint_raw,
        unresolved_endpoint,
        dns_servers,
        mtu,
    })
}

/// Resolves a hostname `[Peer] Endpoint = host:port` if the `.conf` did not contain a numeric IP.
pub async fn resolve_awg_endpoints(parsed: &mut ParsedAwgConf) -> Result<()> {
    if !parsed.config.endpoints.is_empty() {
        return Ok(());
    }
    let Some(raw) = parsed.unresolved_endpoint.as_deref() else {
        bail!("AWG config has no valid [Peer] Endpoint");
    };
    let resolved: Vec<SocketAddr> = tokio::net::lookup_host(raw)
        .await
        .with_context(|| format!("failed to resolve AWG [Peer] Endpoint '{raw}'"))?
        .collect();
    if resolved.is_empty() {
        bail!("DNS returned no addresses for AWG [Peer] Endpoint '{raw}'");
    }
    let all_cf = resolved.iter().all(|ep| is_cloudflare_warp_ip(ep.ip()));
    let has_custom_awg = parsed.config.preshared_key.iter().any(|&b| b != 0)
        || parsed.config.s1 > 0
        || parsed.config.s2 > 0
        || parsed.config.h1 != 1
        || parsed.config.h2 != 2
        || parsed.config.h3 != 3
        || parsed.config.h4 != 4;
    parsed.config.is_cloudflare_anycast = all_cf && !has_custom_awg;
    parsed.config.endpoints = resolved;
    Ok(())
}

pub fn build_warp_config_from_identity(
    id: &AwgEnrolledIdentity,
    endpoints: Vec<SocketAddr>,
) -> Result<AwgTunnelConfig> {
    let local_private_key = decode_b64_key32(&id.private_key_b64)
        .map_err(|e| anyhow::anyhow!("invalid enrolled private_key_b64: {e}"))?;
    let peer_public_key = decode_b64_key32(&id.peer_public_key_b64)
        .map_err(|e| anyhow::anyhow!("invalid enrolled peer_public_key_b64: {e}"))?;

    Ok(AwgTunnelConfig {
        endpoints: if endpoints.is_empty() {
            AwgTunnelConfig::default_ru_endpoints()
        } else {
            endpoints
        },
        local_private_key,
        peer_public_key,
        preshared_key: [0u8; 32],
        warp_reserved: id.client_id_reserved,
        address_v4: id.address_v4,
        address_v6: id.address_v6,
        network_key: "windows-lan".to_owned(),
        is_cloudflare_anycast: true,
        s1: 0,
        s2: 0,
        jc: 4,
        jmin: 40,
        jmax: 120,
        h1: 1,
        h2: 2,
        h3: 3,
        h4: 4,
        screen_on: true,
        i1_preset: AwgI1Preset::Auto,
        custom_i_packets: Vec::new(),
        disable_i1_decoy: false,
        disable_junk: false,
    })
}

fn is_cloudflare_warp_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            (a == 162 && b == 159) || (a == 188 && b == 114)
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            seg[0] == 0x2606 && seg[1] == 0x4700
        }
    }
}

fn parse_awg_header_id(val: &str) -> Result<u32> {
    // Support both AWG 1.x single integer (`H1 = 123456`) and AWG 2.0 range (`H1 = 1000-2000`, using lower bound).
    let head = val.split('-').next().unwrap_or(val).trim();
    head.parse::<u32>()
        .with_context(|| format!("expected u32 or range, got '{val}'"))
}

fn parse_reserved_value(val: &str) -> Option<[u8; 3]> {
    let trimmed = val.trim().trim_matches(|c| c == '[' || c == ']');
    let nums: Vec<u8> = trimmed
        .split(',')
        .filter_map(|p| p.trim().parse::<u8>().ok())
        .collect();
    if nums.len() == 3 {
        return Some([nums[0], nums[1], nums[2]]);
    }
    parse_client_id_reserved(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_amneziawg_conf_with_obfuscation_and_reserved() {
        let sample = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
Address = 172.16.0.2/32, 2606:4700:110:8a11::2/128
DNS = 1.1.1.1
MTU = 1280
Jc = 4
Jmin = 40
Jmax = 70
S1 = 0
S2 = 0
H1 = 1
H2 = 2
H3 = 3
H4 = 4
I1 = <b 0xc70000000108>
Reserved = [12, 34, 56]

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
Endpoint = 162.159.193.10:2408
AllowedIPs = 0.0.0.0/0
"#;
        let parsed = parse_awg_conf_str(sample).expect("parse sample");
        assert_eq!(parsed.config.jc, 4);
        assert_eq!(parsed.config.jmin, 40);
        assert_eq!(parsed.config.jmax, 70);
        assert_eq!(parsed.config.warp_reserved, [12, 34, 56]);
        assert_eq!(parsed.config.custom_i_packets.len(), 1);
        assert!(parsed.config.is_cloudflare_anycast);
        assert_eq!(
            parsed.config.endpoints,
            vec!["162.159.193.10:2408".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn preserves_preshared_key_and_custom_hostname_endpoint() {
        let sample = r#"
[Interface]
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
H1 = 1000-2000

[Peer]
PublicKey = bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=
Endpoint = vpn.example.com:51820
"#;
        let parsed = parse_awg_conf_str(sample).expect("parse custom vps conf");
        assert!(!parsed.config.is_cloudflare_anycast);
        assert!(parsed.config.endpoints.is_empty());
        assert_eq!(
            parsed.unresolved_endpoint.as_deref(),
            Some("vpn.example.com:51820")
        );
        assert_eq!(parsed.config.h1, 1000);
        assert_ne!(parsed.config.preshared_key, [0u8; 32]);
    }
}
