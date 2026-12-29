use std::net::SocketAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use vela_dpi::DpiProfilePreset;

use crate::masque::MasqueServerConfig;
use crate::tg_proxy::TgProxyConfig;
#[cfg(windows)]
use crate::tun_win::TunWinConfig;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MilaConfig {
    /// Bind host for the local SOCKS5 DPI proxy (`127.0.0.1` or `0.0.0.0` for LAN sharing).
    pub socks_bind_host: String,
    /// Preferred TCP port for the local SOCKS5 DPI proxy.
    pub socks_port: u16,
    /// Optional local UDP Smart-DNS listen address (e.g. `127.0.0.1:1053` or `0.0.0.0:53`).
    pub dns_bind_addr: Option<SocketAddr>,
    /// Optional local HTTP JSON control API address (e.g. `127.0.0.1:17890`).
    pub api_bind_addr: Option<SocketAddr>,
    /// Optional embedded Telegram MTProto WebSocket proxy (`tg-ws-proxy-rs`).
    pub tg_proxy: Option<TgProxyConfig>,
    /// Optional embedded Cloudflare WARP MASQUE (HTTP/3 or HTTP/2) SOCKS5 proxy (`usque-rs`).
    pub masque: Option<MasqueServerConfig>,
    /// Optional Windows system-wide L3 Wintun hybrid router (requires Administrator rights).
    #[cfg(windows)]
    pub tun: Option<TunWinConfig>,
    /// Automatically set Windows per-user system SOCKS5 proxy (HKCU Internet Settings, no UAC required)
    /// pointing to WARP MASQUE (when active) or DPI SOCKS5, and restore on stop.
    #[cfg(windows)]
    pub system_proxy: bool,
    /// DPI preset name: `auto`, `home`, `mobile`, `aggressive16k`.
    pub dpi_preset: String,
    /// Optional custom ByeDPI/Flowseal DSL strategy (disables autopilot auto-overwrite).
    pub custom_dsl: Option<String>,
    /// Enable deterministic Autopilot screening and runtime genome learner.
    pub autopilot_enabled: bool,
    /// Force fresh canary rescan on startup instead of using cached ISP triplet.
    pub force_rescan: bool,
    /// Network profile key used for ISP/ASN triplet caching.
    pub network_key: String,
    /// Optional ISP/ASN tag for triplet caching (e.g. `AS12389`).
    pub isp_asn: String,
    /// Path to persistent Autopilot triplet store file.
    pub store_path: PathBuf,
    /// Enable Smart-DNS AI Geo-IP unlock (`d.webshiftvpn.ru` / backup).
    pub ai_smart_dns: bool,
    /// Enable Smart-DNS Game unlock.
    pub game_smart_dns: bool,
    /// Enable European no-ECS DoH pool for YouTube GGC localization.
    pub youtube_eu_doh: bool,
    /// Optional path to `warpscout.exe`.
    pub warpscout_bin: Option<PathBuf>,
}

impl Default for MilaConfig {
    fn default() -> Self {
        Self {
            socks_bind_host: "127.0.0.1".to_owned(),
            socks_port: 10808,
            dns_bind_addr: Some("127.0.0.1:1053".parse().expect("valid default dns addr")),
            api_bind_addr: Some("127.0.0.1:17890".parse().expect("valid default api addr")),
            tg_proxy: Some(TgProxyConfig::default()),
            masque: None,
            #[cfg(windows)]
            tun: None,
            #[cfg(windows)]
            system_proxy: false,
            dpi_preset: "home".to_owned(),
            custom_dsl: None,
            autopilot_enabled: true,
            force_rescan: false,
            network_key: "windows-lan".to_owned(),
            isp_asn: "auto".to_owned(),
            store_path: PathBuf::from("data/autopilot-triplets.tsv"),
            ai_smart_dns: true,
            game_smart_dns: true,
            youtube_eu_doh: true,
            warpscout_bin: None,
        }
    }
}

impl MilaConfig {
    pub fn resolve_preset(&self) -> DpiProfilePreset {
        parse_dpi_preset(&self.dpi_preset)
    }

    pub fn is_mobile_profile(&self) -> bool {
        matches!(self.resolve_preset(), DpiProfilePreset::MobileLte)
    }
}

pub fn parse_dpi_preset(name: &str) -> DpiProfilePreset {
    match name.trim().to_ascii_lowercase().as_str() {
        "mobile" | "mobile_lte" | "lte" | "1" => DpiProfilePreset::MobileLte,
        "home" | "home_isp" | "isp" | "2" => DpiProfilePreset::HomeIsp,
        "aggressive" | "aggressive16k" | "aggressive_16kb" | "16k" | "3" => {
            DpiProfilePreset::Aggressive16KbBypass
        }
        _ => DpiProfilePreset::AutoBalanced,
    }
}
