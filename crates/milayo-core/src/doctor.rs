use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use vela_dns::{SmartDnsConfig, SmartDnsResolver};

use crate::warpscout::find_warpscout_binary;

const DEFAULT_WINTUN_CANDIDATES: &[&str] = &[
    r"wintun.dll",
    r"data\wintun.dll",
    r"C:\Program Files\AmneziaVPN\wintun.dll",
    r"C:\Program Files\Tailscale\wintun.dll",
    r"C:\Program Files\WireGuard\wintun.dll",
    r"C:\Windows\System32\wintun.dll",
];

/// Locates a signed `wintun.dll` on the host machine (for Stage 3 L3 TUN mode).
pub fn find_wintun_dll() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let beside = dir.join("wintun.dll");
        if beside.is_file() {
            return Some(beside);
        }
    }
    for candidate in DEFAULT_WINTUN_CANDIDATES {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[derive(Debug, Clone, Serialize)]
pub struct DnsProbeResult {
    pub domain: String,
    pub category: &'static str,
    pub ok: bool,
    pub ips: Vec<Ipv4Addr>,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub version: &'static str,
    pub wintun_dll: Option<String>,
    pub warpscout_exe: Option<String>,
    pub masque_config_exists: bool,
    pub autopilot_store_exists: bool,
    pub dns_probes: Vec<DnsProbeResult>,
}

/// Runs a fast live diagnostic of local components and out-of-the-box Smart-DNS resolution.
pub async fn run_doctor(
    masque_config_path: &Path,
    autopilot_store_path: &Path,
    probe_dns: bool,
) -> DoctorReport {
    crate::init_crypto();

    let wintun_dll = find_wintun_dll().map(|p| p.display().to_string());
    let warpscout_exe = find_warpscout_binary(None).map(|p| p.display().to_string());
    let masque_config_exists = masque_config_path.is_file();
    let autopilot_store_exists = autopilot_store_path.is_file();

    let mut dns_probes = Vec::new();
    if probe_dns {
        let resolver = SmartDnsResolver::new(SmartDnsConfig::default());
        let targets = [
            ("youtube.com", "youtube_eu_doh"),
            ("gemini.google.com", "ai_smart_dns"),
            ("chatgpt.com", "ai_smart_dns"),
            ("ya.ru", "standard_doh"),
        ];
        for (domain, category) in targets {
            let started = Instant::now();
            let ips = tokio::time::timeout(
                Duration::from_secs(4),
                resolver.resolve_ipv4_addrs(domain),
            )
            .await
            .unwrap_or_default();
            dns_probes.push(DnsProbeResult {
                domain: domain.to_owned(),
                category,
                ok: !ips.is_empty(),
                ips,
                elapsed_ms: started.elapsed().as_millis(),
            });
        }
    }

    DoctorReport {
        version: env!("CARGO_PKG_VERSION"),
        wintun_dll,
        warpscout_exe,
        masque_config_exists,
        autopilot_store_exists,
        dns_probes,
    }
}
