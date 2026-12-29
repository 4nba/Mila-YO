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

#[cfg(windows)]
fn wintun_signature_ok(path: &Path) -> bool {
    crate::tun_win::verify_authenticode(path)
}

#[cfg(not(windows))]
fn wintun_signature_ok(_path: &Path) -> bool {
    false
}

/// Locates a genuinely Authenticode-signed `wintun.dll` on the host machine (for L3 TUN mode).
/// Unsigned or tampered DLLs are rejected with a warning instead of being loaded into an
/// elevated process.
pub fn find_wintun_dll() -> Option<PathBuf> {
    static VERIFIED: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    if let Some(cached) = VERIFIED.get() {
        return cached.clone();
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("wintun.dll"));
    }
    candidates.extend(DEFAULT_WINTUN_CANDIDATES.iter().map(PathBuf::from));
    for p in candidates {
        if !p.is_file() {
            continue;
        }
        if wintun_signature_ok(&p) {
            let _ = VERIFIED.set(Some(p.clone()));
            return Some(p);
        }
        tracing::warn!(path = %p.display(), "ignoring wintun.dll with invalid or untrusted Authenticode signature");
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
            let ips =
                tokio::time::timeout(Duration::from_secs(4), resolver.resolve_ipv4_addrs(domain))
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
