#![cfg(windows)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use windows_sys::Win32::Networking::WinInet::{
    INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED, InternetSetOptionW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey,
    RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};

const INTERNET_SETTINGS_SUBKEY: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
/// WinInet proxy bypass list (kept well under Microsoft's 2064-character runtime limit).
/// Excludes loopback/RFC1918 LAN addresses AND Russian domestic TLDs (`.ru`, `.su`, `.рф`) plus
/// major Russian banking/government/ecosystem domains so sites using Russian Trusted Root CA
/// (Минцифры) certificates, GOST TLS, or strict WAFs connect directly without proxy overhead.
const DEFAULT_PROXY_OVERRIDE: &str = concat!(
    "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.20.*;172.21.*;172.22.*;",
    "172.23.*;172.24.*;172.25.*;172.26.*;172.27.*;172.28.*;172.29.*;172.30.*;172.31.*;",
    "192.168.*;*.local;",
    "*.ru;*.su;*.xn--p1ai;",
    "*.vk.com;*.vk.me;*.userapi.com;*.vk-cdn.net;*.vkuseraudio.net;*.vkuservideo.net;",
    "*.yandex.net;*.yastatic.net;*.yandex.com;",
    "*.sberbank.com;*.sber.com;*.moex.com;*.tinkoff.com;",
    "*.ozon.com;*.ozonusercontent.com;*.bitrix.info;*.wbstatic.net;*.2gis.com;*.kaspersky.com;*.drweb.com;*.mycdn.me;",
    "<local>"
);

const LEGACY_PROXY_OVERRIDE_PREFIX: &str =
    "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;";

fn is_milayo_proxy_override(val: &str) -> bool {
    val == DEFAULT_PROXY_OVERRIDE
        || (val.starts_with(LEGACY_PROXY_OVERRIDE_PREFIX) && val.ends_with("<local>"))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

struct RegKeyGuard(HKEY);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }
}

fn open_internet_settings(access: u32) -> Result<RegKeyGuard> {
    let subkey = to_wide_null(INTERNET_SETTINGS_SUBKEY);
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut hkey) };
    if rc != 0 {
        bail!("RegOpenKeyExW(Internet Settings) failed with Win32 error {rc}");
    }
    Ok(RegKeyGuard(hkey))
}

fn read_dword(hkey: HKEY, name: &str) -> Option<u32> {
    let wname = to_wide_null(name);
    let mut ty: REG_VALUE_TYPE = 0;
    let mut val: u32 = 0;
    let mut len: u32 = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null(),
            &mut ty,
            (&raw mut val).cast(),
            &mut len,
        )
    };
    if rc == 0 && ty == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

fn read_sz(hkey: HKEY, name: &str) -> Option<String> {
    let wname = to_wide_null(name);
    let mut ty: REG_VALUE_TYPE = 0;
    let mut len: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null(),
            &mut ty,
            std::ptr::null_mut(),
            &mut len,
        )
    };
    if rc != 0 || ty != REG_SZ || len == 0 {
        return None;
    }
    let mut buf = vec![0u16; (len as usize).div_ceil(2)];
    let mut actual_len = (buf.len() * 2) as u32;
    let rc2 = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null(),
            &mut ty,
            buf.as_mut_ptr().cast(),
            &mut actual_len,
        )
    };
    if rc2 != 0 {
        return None;
    }
    let slice_len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..slice_len]))
}

fn write_dword(hkey: HKEY, name: &str, value: u32) -> Result<()> {
    let wname = to_wide_null(name);
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            wname.as_ptr(),
            0,
            REG_DWORD,
            (&raw const value).cast(),
            std::mem::size_of::<u32>() as u32,
        )
    };
    if rc != 0 {
        bail!("RegSetValueExW({name}) failed with Win32 error {rc}");
    }
    Ok(())
}

fn write_sz(hkey: HKEY, name: &str, value: &str) -> Result<()> {
    let wname = to_wide_null(name);
    let wval = to_wide_null(value);
    let byte_len = (wval.len() * 2) as u32;
    let rc = unsafe {
        RegSetValueExW(
            hkey,
            wname.as_ptr(),
            0,
            REG_SZ,
            wval.as_ptr().cast(),
            byte_len,
        )
    };
    if rc != 0 {
        bail!("RegSetValueExW({name}) failed with Win32 error {rc}");
    }
    Ok(())
}

fn delete_value(hkey: HKEY, name: &str) {
    let wname = to_wide_null(name);
    unsafe {
        let _ = RegDeleteValueW(hkey, wname.as_ptr());
    }
}

fn notify_wininet() {
    unsafe {
        let _ = InternetSetOptionW(
            std::ptr::null(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null(),
            0,
        );
        let _ = InternetSetOptionW(
            std::ptr::null(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null(),
            0,
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ProxySnapshot {
    proxy_enable: Option<u32>,
    proxy_server: Option<String>,
    proxy_override: Option<String>,
}

fn normalize_stale_self_snapshot(mut snap: ProxySnapshot, active_server: &str) -> ProxySnapshot {
    let is_same_server = snap
        .proxy_server
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case(active_server));
    let is_owned_loopback = snap.proxy_server.as_deref().is_some_and(|s| {
        let low = s.to_ascii_lowercase();
        low.starts_with("127.0.0.1:") || low.starts_with("socks=127.0.0.1:")
    }) && snap
        .proxy_override
        .as_deref()
        .is_some_and(is_milayo_proxy_override);

    if is_same_server || is_owned_loopback {
        snap.proxy_enable = Some(0);
        snap.proxy_server = None;
        snap.proxy_override = None;
    }
    snap
}

fn local_proxy_listener_is_alive(server: &str) -> bool {
    let Some((host, port)) = server.trim().rsplit_once(':') else {
        return false;
    };
    if !matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]"
    ) {
        return false;
    }
    let Ok(port) = port.trim().parse::<u16>() else {
        return false;
    };
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200)).is_ok()
}

fn apply_snapshot_to_registry(snap: &ProxySnapshot) -> Result<()> {
    let key = open_internet_settings(KEY_WRITE)?;
    match snap.proxy_enable {
        Some(v) => write_dword(key.0, "ProxyEnable", v)?,
        None => write_dword(key.0, "ProxyEnable", 0)?,
    }
    match snap.proxy_server.as_deref() {
        Some(s) => write_sz(key.0, "ProxyServer", s)?,
        None => delete_value(key.0, "ProxyServer"),
    }
    match snap.proxy_override.as_deref() {
        Some(s) => write_sz(key.0, "ProxyOverride", s)?,
        None => delete_value(key.0, "ProxyOverride"),
    }
    drop(key);
    notify_wininet();
    Ok(())
}

/// Manages Windows per-user system HTTP/HTTPS proxy settings (`HKCU\...\Internet Settings`)
/// pointing at Mila YO's mixed local proxy without requiring Administrator rights,
/// and restores the original settings when stopped/dropped.
pub struct WindowsSystemProxy {
    active_server: String,
    previous: ProxySnapshot,
    backup_path: Option<PathBuf>,
    restored: bool,
}

impl WindowsSystemProxy {
    pub fn enable_local_proxy(host: &str, port: u16, backup_path: Option<PathBuf>) -> Result<Self> {
        let connect_host = match host.trim() {
            "" | "0.0.0.0" | "::" => "127.0.0.1",
            other => other,
        };
        // Standard `host:port` (HTTP/HTTPS CONNECT) works natively in Chrome, Yandex Browser, Edge,
        // Electron, and WinHTTP while sending full hostnames so Mila YO Smart-DNS intercepts them.
        let proxy_server = format!("{connect_host}:{port}");
        let key = open_internet_settings(KEY_READ | KEY_WRITE)?;

        // If a backup exists from an earlier crash, reuse that original snapshot instead of
        // capturing our own stale loopback proxy from the registry.
        let previous = backup_path
            .as_deref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|raw| serde_json::from_str::<ProxySnapshot>(&raw).ok())
            .unwrap_or_else(|| {
                let raw_prev = ProxySnapshot {
                    proxy_enable: read_dword(key.0, "ProxyEnable"),
                    proxy_server: read_sz(key.0, "ProxyServer"),
                    proxy_override: read_sz(key.0, "ProxyOverride"),
                };
                normalize_stale_self_snapshot(raw_prev, &proxy_server)
            });

        if let Some(path) = backup_path.as_deref() {
            if let Some(parent) = path.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(json) = serde_json::to_string(&previous) {
                let _ = std::fs::write(path, json);
            }
        }

        write_sz(key.0, "ProxyServer", &proxy_server)?;
        write_sz(key.0, "ProxyOverride", DEFAULT_PROXY_OVERRIDE)?;
        write_dword(key.0, "ProxyEnable", 1)?;
        drop(key);
        notify_wininet();

        info!(%proxy_server, "Enabled Windows system HTTP/HTTPS proxy (no UAC required)");
        Ok(Self {
            active_server: proxy_server,
            previous,
            backup_path,
            restored: false,
        })
    }

    /// Recovers Windows proxy settings if a previous session terminated abnormally
    /// and left a backup snapshot behind. Skips recovery when the registry currently points to a
    /// live local proxy listener (another Mila YO instance is probably still running).
    pub fn recover_from_backup(backup_path: &Path) -> bool {
        let Ok(raw) = std::fs::read_to_string(backup_path) else {
            return false;
        };
        if let Ok(key) = open_internet_settings(KEY_READ) {
            let enable = read_dword(key.0, "ProxyEnable").unwrap_or(0);
            if enable == 1
                && let Some(server) = read_sz(key.0, "ProxyServer")
                && local_proxy_listener_is_alive(&server)
            {
                info!(%server, "system proxy points to a live local listener; keeping backup for the owning instance");
                return false;
            }
        }
        let snap = serde_json::from_str::<ProxySnapshot>(&raw).unwrap_or(ProxySnapshot {
            proxy_enable: Some(0),
            proxy_server: None,
            proxy_override: None,
        });
        match apply_snapshot_to_registry(&snap) {
            Ok(()) => {
                let _ = std::fs::remove_file(backup_path);
                info!(path = %backup_path.display(), "Recovered Windows system proxy settings from crash backup");
                true
            }
            Err(err) => {
                warn!(%err, "Failed to recover Windows system proxy from backup");
                false
            }
        }
    }

    pub fn active_server(&self) -> &str {
        &self.active_server
    }

    pub fn restore(&mut self) {
        if self.restored {
            return;
        }
        self.restored = true;
        match apply_snapshot_to_registry(&self.previous) {
            Ok(()) => {
                if let Some(path) = self.backup_path.as_deref() {
                    let _ = std::fs::remove_file(path);
                }
                info!("Restored previous Windows system proxy settings");
            }
            Err(err) => {
                warn!(%err, "Failed to restore previous Windows system proxy settings");
            }
        }
    }
}

impl Drop for WindowsSystemProxy {
    fn drop(&mut self) {
        self.restore();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_live_loopback_proxy_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(local_proxy_listener_is_alive(&format!("127.0.0.1:{port}")));
        assert!(!local_proxy_listener_is_alive("10.0.0.2:3128"));
        assert!(!local_proxy_listener_is_alive("not-a-server"));
        drop(listener);
        assert!(!local_proxy_listener_is_alive(&format!("127.0.0.1:{port}")));
    }

    #[test]
    fn normalizes_stale_self_proxy_snapshot_to_disabled() {
        for sample in ["127.0.0.1:10808", "socks=127.0.0.1:10808"] {
            let stale = ProxySnapshot {
                proxy_enable: Some(1),
                proxy_server: Some(sample.to_owned()),
                proxy_override: Some(DEFAULT_PROXY_OVERRIDE.to_owned()),
            };
            let cleaned = normalize_stale_self_snapshot(stale, "127.0.0.1:10808");
            assert_eq!(cleaned.proxy_enable, Some(0));
            assert_eq!(cleaned.proxy_server, None);
            assert_eq!(cleaned.proxy_override, None);
        }

        let foreign = ProxySnapshot {
            proxy_enable: Some(1),
            proxy_server: Some("10.0.0.2:3128".to_owned()),
            proxy_override: Some("<local>".to_owned()),
        };
        let kept = normalize_stale_self_snapshot(foreign.clone(), "127.0.0.1:10808");
        assert_eq!(kept, foreign);
    }

    #[test]
    fn proxy_override_bypasses_ru_domains_and_stays_under_wininet_limit() {
        assert!(
            DEFAULT_PROXY_OVERRIDE.len() < 1024,
            "ProxyOverride must stay far below Windows 2064-char limit, got {}",
            DEFAULT_PROXY_OVERRIDE.len()
        );
        assert!(DEFAULT_PROXY_OVERRIDE.contains("*.ru;"));
        assert!(DEFAULT_PROXY_OVERRIDE.contains("*.xn--p1ai;"));
        assert!(DEFAULT_PROXY_OVERRIDE.ends_with("<local>"));
        assert!(is_milayo_proxy_override(DEFAULT_PROXY_OVERRIDE));
        assert!(is_milayo_proxy_override(
            "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;192.168.*;*.local;<local>"
        ));
    }
}
