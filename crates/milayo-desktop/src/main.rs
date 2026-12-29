#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::VecDeque;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use milayo_core::awg_conf::{
    build_warp_config_from_identity, parse_awg_conf_file, parse_awg_conf_str, resolve_awg_endpoints,
};
use milayo_core::config::{MilaConfig, ProxyAuth};
use milayo_core::doctor::{DoctorReport, find_wintun_dll, run_doctor as core_run_doctor};
use milayo_core::masque::MasqueServerConfig;
use milayo_core::network_probe::{NetworkProbeOptions, NetworkProbeReport, run_network_probe};
use milayo_core::tg_proxy::TgProxyConfig;
#[cfg(windows)]
use milayo_core::tun_win::{TunMode, TunWinConfig, detect_conflicting_tun_adapters};
use milayo_core::warpscout::find_warpscout_binary;
use milayo_core::{MilaEngine, MilaRuntimeEndpoints, describe_presets};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tauri::menu::{MenuBuilder, MenuItemBuilder};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent};
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber, info, warn};
use tracing_subscriber::layer::{Context as LayerContext, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

const MAX_LOG_ENTRIES: usize = 300;
const MAX_LOG_FILE_BYTES: u64 = 1_048_576;

#[derive(Debug, Clone, Serialize)]
struct LogEntry {
    ts: String,
    level: String,
    message: String,
}

#[derive(Clone, Default)]
struct LogRing {
    entries: Arc<Mutex<VecDeque<LogEntry>>>,
    log_path: Arc<Mutex<Option<PathBuf>>>,
}

impl LogRing {
    fn attach_file(&self, path: PathBuf) {
        if let Ok(meta) = std::fs::metadata(&path)
            && meta.len() > MAX_LOG_FILE_BYTES
        {
            let _ = std::fs::write(&path, "");
        }
        if let Ok(raw) = std::fs::read_to_string(&path) {
            let lines: Vec<&str> = raw.lines().collect();
            let start = lines.len().saturating_sub(150);
            let mut g = self.entries.lock();
            for line in &lines[start..] {
                if let Some((ts, rest)) = line.split_once(" [")
                    && let Some((level, msg)) = rest.split_once("] ")
                {
                    if g.len() >= MAX_LOG_ENTRIES {
                        g.pop_front();
                    }
                    g.push_back(LogEntry {
                        ts: ts.to_owned(),
                        level: level.to_owned(),
                        message: msg.to_owned(),
                    });
                }
            }
        }
        *self.log_path.lock() = Some(path);
    }

    fn push(&self, level: String, message: String) {
        let message = sanitize_log_message(&message);
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let ts = format_log_timestamp(secs);
        {
            let mut g = self.entries.lock();
            if g.len() >= MAX_LOG_ENTRIES {
                g.pop_front();
            }
            g.push_back(LogEntry {
                ts: ts.clone(),
                level: level.clone(),
                message: message.clone(),
            });
        }
        if let Some(path) = self.log_path.lock().clone()
            && let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
        {
            let _ = writeln!(f, "{ts} [{level}] {message}");
        }
    }

    fn snapshot(&self) -> Vec<LogEntry> {
        self.entries.lock().iter().cloned().collect()
    }

    fn clear(&self) {
        self.entries.lock().clear();
        if let Some(path) = self.log_path.lock().clone() {
            let _ = std::fs::write(path, "");
        }
    }
}

/// Redacts MTProto secrets (`secret=...` query params and `Secret: <hex>` banner lines) so
/// diagnostic logs (`milayo.log` and the UI log viewer) can be shared safely.
fn sanitize_log_message(raw: &str) -> String {
    let mut out = milayo_core::tg_proxy::redact_tg_link(raw);
    if let Some(idx) = out.find("Secret:") {
        let after_label = idx + "Secret:".len();
        let ws_len = out[after_label..]
            .chars()
            .take_while(|c| c.is_whitespace())
            .map(char::len_utf8)
            .sum::<usize>();
        let val_start = after_label + ws_len;
        let val_len = out[val_start..]
            .chars()
            .take_while(|c| !c.is_whitespace())
            .map(char::len_utf8)
            .sum::<usize>();
        if val_len >= 16 {
            out.replace_range(val_start..val_start + val_len, "***redacted***");
        }
    }
    out
}

/// Formats Unix seconds as `YYYY-MM-DD HH:MM:SS` (UTC) without extra dependencies.
fn format_log_timestamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem / 60) % 60, rem % 60);
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{d:02} {h:02}:{m:02}:{s:02}")
}

struct MessageVisitor {
    parts: Vec<String>,
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.parts
                .insert(0, format!("{value:?}").trim_matches('"').to_owned());
        } else {
            self.parts.push(format!("{}={value:?}", field.name()));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.parts.insert(0, value.to_owned());
        } else {
            self.parts.push(format!("{}={value}", field.name()));
        }
    }
}

struct RingLogLayer {
    ring: LogRing,
}

impl<S: Subscriber> Layer<S> for RingLogLayer {
    fn on_event(&self, event: &Event<'_>, _ctx: LayerContext<'_, S>) {
        let mut visitor = MessageVisitor { parts: Vec::new() };
        event.record(&mut visitor);
        let msg = visitor.parts.join(" ");
        if !msg.is_empty() {
            self.ring
                .push(event.metadata().level().as_str().to_owned(), msg);
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SavedStrategy {
    id: String,
    name: String,
    dsl: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
struct DesktopSettings {
    theme: String,
    transport_scope: String,
    routing_mode: String,
    dpi_preset: String,
    autopilot_enabled: bool,
    custom_dsl: String,
    socks_port: u16,
    lan_share: bool,
    dns_enabled: bool,
    dns_port: u16,
    ai_smart_dns: bool,
    game_smart_dns: bool,
    youtube_eu_doh: bool,
    tg_enabled: bool,
    tg_port: u16,
    tg_secret: String,
    tg_default_domains: bool,
    masque_port: u16,
    masque_http2: bool,
    masque_sni: String,
    awg_conf_path: String,
    warp_split_domains: String,
    bypass_domains: String,
    system_proxy: bool,
    minimize_to_tray: bool,
    /// Username for the LAN-shared mixed proxy (HTTP Basic / SOCKS5 RFC 1929).
    lan_user: String,
    /// Password for the LAN-shared mixed proxy; required when `lan_share` is enabled.
    lan_pass: String,
    /// Launch Mila YO minimized to tray when signing in to Windows.
    autostart: bool,
    /// Automatically start the connection after the app launches / signs in.
    auto_connect: bool,
    /// Enable the global connection toggle hotkey (Ctrl+Alt+M).
    hotkey_enabled: bool,
    /// Smart-DNS upstream DoH provider (`auto`, `adguard`, `yandex`, ..., `custom`).
    dns_provider: String,
    /// Custom DoH URL for `dns_provider = "custom"`.
    custom_doh_url: String,
    /// AI Smart-DNS DoT SNI front.
    ai_dot_sni: String,
    /// Fallback plain-UDP resolver IP for Smart-DNS.
    dns_fallback_ip: String,
    /// Suppress AAAA/HTTPS(65) answers and sinkhole IPv6 inside TUN.
    suppress_aaaa: bool,
    /// User-authored strategies pinned in the Strategy Studio.
    saved_strategies: Vec<SavedStrategy>,
}

impl Default for DesktopSettings {
    fn default() -> Self {
        Self {
            theme: "daylight".to_owned(),
            transport_scope: "local".to_owned(),
            routing_mode: "hybrid".to_owned(),
            dpi_preset: "home".to_owned(),
            autopilot_enabled: true,
            custom_dsl: String::new(),
            socks_port: 10808,
            lan_share: false,
            dns_enabled: true,
            dns_port: 1053,
            ai_smart_dns: true,
            game_smart_dns: true,
            youtube_eu_doh: true,
            tg_enabled: true,
            tg_port: 1443,
            tg_secret: String::new(),
            tg_default_domains: true,
            masque_port: 10809,
            masque_http2: false,
            masque_sni: "consumer-masque.cloudflareclient.com".to_owned(),
            awg_conf_path: String::new(),
            warp_split_domains: String::new(),
            bypass_domains: String::new(),
            system_proxy: true,
            minimize_to_tray: true,
            lan_user: "milayo".to_owned(),
            lan_pass: String::new(),
            autostart: false,
            auto_connect: false,
            hotkey_enabled: true,
            dns_provider: "auto".to_owned(),
            custom_doh_url: String::new(),
            ai_dot_sni: "auto".to_owned(),
            dns_fallback_ip: "1.1.1.1".to_owned(),
            suppress_aaaa: true,
            saved_strategies: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct AppRuntimeState {
    phase: String,
    error: Option<String>,
    is_admin: bool,
    wintun_path: Option<String>,
    warpscout_path: Option<String>,
    socks_addr: Option<String>,
    dns_addr: Option<String>,
    tg_link: Option<String>,
    tg_listen: Option<String>,
    masque_addr: Option<String>,
    tun_summary: Option<String>,
    system_proxy_addr: Option<String>,
    api_addr: Option<String>,
    conflicting_tuns: Vec<String>,
    log_file_path: String,
    api_token_path: String,
    status: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize)]
struct PresetItem {
    key: String,
    code_name: String,
    dsl: String,
}

#[derive(Debug, Clone, Serialize)]
struct AwgProbeResult {
    ok: bool,
    endpoint: Option<String>,
    rtt_ms: Option<u32>,
    error: Option<String>,
}

struct ManagedRuntime {
    phase: String,
    error: Option<String>,
    engine: Option<Arc<MilaEngine>>,
    endpoints: Option<MilaRuntimeEndpoints>,
}

struct DesktopState {
    data_dir: PathBuf,
    settings: Mutex<DesktopSettings>,
    runtime: Mutex<ManagedRuntime>,
    logs: LogRing,
    quitting: std::sync::atomic::AtomicBool,
    api_token: String,
}

impl DesktopState {
    fn settings_path(&self) -> PathBuf {
        self.data_dir.join("desktop-settings.json")
    }

    fn store_path(&self) -> PathBuf {
        self.data_dir.join("autopilot-triplets.tsv")
    }

    fn masque_config_path(&self) -> PathBuf {
        self.data_dir.join("masque-config.json")
    }

    fn snapshot_state(&self) -> AppRuntimeState {
        let rt = self.runtime.lock();
        let status = rt
            .engine
            .as_ref()
            .and_then(|eng| serde_json::from_str::<serde_json::Value>(&eng.status_json()).ok());
        let (
            socks_addr,
            dns_addr,
            tg_link,
            tg_listen,
            masque_addr,
            tun_summary,
            system_proxy_addr,
            api_addr,
        ) = match rt.endpoints.as_ref() {
            Some(ep) => (
                Some(ep.socks_addr.clone()),
                ep.dns_addr.map(|a| a.to_string()),
                ep.tg_info.as_ref().map(|t| t.tg_link.clone()),
                ep.tg_info.as_ref().map(|t| t.listen_addr.to_string()),
                ep.masque_addr.map(|a| a.to_string()),
                ep.tun_summary.clone(),
                ep.system_proxy_addr.clone(),
                ep.api_addr.map(|a| a.to_string()),
            ),
            None => (None, None, None, None, None, None, None, None),
        };
        #[cfg(windows)]
        let conflicting_tuns = detect_conflicting_tun_adapters();
        #[cfg(not(windows))]
        let conflicting_tuns: Vec<String> = Vec::new();
        let log_file_path = self.data_dir.join("milayo.log").display().to_string();
        AppRuntimeState {
            phase: rt.phase.clone(),
            error: rt.error.clone(),
            is_admin: is_process_elevated(),
            wintun_path: find_wintun_dll().map(|p| p.display().to_string()),
            warpscout_path: find_warpscout_binary(None).map(|p| p.display().to_string()),
            socks_addr,
            dns_addr,
            tg_link,
            tg_listen,
            masque_addr,
            tun_summary,
            system_proxy_addr,
            api_addr,
            conflicting_tuns,
            log_file_path,
            api_token_path: self.data_dir.join("api-token.txt").display().to_string(),
            status,
        }
    }
}

const LEGACY_DATA_FILES: &[&str] = &[
    "desktop-settings.json",
    "autopilot-triplets.tsv",
    "masque-config.json",
    "custom-awg.conf",
    "warp-identity.json",
    "api-token.txt",
];

fn resolve_data_dir() -> PathBuf {
    let legacy = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|d| d.join("data")));
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let candidate = PathBuf::from(local).join("MilaYO");
        if std::fs::create_dir_all(&candidate).is_ok() {
            if let Some(legacy) = legacy.as_deref()
                && legacy.is_dir()
            {
                for name in LEGACY_DATA_FILES {
                    let src = legacy.join(name);
                    let dst = candidate.join(name);
                    if src.is_file() && !dst.exists() {
                        let _ = std::fs::copy(&src, &dst);
                    }
                }
            }
            return candidate;
        }
    }
    if let Some(dir) = legacy
        && std::fs::create_dir_all(&dir).is_ok()
    {
        return dir;
    }
    let fallback = std::env::temp_dir().join("MilaYO");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
}

fn load_or_create_api_token(path: &Path) -> String {
    if let Ok(raw) = std::fs::read_to_string(path) {
        let trimmed = raw.trim().to_owned();
        if trimmed.len() >= 16 {
            return trimmed;
        }
    }
    let mut bytes = [0u8; 32];
    let _ = getrandom::getrandom(&mut bytes);
    let token: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Err(err) = std::fs::write(path, &token) {
        warn!(%err, path = %path.display(), "failed to persist control API token");
    }
    token
}

#[cfg(windows)]
fn set_autostart(enabled: bool) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegDeleteValueW,
        RegOpenKeyExW, RegSetValueExW,
    };

    fn wide(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
    let mut hkey: HKEY = std::ptr::null_mut();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        )
    };
    if rc != 0 {
        return Err(format!("RegOpenKeyExW(Run) failed: {rc}"));
    }
    let name = wide("MilaYO");
    let result = if enabled {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let cmd = format!("\"{}\" --minimized", exe.display());
        let value = wide(&cmd);
        let rc = unsafe {
            RegSetValueExW(
                hkey,
                name.as_ptr(),
                0,
                REG_SZ,
                value.as_ptr().cast(),
                (value.len() * 2) as u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("RegSetValueExW(MilaYO) failed: {rc}"))
        }
    } else {
        let _ = unsafe { RegDeleteValueW(hkey, name.as_ptr()) };
        Ok(())
    };
    unsafe { RegCloseKey(hkey) };
    result
}

#[cfg(not(windows))]
fn set_autostart(_enabled: bool) -> Result<(), String> {
    Ok(())
}

fn load_settings_from(path: &Path) -> DesktopSettings {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<DesktopSettings>(&raw).ok())
        .unwrap_or_default()
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn build_mila_config(
    settings: &DesktopSettings,
    state: &DesktopState,
) -> Result<MilaConfig, String> {
    let local_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let lan_share = settings.lan_share && settings.transport_scope == "local";
    let bind_host = if lan_share {
        "0.0.0.0".to_owned()
    } else {
        "127.0.0.1".to_owned()
    };
    let socks_auth = if lan_share {
        let pass = settings.lan_pass.trim().to_owned();
        if pass.is_empty() {
            return Err(
                "Для раздачи прокси в локальную сеть задайте логин и пароль в разделе «Сеть и туннели»."
                    .to_owned(),
            );
        }
        let username = if settings.lan_user.trim().is_empty() {
            "milayo".to_owned()
        } else {
            settings.lan_user.trim().to_owned()
        };
        Some(ProxyAuth {
            username,
            password: pass,
        })
    } else {
        None
    };

    let dns_bind_addr = if settings.dns_enabled {
        Some(SocketAddr::new(local_ip, settings.dns_port))
    } else {
        None
    };

    let tg_proxy = if settings.tg_enabled {
        Some(TgProxyConfig {
            bind_addr: SocketAddr::new(local_ip, settings.tg_port),
            secret: if settings.tg_secret.trim().is_empty() {
                None
            } else {
                Some(settings.tg_secret.trim().to_owned())
            },
            socks_port: None,
            default_domains: settings.tg_default_domains,
            extra_args: None,
        })
    } else {
        None
    };

    let want_masque = settings.routing_mode == "masque";
    let masque = if want_masque {
        Some(MasqueServerConfig {
            bind_addr: SocketAddr::new(local_ip, settings.masque_port),
            config_path: state.masque_config_path(),
            auto_register: true,
            use_http2: settings.masque_http2,
            auto_fallback: !settings.masque_http2,
            sni_address: if settings.masque_sni.trim().is_empty() {
                "consumer-masque.cloudflareclient.com".to_owned()
            } else {
                settings.masque_sni.trim().to_owned()
            },
            ..MasqueServerConfig::default()
        })
    } else {
        None
    };

    #[cfg(windows)]
    let tun = if settings.transport_scope == "tun" {
        // `"masque"` is dispatched to `MasqueTunRuntime` by the engine (masque: Some + tun: Some);
        // the WinTun DPI-mode value here is only a placeholder and is never used in that branch.
        let mode = match settings.routing_mode.as_str() {
            "dpi" | "masque" => TunMode::Dpi,
            "warp" => TunMode::Warp,
            _ => TunMode::Hybrid,
        };
        let awg_conf = if settings.awg_conf_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(settings.awg_conf_path.trim()))
        };
        Some(TunWinConfig {
            mode,
            awg_conf,
            custom_warp_split_domains: split_csv(&settings.warp_split_domains),
            custom_bypass_domains: split_csv(&settings.bypass_domains),
            ..TunWinConfig::default()
        })
    } else {
        None
    };

    let custom_dsl = if settings.custom_dsl.trim().is_empty() {
        None
    } else {
        Some(settings.custom_dsl.trim().to_owned())
    };

    let dns_provider = settings.dns_provider.trim().to_ascii_lowercase();
    if dns_provider == "custom"
        && !settings
            .custom_doh_url
            .trim()
            .to_ascii_lowercase()
            .starts_with("https://")
    {
        return Err(
            "Для DNS-провайдера «custom» укажите HTTPS-URL DoH (например, https://dns.example/dns-query)."
                .to_owned(),
        );
    }

    Ok(MilaConfig {
        socks_bind_host: bind_host,
        socks_port: settings.socks_port,
        socks_auth,
        dns_bind_addr,
        api_bind_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 17890)),
        api_token: Some(state.api_token.clone()),
        tg_proxy,
        masque,
        #[cfg(windows)]
        tun,
        #[cfg(windows)]
        system_proxy: settings.system_proxy && settings.transport_scope != "tun",
        dpi_preset: settings.dpi_preset.clone(),
        custom_dsl,
        autopilot_enabled: settings.autopilot_enabled,
        force_rescan: false,
        network_key: "auto".to_owned(),
        isp_asn: "auto".to_owned(),
        store_path: state.store_path(),
        ai_smart_dns: settings.ai_smart_dns,
        game_smart_dns: settings.game_smart_dns,
        youtube_eu_doh: settings.youtube_eu_doh,
        dns_provider,
        custom_doh_url: settings.custom_doh_url.trim().to_owned(),
        ai_dot_sni: settings.ai_dot_sni.clone(),
        dns_fallback_ip: settings.dns_fallback_ip.clone(),
        suppress_aaaa: settings.suppress_aaaa,
        bypass_domains: split_csv(&settings.bypass_domains),
        warpscout_bin: None,
    })
}

async fn start_engine_inner(
    state: &DesktopState,
    settings: DesktopSettings,
) -> Result<AppRuntimeState, String> {
    let prev_engine = {
        let mut rt = state.runtime.lock();
        if rt.phase == "starting" || rt.phase == "stopping" {
            return Err("Движок уже переходит в другое состояние".to_owned());
        }
        rt.phase = "starting".to_owned();
        rt.error = None;
        rt.endpoints = None;
        rt.engine.take()
    };

    if let Some(prev) = prev_engine {
        prev.stop().await;
    }

    let cfg = match build_mila_config(&settings, state) {
        Ok(c) => c,
        Err(err) => {
            let mut rt = state.runtime.lock();
            rt.phase = "error".to_owned();
            rt.error = Some(err.clone());
            return Err(err);
        }
    };

    let engine = MilaEngine::new(cfg);
    match engine.start().await {
        Ok(endpoints) => {
            {
                let mut rt = state.runtime.lock();
                rt.phase = "running".to_owned();
                rt.error = None;
                rt.engine = Some(engine);
                rt.endpoints = Some(endpoints);
            }
            Ok(state.snapshot_state())
        }
        Err(err) => {
            let msg = format!("{err:#}");
            warn!(%msg, "MilaEngine start failed");
            let mut rt = state.runtime.lock();
            rt.phase = "error".to_owned();
            rt.error = Some(msg.clone());
            rt.engine = None;
            rt.endpoints = None;
            Err(msg)
        }
    }
}

async fn stop_engine_inner(state: &DesktopState) {
    let eng = {
        let mut rt = state.runtime.lock();
        rt.phase = "stopping".to_owned();
        rt.endpoints = None;
        rt.engine.take()
    };
    if let Some(engine) = eng {
        engine.stop().await;
    }
    let mut rt = state.runtime.lock();
    rt.phase = "stopped".to_owned();
    rt.error = None;
}

#[tauri::command]
fn get_settings(state: State<'_, Arc<DesktopState>>) -> DesktopSettings {
    state.settings.lock().clone()
}

fn persist_settings(state: &DesktopState, settings: &DesktopSettings) -> Result<(), String> {
    if settings.socks_port == 0
        || settings.dns_port == 0
        || settings.tg_port == 0
        || settings.masque_port == 0
    {
        return Err("Порты должны быть в диапазоне 1–65535".to_owned());
    }
    let previous_autostart = state.settings.lock().autostart;
    *state.settings.lock() = settings.clone();
    let json = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    std::fs::write(state.settings_path(), json).map_err(|e| e.to_string())?;
    if (settings.autostart != previous_autostart || settings.autostart)
        && let Err(err) = set_autostart(settings.autostart)
    {
        warn!(%err, "failed to update Windows autostart registry entry");
    }
    Ok(())
}

#[tauri::command]
fn save_settings(
    state: State<'_, Arc<DesktopState>>,
    settings: DesktopSettings,
) -> Result<(), String> {
    persist_settings(&state, &settings)
}

#[tauri::command]
fn import_settings(
    state: State<'_, Arc<DesktopState>>,
    payload: String,
) -> Result<DesktopSettings, String> {
    let parsed: DesktopSettings = serde_json::from_str(payload.trim())
        .map_err(|e| format!("Некорректный JSON настроек: {e}"))?;
    persist_settings(&state, &parsed)?;
    info!("Imported desktop settings from JSON");
    Ok(parsed)
}

#[tauri::command]
fn get_state(state: State<'_, Arc<DesktopState>>) -> AppRuntimeState {
    state.snapshot_state()
}

#[tauri::command]
async fn start_engine(
    state: State<'_, Arc<DesktopState>>,
    settings: DesktopSettings,
) -> Result<AppRuntimeState, String> {
    start_engine_inner(&state, settings).await
}

#[tauri::command]
async fn stop_engine(state: State<'_, Arc<DesktopState>>) -> Result<AppRuntimeState, String> {
    stop_engine_inner(&state).await;
    Ok(state.snapshot_state())
}

#[tauri::command]
fn trigger_rescan(state: State<'_, Arc<DesktopState>>) -> Result<(), String> {
    let eng = state.runtime.lock().engine.clone();
    let Some(engine) = eng else {
        return Err("Сначала запустите подключение".to_owned());
    };
    engine.trigger_rescan();
    Ok(())
}

#[tauri::command]
fn set_custom_dsl(
    state: State<'_, Arc<DesktopState>>,
    dsl: Option<String>,
) -> Result<String, String> {
    let eng = state.runtime.lock().engine.clone();
    let Some(engine) = eng else {
        return Err("Движок не запущен".to_owned());
    };
    Ok(engine.set_custom_dsl(dsl))
}

#[tauri::command]
async fn test_dsl(
    state: State<'_, Arc<DesktopState>>,
    strategy: String,
    mobile: bool,
) -> Result<String, String> {
    let existing = state.runtime.lock().engine.clone();
    let engine = existing.unwrap_or_else(|| {
        MilaEngine::new(MilaConfig {
            dpi_preset: if mobile { "mobile" } else { "home" }.to_owned(),
            tg_proxy: None,
            dns_bind_addr: None,
            api_bind_addr: None,
            ..MilaConfig::default()
        })
    });
    tokio::task::spawn_blocking(move || engine.probe_dsl_blocking(&strategy, 12_000))
        .await
        .map_err(|e| format!("probe task panicked: {e}"))
}

#[tauri::command]
fn get_strategy_catalog() -> Vec<milayo_core::strategy_catalog::StrategyTemplate> {
    milayo_core::strategy_catalog::builtin_templates()
}

#[tauri::command]
async fn fetch_remote_strategies(
    url: Option<String>,
) -> Result<milayo_core::strategy_catalog::RemoteCatalog, String> {
    milayo_core::strategy_catalog::fetch_remote_catalog(url).await
}

#[tauri::command]
async fn batch_test_strategies(
    strategies: Vec<String>,
    mobile: bool,
    timeout_ms: Option<u64>,
) -> Result<milayo_core::strategy_batch::BatchTestReport, String> {
    if strategies.is_empty() {
        return Err("Список стратегий пуст".to_owned());
    }
    Ok(
        milayo_core::strategy_batch::run_batch_test(
            milayo_core::strategy_batch::BatchTestOptions {
                strategies,
                mobile,
                timeout_ms: timeout_ms.unwrap_or(5_000),
                concurrency: milayo_core::strategy_batch::DEFAULT_BATCH_CONCURRENCY,
            },
        )
        .await,
    )
}

#[tauri::command]
fn get_presets() -> Vec<PresetItem> {
    describe_presets()
        .into_iter()
        .map(|(key, preset, dsl)| PresetItem {
            key: key.to_owned(),
            code_name: preset.as_str().to_owned(),
            dsl,
        })
        .collect()
}

#[tauri::command]
async fn run_doctor(state: State<'_, Arc<DesktopState>>) -> Result<DoctorReport, String> {
    let masque = state.masque_config_path();
    let store = state.store_path();
    Ok(core_run_doctor(&masque, &store, true).await)
}

#[tauri::command]
async fn run_channel_probe(
    state: State<'_, Arc<DesktopState>>,
) -> Result<NetworkProbeReport, String> {
    let cfg = state.settings.lock().clone();
    let awg_conf = if cfg.awg_conf_path.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(cfg.awg_conf_path.trim()))
    };
    let dpi_strategy = if cfg.custom_dsl.trim().is_empty() {
        None
    } else {
        Some(cfg.custom_dsl.trim().to_owned())
    };
    Ok(run_network_probe(NetworkProbeOptions {
        is_mobile: cfg.dpi_preset == "mobile",
        dpi_strategy,
        awg_conf,
        masque_sni: cfg.masque_sni,
        warp_identity_path: Some(state.data_dir.join("warp-identity.json")),
    })
    .await)
}

#[tauri::command]
fn save_awg_conf_text(
    state: State<'_, Arc<DesktopState>>,
    content: String,
) -> Result<String, String> {
    parse_awg_conf_str(&content).map_err(|e| format!("{e:#}"))?;
    let path = state.data_dir.join("custom-awg.conf");
    std::fs::write(&path, content).map_err(|e| e.to_string())?;
    info!(path = %path.display(), "Saved validated AmneziaWG .conf");
    Ok(path.display().to_string())
}

#[tauri::command]
async fn probe_awg(conf_path: Option<String>) -> Result<AwgProbeResult, String> {
    let awg_cfg = if let Some(path_str) = conf_path.filter(|s| !s.trim().is_empty()) {
        let mut parsed =
            parse_awg_conf_file(Path::new(path_str.trim())).map_err(|e| format!("{e:#}"))?;
        resolve_awg_endpoints(&mut parsed)
            .await
            .map_err(|e| format!("{e:#}"))?;
        parsed.config
    } else {
        let id = vela_awg::enroll_warp_account("Windows Desktop")
            .await
            .map_err(|e| format!("WARP enroll failed: {e}"))?;
        build_warp_config_from_identity(&id, Vec::new()).map_err(|e| format!("{e:#}"))?
    };

    match vela_awg::probe_awg_handshake(&awg_cfg, Duration::from_secs(6)).await {
        Ok((ep, rtt_ms)) => Ok(AwgProbeResult {
            ok: true,
            endpoint: Some(ep.to_string()),
            rtt_ms: Some(rtt_ms),
            error: None,
        }),
        Err(err) => Ok(AwgProbeResult {
            ok: false,
            endpoint: None,
            rtt_ms: None,
            error: Some(err),
        }),
    }
}

#[tauri::command]
fn get_logs(state: State<'_, Arc<DesktopState>>) -> Vec<LogEntry> {
    state.logs.snapshot()
}

#[tauri::command]
fn clear_logs(state: State<'_, Arc<DesktopState>>) {
    state.logs.clear();
}

#[tauri::command]
fn open_external(url: String) -> Result<(), String> {
    let trimmed = url.trim();
    if !(trimmed.starts_with("tg://")
        || trimmed.starts_with("https://")
        || trimmed.starts_with("http://"))
    {
        return Err("Разрешены только ссылки tg://, https:// и http://".to_owned());
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let verb: Vec<u16> = std::ffi::OsStr::new("open")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let target: Vec<u16> = std::ffi::OsStr::new(trimmed)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            ) as isize
        };
        if rc <= 32 {
            return Err(format!("ShellExecuteW failed with code {rc}"));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let cmd = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        std::process::Command::new(cmd)
            .arg(trimmed)
            .spawn()
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[tauri::command]
async fn relaunch_as_admin(
    app: AppHandle,
    state: State<'_, Arc<DesktopState>>,
    auto_tun: bool,
) -> Result<(), String> {
    stop_engine_inner(&state).await;
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let verb: Vec<u16> = std::ffi::OsStr::new("runas")
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let file: Vec<u16> = exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let params_str = if auto_tun { "--auto-tun" } else { "" };
        let params: Vec<u16> = std::ffi::OsStr::new(params_str)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // The elevated child process must be able to acquire the single-instance mutex.
        release_single_instance();
        let rc = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                if params_str.is_empty() {
                    std::ptr::null()
                } else {
                    params.as_ptr()
                },
                std::ptr::null(),
                SW_SHOWNORMAL,
            ) as isize
        };
        if rc <= 32 {
            let _ = acquire_single_instance();
            return Err(
                "Повышение прав отменено пользователем или заблокировано системой".to_owned(),
            );
        }
        state
            .quitting
            .store(true, std::sync::atomic::Ordering::Release);
        app.exit(0);
        Ok(())
    }
    #[cfg(not(windows))]
    {
        let _ = (app, auto_tun);
        Err("Повышение прав UAC поддерживается только на Windows".to_owned())
    }
}

/// Registers the global `Ctrl+Alt+M` connection toggle hotkey on a dedicated message-loop thread.
#[cfg(windows)]
fn spawn_global_hotkey(state: Arc<DesktopState>) {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, RegisterHotKey, UnregisterHotKey,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetMessageW, MSG, WM_HOTKEY};

    const HOTKEY_ID: i32 = 0x4D59;
    let spawned = std::thread::Builder::new()
        .name("milayo-hotkey".to_owned())
        .spawn(move || unsafe {
            let modifiers = MOD_CONTROL | MOD_ALT | MOD_NOREPEAT;
            if RegisterHotKey(std::ptr::null_mut(), HOTKEY_ID, modifiers, 'M' as u32) == 0 {
                warn!("failed to register global hotkey Ctrl+Alt+M (already in use?)");
                return;
            }
            info!("Registered global hotkey Ctrl+Alt+M for connection toggle");
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                if msg.message == WM_HOTKEY && msg.wParam == HOTKEY_ID as usize {
                    let st = Arc::clone(&state);
                    tauri::async_runtime::spawn(async move {
                        if !st.settings.lock().hotkey_enabled {
                            return;
                        }
                        let phase = st.runtime.lock().phase.clone();
                        if phase == "running" {
                            info!("Global hotkey: stopping engine");
                            stop_engine_inner(&st).await;
                        } else if phase != "starting" && phase != "stopping" {
                            info!("Global hotkey: starting engine");
                            let cfg = st.settings.lock().clone();
                            if let Err(err) = start_engine_inner(&st, cfg).await {
                                warn!(%err, "global hotkey start failed");
                            }
                        }
                    });
                }
            }
            UnregisterHotKey(std::ptr::null_mut(), HOTKEY_ID);
        });
    if let Err(err) = spawned {
        warn!(%err, "failed to spawn global hotkey thread");
    }
}

#[cfg(windows)]
static SINGLE_INSTANCE_HANDLE: std::sync::atomic::AtomicIsize =
    std::sync::atomic::AtomicIsize::new(0);

/// Creates a per-session named mutex so only one Mila YO GUI instance can run at a time.
#[cfg(windows)]
fn acquire_single_instance() -> bool {
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let name: Vec<u16> = "Local\\app.milayo.desktop.single-instance"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    let already = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    if handle.is_null() {
        return true;
    }
    SINGLE_INSTANCE_HANDLE.store(handle as isize, Ordering::Release);
    !already
}

/// Releases the single-instance mutex before handing over to an elevated relaunch.
#[cfg(windows)]
fn release_single_instance() {
    use std::sync::atomic::Ordering;
    use windows_sys::Win32::Foundation::CloseHandle;

    let raw = SINGLE_INSTANCE_HANDLE.swap(0, Ordering::AcqRel);
    if raw != 0 {
        unsafe {
            CloseHandle(raw as *mut core::ffi::c_void);
        }
    }
}

#[cfg(windows)]
fn show_already_running_message() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONINFORMATION, MB_OK, MessageBoxW};
    let text: Vec<u16> = "Mila YO уже запущен. Откройте его окно из системного трея."
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let caption: Vec<u16> = "Mila YO".encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            caption.as_ptr(),
            MB_OK | MB_ICONINFORMATION,
        );
    }
}

#[cfg(windows)]
fn is_process_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&raw mut elevation).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
fn is_process_elevated() -> bool {
    false
}

fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn main() {
    if milayo_core::guard::run_watchdog_from_args() {
        return;
    }
    #[cfg(windows)]
    if !acquire_single_instance() {
        show_already_running_message();
        return;
    }
    milayo_core::init_crypto();

    let data_dir = resolve_data_dir();
    let api_token = load_or_create_api_token(&data_dir.join("api-token.txt"));
    let logs = LogRing::default();
    logs.attach_file(data_dir.join("milayo.log"));
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(filter)
        .with(RingLogLayer { ring: logs.clone() })
        .init();
    info!(
        version = env!("CARGO_PKG_VERSION"),
        admin = is_process_elevated(),
        data_dir = %data_dir.display(),
        "Mila YO desktop started"
    );

    #[cfg(windows)]
    {
        let backup = data_dir.join("sys-proxy-backup.json");
        milayo_core::sys_proxy::WindowsSystemProxy::recover_from_backup(&backup);
    }
    let initial_settings = load_settings_from(&data_dir.join("desktop-settings.json"));
    let auto_tun_arg = std::env::args().any(|a| a == "--auto-tun");
    let minimized_arg = std::env::args().any(|a| a == "--minimized");
    if initial_settings.autostart
        && let Err(err) = set_autostart(true)
    {
        warn!(%err, "failed to sync autostart registry entry on startup");
    }

    let shared = Arc::new(DesktopState {
        data_dir,
        settings: Mutex::new(initial_settings),
        runtime: Mutex::new(ManagedRuntime {
            phase: "stopped".to_owned(),
            error: None,
            engine: None,
            endpoints: None,
        }),
        logs,
        quitting: std::sync::atomic::AtomicBool::new(false),
        api_token,
    });

    let state_for_setup = Arc::clone(&shared);
    let state_for_window = Arc::clone(&shared);
    let state_for_exit = Arc::clone(&shared);

    let app = tauri::Builder::default()
        .manage(shared)
        .setup(move |app| {
            let show_item = MenuItemBuilder::with_id("show", "Открыть Mila YO").build(app)?;
            let stop_item = MenuItemBuilder::with_id("stop", "Отключить").build(app)?;
            let quit_item = MenuItemBuilder::with_id("quit", "Выход").build(app)?;
            let menu = MenuBuilder::new(app)
                .items(&[&show_item, &stop_item, &quit_item])
                .build()?;

            let tray_state = Arc::clone(&state_for_setup);
            let mut tray_builder = TrayIconBuilder::with_id("milayo-tray")
                .menu(&menu)
                .tooltip("Mila YO")
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                })
                .on_menu_event(move |app, event| match event.id().as_ref() {
                    "show" => show_main_window(app),
                    "stop" => {
                        let st = Arc::clone(&tray_state);
                        tauri::async_runtime::spawn(async move {
                            stop_engine_inner(&st).await;
                        });
                    }
                    "quit" => {
                        let st = Arc::clone(&tray_state);
                        st.quitting
                            .store(true, std::sync::atomic::Ordering::Release);
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            stop_engine_inner(&st).await;
                            app_handle.exit(0);
                        });
                    }
                    _ => {}
                });

            if let Some(icon) = app.default_window_icon().cloned() {
                tray_builder = tray_builder.icon(icon);
            }
            tray_builder.build(app)?;

            if minimized_arg
                && !auto_tun_arg
                && let Some(win) = app.get_webview_window("main")
            {
                let _ = win.hide();
            }

            #[cfg(windows)]
            spawn_global_hotkey(Arc::clone(&state_for_setup));

            if auto_tun_arg && is_process_elevated() {
                let st = Arc::clone(&state_for_setup);
                let mut cfg = st.settings.lock().clone();
                cfg.transport_scope = "tun".to_owned();
                *st.settings.lock() = cfg.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = start_engine_inner(&st, cfg).await;
                });
            } else if state_for_setup.settings.lock().auto_connect {
                let st = Arc::clone(&state_for_setup);
                tauri::async_runtime::spawn(async move {
                    let cfg = st.settings.lock().clone();
                    if let Err(err) = start_engine_inner(&st, cfg).await {
                        warn!(%err, "auto-connect on startup failed");
                    }
                });
            }

            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if state_for_window
                    .quitting
                    .load(std::sync::atomic::Ordering::Acquire)
                {
                    return;
                }
                let phase = state_for_window.runtime.lock().phase.clone();
                let hide_to_tray = state_for_window.settings.lock().minimize_to_tray
                    || phase == "running"
                    || phase == "starting";
                if hide_to_tray {
                    api.prevent_close();
                    let _ = window.hide();
                    info!("Window hidden to system tray");
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_settings,
            save_settings,
            import_settings,
            get_state,
            start_engine,
            stop_engine,
            trigger_rescan,
            set_custom_dsl,
            test_dsl,
            get_presets,
            get_strategy_catalog,
            fetch_remote_strategies,
            batch_test_strategies,
            run_doctor,
            run_channel_probe,
            save_awg_conf_text,
            probe_awg,
            get_logs,
            clear_logs,
            open_external,
            relaunch_as_admin,
        ])
        .build(tauri::generate_context!())
        .expect("failed to build Mila YO desktop application");

    app.run(move |_app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            let guard_path = state_for_exit.data_dir.join("guard-state.json");
            if milayo_core::guard::cleanup_state(&guard_path) {
                info!("Restored global OS state during application exit");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::sanitize_log_message;

    #[test]
    fn redacts_mtproto_secrets_in_logs() {
        assert_eq!(
            sanitize_log_message("  Secret:        7fa07fa73f649e111507147e5c90b480"),
            "  Secret:        ***redacted***"
        );
        assert_eq!(
            sanitize_log_message("    tg://proxy?server=127.0.0.1&port=1443&secret=dd7fa07fa7"),
            "    tg://proxy?server=127.0.0.1&port=1443&secret=***redacted***"
        );
        assert_eq!(
            sanitize_log_message("Mila YO desktop started version=0.5.2"),
            "Mila YO desktop started version=0.5.2"
        );
    }
}
