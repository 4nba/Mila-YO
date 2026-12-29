#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::VecDeque;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use milayo_core::awg_conf::{
    build_warp_config_from_identity, parse_awg_conf_file, parse_awg_conf_str,
    resolve_awg_endpoints,
};
use milayo_core::config::MilaConfig;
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
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let h = (secs / 3600) % 24;
        let m = (secs / 60) % 60;
        let s = secs % 60;
        let ts = format!("{h:02}:{m:02}:{s:02}");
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

struct MessageVisitor {
    parts: Vec<String>,
}

impl Visit for MessageVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.parts.insert(0, format!("{value:?}").trim_matches('"').to_owned());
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
            self.ring.push(event.metadata().level().as_str().to_owned(), msg);
        }
    }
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
            status,
        }
    }
}

fn resolve_data_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let candidate = dir.join("data");
        if std::fs::create_dir_all(&candidate).is_ok() {
            return candidate;
        }
    }
    let fallback = std::env::temp_dir().join("MilaYO");
    let _ = std::fs::create_dir_all(&fallback);
    fallback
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

fn build_mila_config(settings: &DesktopSettings, state: &DesktopState) -> Result<MilaConfig, String> {
    let bind_host = if settings.lan_share {
        "0.0.0.0".to_owned()
    } else {
        "127.0.0.1".to_owned()
    };
    let bind_ip = if settings.lan_share {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };

    let dns_bind_addr = if settings.dns_enabled {
        Some(SocketAddr::new(bind_ip, settings.dns_port))
    } else {
        None
    };

    let tg_proxy = if settings.tg_enabled {
        Some(TgProxyConfig {
            bind_addr: SocketAddr::new(bind_ip, settings.tg_port),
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
            bind_addr: SocketAddr::new(bind_ip, settings.masque_port),
            config_path: state.masque_config_path(),
            auto_register: true,
            use_http2: settings.masque_http2,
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

    Ok(MilaConfig {
        socks_bind_host: bind_host,
        socks_port: settings.socks_port,
        dns_bind_addr,
        api_bind_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 17890)),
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
        network_key: "windows-lan".to_owned(),
        isp_asn: "auto".to_owned(),
        store_path: state.store_path(),
        ai_smart_dns: settings.ai_smart_dns,
        game_smart_dns: settings.game_smart_dns,
        youtube_eu_doh: settings.youtube_eu_doh,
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

#[tauri::command]
fn save_settings(state: State<'_, Arc<DesktopState>>, settings: DesktopSettings) -> Result<(), String> {
    *state.settings.lock() = settings.clone();
    let json = serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?;
    std::fs::write(state.settings_path(), json).map_err(|e| e.to_string())?;
    Ok(())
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
async fn run_channel_probe(state: State<'_, Arc<DesktopState>>) -> Result<NetworkProbeReport, String> {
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
        let mut parsed = parse_awg_conf_file(Path::new(path_str.trim()))
            .map_err(|e| format!("{e:#}"))?;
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
            return Err("Повышение прав отменено пользователем или заблокировано системой".to_owned());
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
    milayo_core::init_crypto();

    let data_dir = resolve_data_dir();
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
    });

    let state_for_setup = Arc::clone(&shared);
    let state_for_window = Arc::clone(&shared);

    tauri::Builder::default()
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

            if auto_tun_arg && is_process_elevated() {
                let st = Arc::clone(&state_for_setup);
                let mut cfg = st.settings.lock().clone();
                cfg.transport_scope = "tun".to_owned();
                *st.settings.lock() = cfg.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = start_engine_inner(&st, cfg).await;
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
                let hide_to_tray = state_for_window.settings.lock().minimize_to_tray
                    || state_for_window.runtime.lock().phase == "running";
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
            get_state,
            start_engine,
            stop_engine,
            trigger_rescan,
            set_custom_dsl,
            test_dsl,
            get_presets,
            run_doctor,
            run_channel_probe,
            save_awg_conf_text,
            probe_awg,
            get_logs,
            clear_logs,
            open_external,
            relaunch_as_admin,
        ])
        .run(tauri::generate_context!())
        .expect("failed to run Mila YO desktop application");
}
