use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteSpec {
    pub family: String,
    pub prefix: String,
    /// Interface the route belongs to; `None` means the TUN adapter index from `GuardState`.
    #[serde(default)]
    pub if_index: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GuardState {
    #[serde(default)]
    pub backup_path: Option<String>,
    #[serde(default)]
    pub nrpt_rule: Option<String>,
    #[serde(default)]
    pub adapter_index: Option<u32>,
    #[serde(default)]
    pub routes: Vec<RouteSpec>,
    #[serde(default)]
    pub updated_unix: u64,
}

impl GuardState {
    pub fn is_empty(&self) -> bool {
        self.backup_path.is_none()
            && self.nrpt_rule.is_none()
            && self.routes.is_empty()
            && self.adapter_index.is_none()
    }
}

pub fn state_path_for_store(store_path: &Path) -> PathBuf {
    match store_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join("guard-state.json"),
        None => PathBuf::from("guard-state.json"),
    }
}

pub fn read_state(path: &Path) -> Option<GuardState> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

pub fn write_state(path: &Path, state: &GuardState) -> std::io::Result<()> {
    if state.is_empty() {
        return remove_state_file(path);
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut copy = state.clone();
    copy.updated_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let json = serde_json::to_string_pretty(&copy).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, json)?;
    let _ = std::fs::remove_file(path);
    std::fs::rename(&tmp, path)
}

pub fn remove_state_file(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

pub fn update_state<F: FnOnce(&mut GuardState)>(path: &Path, f: F) {
    let mut state = read_state(path).unwrap_or_default();
    f(&mut state);
    if let Err(err) = write_state(path, &state) {
        warn!(%err, path = %path.display(), "failed to persist guard state");
    }
}

/// Cleans up global OS state (system proxy, NRPT rule, Wintun routes) recorded in the guard file.
/// Returns true when a leftover state file existed and cleanup was attempted.
pub fn cleanup_state(path: &Path) -> bool {
    let Some(state) = read_state(path) else {
        return false;
    };
    cleanup_guard_state(&state);
    let _ = remove_state_file(path);
    true
}

pub fn cleanup_guard_state(state: &GuardState) {
    #[cfg(windows)]
    {
        if let Some(rule) = state.nrpt_rule.as_deref() {
            remove_nrpt_rule(rule);
        }
        for route in &state.routes {
            if let Some(if_index) = route.if_index.or(state.adapter_index) {
                delete_route(&route.family, &route.prefix, if_index);
            }
        }
        if let Some(backup) = state.backup_path.as_deref() {
            let path = Path::new(backup);
            if crate::sys_proxy::WindowsSystemProxy::recover_from_backup(path) {
                info!(path = %backup, "restored system proxy from guard state");
            }
        }
        if state.nrpt_rule.is_some() || state.adapter_index.is_some() {
            flush_dns_cache();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = state;
    }
}

/// Runs the guard watchdog child mode when the process was started with
/// `--guard-watchdog <parent_pid> <guard_state_path>`. Returns `true` after the watchdog finished
/// (the caller should exit immediately).
pub fn run_watchdog_from_args() -> bool {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("--guard-watchdog") {
        return false;
    }
    let parent_pid: u32 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let Some(state_path) = args.get(2).map(PathBuf::from) else {
        return true;
    };
    wait_for_parent_exit(parent_pid);
    if state_path.is_file() {
        info!(pid = parent_pid, guard = %state_path.display(), "Mila YO parent exited; cleaning up global state");
        cleanup_state(&state_path);
    }
    true
}

#[cfg(windows)]
fn wait_for_parent_exit(parent_pid: u32) {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};

    const SYNCHRONIZE: u32 = 0x0010_0000;
    const INFINITE_WAIT: u32 = 0xFFFF_FFFF;
    if parent_pid == 0 {
        return;
    }
    unsafe {
        let handle: HANDLE = OpenProcess(SYNCHRONIZE, 0, parent_pid);
        if handle.is_null() {
            // Parent already gone.
            return;
        }
        let _ = WaitForSingleObject(handle, INFINITE_WAIT);
        CloseHandle(handle);
    }
}

#[cfg(not(windows))]
fn wait_for_parent_exit(_parent_pid: u32) {}

/// Spawns a detached watchdog process (same executable) that restores global OS state if the
/// current process dies without a clean shutdown (crash, Task Manager kill, power loss).
pub fn spawn_watchdog(guard_path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};
        use std::sync::atomic::AtomicBool;

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        static SPAWNED: AtomicBool = AtomicBool::new(false);
        if SPAWNED.swap(true, std::sync::atomic::Ordering::AcqRel) {
            return;
        }

        let Ok(exe) = std::env::current_exe() else {
            warn!("cannot spawn guard watchdog: current_exe unavailable");
            return;
        };
        let pid = std::process::id().to_string();
        let result = Command::new(exe)
            .arg("--guard-watchdog")
            .arg(pid)
            .arg(guard_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
            .spawn();
        match result {
            Ok(child) => {
                info!(watchdog_pid = child.id(), "Spawned Mila YO guard watchdog");
            }
            Err(err) => {
                SPAWNED.store(false, std::sync::atomic::Ordering::Release);
                warn!(%err, "failed to spawn guard watchdog");
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = guard_path;
    }
}

#[cfg(windows)]
fn run_hidden(program: &str, args: &[&str]) -> Option<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()
}

#[cfg(windows)]
fn delete_route(family: &str, prefix: &str, if_index: u32) {
    let iface = format!("interface={if_index}");
    let prefix_arg = format!("prefix={prefix}");
    let family = if family == "ipv6" { "ipv6" } else { "ipv4" };
    let _ = run_hidden(
        "netsh",
        &[
            "interface",
            family,
            "delete",
            "route",
            &prefix_arg,
            &iface,
            "store=active",
        ],
    );
}

#[cfg(windows)]
pub fn flush_dns_cache() {
    let _ = run_hidden("ipconfig", &["/flushdns"]);
}

/// Runs a PowerShell snippet hidden and returns trimmed stdout when successful.
#[cfg(windows)]
fn run_powershell(script: &str) -> Result<String, String> {
    let output = run_hidden(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
    )
    .ok_or_else(|| "failed to spawn powershell.exe".to_owned())?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    } else {
        Err(format!(
            "powershell exited with {:?}: {} {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// Adds a catch-all NRPT rule pointing Windows DNS Client exclusively at the given DNS servers
/// (prevents DNS queries from leaking via the physical adapter's resolvers).
/// Returns the created rule name (GUID) used for cleanup.
#[cfg(windows)]
pub fn add_nrpt_rule(servers: &[String]) -> Result<String, String> {
    if servers.is_empty() {
        return Err("no DNS servers for NRPT rule".to_owned());
    }
    let list = servers
        .iter()
        .map(|s| format!("'{}'", s.replace('\'', "")))
        .collect::<Vec<_>>()
        .join(",");
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'MilaYO' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; \
         $r = Add-DnsClientNrptRule -Namespace '.' -NameServers {list} -Comment 'MilaYO' -PassThru; \
         ($r | Select-Object -First 1).Name"
    );
    let name = run_powershell(&script)?;
    if name.trim().is_empty() {
        return Err("Add-DnsClientNrptRule returned no rule name".to_owned());
    }
    Ok(name.trim().to_owned())
}

#[cfg(windows)]
pub fn remove_nrpt_rule(rule_name: &str) {
    let escaped = rule_name.replace('\'', "''");
    let script = format!(
        "Remove-DnsClientNrptRule -Name '{escaped}' -Force -ErrorAction SilentlyContinue; \
         Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'MilaYO' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue"
    );
    if let Err(err) = run_powershell(&script) {
        warn!(%err, "failed to remove NRPT rule via PowerShell; trying registry fallback");
    }
    // Always sweep the registry for any leftover MilaYO-commented rules (covers a silent cmdlet
    // failure or a changed rule name from an earlier run).
    remove_nrpt_registry_fallback();
}

/// Registry fallback used by the watchdog if PowerShell is unavailable: deletes local NRPT rules
/// whose `Comment` value equals `MilaYO`.
#[cfg(windows)]
pub fn remove_nrpt_registry_fallback() {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_READ, REG_SZ, RegCloseKey, RegDeleteTreeW,
        RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    let base = wide(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig");
    unsafe {
        let mut root: HKEY = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            base.as_ptr(),
            0,
            KEY_READ | KEY_ALL_ACCESS,
            &mut root,
        ) != 0
        {
            return;
        }
        let mut idx = 0u32;
        loop {
            let mut name = [0u16; 128];
            let mut len = name.len() as u32;
            if RegEnumKeyExW(
                root,
                idx,
                name.as_mut_ptr(),
                &mut len,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            ) != 0
            {
                break;
            }
            idx += 1;
            let mut sub: HKEY = std::ptr::null_mut();
            if RegOpenKeyExW(root, name.as_ptr(), 0, KEY_READ, &mut sub) != 0 {
                continue;
            }
            let comment_name = wide("Comment");
            let mut ty: u32 = 0;
            let mut size: u32 = 0;
            let mut is_ours = false;
            if RegQueryValueExW(
                sub,
                comment_name.as_ptr(),
                std::ptr::null(),
                &mut ty,
                std::ptr::null_mut(),
                &mut size,
            ) == 0
                && ty == REG_SZ
                && size > 0
            {
                let mut buf = vec![0u16; (size as usize).div_ceil(2)];
                let mut actual = size;
                if RegQueryValueExW(
                    sub,
                    comment_name.as_ptr(),
                    std::ptr::null(),
                    &mut ty,
                    buf.as_mut_ptr().cast(),
                    &mut actual,
                ) == 0
                {
                    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
                    is_ours = String::from_utf16_lossy(&buf[..end]) == "MilaYO";
                }
            }
            RegCloseKey(sub);
            if is_ours {
                let _ = RegDeleteTreeW(root, name.as_ptr());
            }
        }
        RegCloseKey(root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_state_roundtrip_and_cleanup_file() {
        let dir = std::env::temp_dir().join(format!("milayo-guard-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("guard-state.json");
        let _ = std::fs::remove_file(&path);

        let state = GuardState {
            backup_path: Some("backup.json".to_owned()),
            nrpt_rule: Some("{TEST}".to_owned()),
            adapter_index: Some(7),
            routes: vec![RouteSpec {
                family: "ipv4".to_owned(),
                prefix: "0.0.0.0/1".to_owned(),
                if_index: None,
            }],
            updated_unix: 0,
        };
        write_state(&path, &state).expect("write guard state");
        let loaded = read_state(&path).expect("read guard state");
        assert_eq!(loaded.adapter_index, Some(7));
        assert_eq!(loaded.routes.len(), 1);
        assert!(!loaded.is_empty());

        // Cleanup file removal without side effects (non-windows path is a no-op).
        let empty = GuardState::default();
        write_state(&path, &empty).expect("remove empty state file");
        assert!(!path.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn state_path_is_sibling_of_store() {
        let p = state_path_for_store(Path::new("data/autopilot-triplets.tsv"));
        assert_eq!(p, Path::new("data").join("guard-state.json"));
        let p2 = state_path_for_store(Path::new("triplets.tsv"));
        assert_eq!(p2, PathBuf::from("guard-state.json"));
    }
}
