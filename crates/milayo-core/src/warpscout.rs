use std::path::{Path, PathBuf};
use std::process::Stdio;

use anyhow::{Context, Result, bail};
use tokio::process::Command;

/// Locates `warpscout.exe` from an explicit path, `WARPSCOUT_BIN` env var, beside `milayo.exe`,
/// current directory (`./warpscout.exe`, `./data/warpscout.exe`), or `PATH`.
pub fn find_warpscout_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit
        && path.is_file()
    {
        return Some(path.to_path_buf());
    }
    if let Ok(env_path) = std::env::var("WARPSCOUT_BIN") {
        let p = PathBuf::from(env_path.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let beside = dir.join("warpscout.exe");
        if beside.is_file() {
            return Some(beside);
        }
    }
    for rel in [r"warpscout.exe", r"data\warpscout.exe"] {
        let p = PathBuf::from(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let candidate = dir.join("warpscout.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Runs `warpscout.exe` with the specified subcommand and arguments.
pub async fn run_warpscout(
    explicit_bin: Option<&Path>,
    args: &[String],
    working_dir: Option<&Path>,
) -> Result<WarpScoutOutput> {
    let Some(bin) = find_warpscout_binary(explicit_bin) else {
        bail!(
            "warpscout.exe not found (set WARPSCOUT_BIN, place it beside milayo.exe, pass --bin, or add to PATH)"
        );
    };

    let mut cmd = Command::new(&bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    } else if let Some(parent) = bin.parent()
        && !parent.as_os_str().is_empty()
    {
        cmd.current_dir(parent);
    }

    let output = cmd
        .output()
        .await
        .with_context(|| format!("failed to execute {}", bin.display()))?;

    Ok(WarpScoutOutput {
        binary: bin,
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

#[derive(Debug, Clone)]
pub struct WarpScoutOutput {
    pub binary: PathBuf,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}
