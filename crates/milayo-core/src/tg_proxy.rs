use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tg_ws_proxy_rs::config::Config as TgConfig;
use tg_ws_proxy_rs::server::{ListenInfo, run_with_listen};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{info, warn};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TgProxyConfig {
    /// Bind address for Telegram MTProto WebSocket listener (e.g. `127.0.0.1:1443`).
    pub bind_addr: SocketAddr,
    /// Optional 32-char hex MTProto secret (auto-generated if omitted).
    pub secret: Option<String>,
    /// Optional local Telegram-only SOCKS5 uplink port (for `vela-tun` / Telegram Desktop SOCKS5).
    pub socks_port: Option<u16>,
    /// Auto-fetch and refresh Cloudflare proxy domains from Flowseal/tg-ws-proxy at runtime.
    pub default_domains: bool,
    /// Optional extra CLI flags forwarded to `tg-ws-proxy-rs` (e.g. `--cf-domain ...`).
    pub extra_args: Option<String>,
}

impl Default for TgProxyConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:1443".parse().expect("valid default tg addr"),
            secret: None,
            socks_port: None,
            default_domains: true,
            extra_args: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct TgProxyInfo {
    pub listen_addr: SocketAddr,
    pub tg_link: String,
    pub socks_addr: Option<SocketAddr>,
}

pub struct TgWsProxyServer {
    info: Arc<Mutex<Option<TgProxyInfo>>>,
    running: Arc<AtomicBool>,
    last_error: Arc<Mutex<Option<String>>>,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl TgWsProxyServer {
    pub async fn start(cfg: &TgProxyConfig) -> Result<Self> {
        crate::init_crypto();

        let mut parts = vec![
            "tg-ws-proxy".to_owned(),
            "--host".to_owned(),
            cfg.bind_addr.ip().to_string(),
            "--port".to_owned(),
            cfg.bind_addr.port().to_string(),
            "--pool-size".to_owned(),
            "0".to_owned(),
        ];
        if cfg.bind_addr.ip().is_loopback() {
            parts.push("--link-ip".to_owned());
            parts.push("127.0.0.1".to_owned());
        }
        if let Some(sec) = cfg.secret.as_deref() {
            let trimmed = sec.trim();
            if !trimmed.is_empty() {
                if trimmed.len() < 32
                    || trimmed.len() % 2 != 0
                    || !trimmed.chars().all(|c| c.is_ascii_hexdigit())
                {
                    bail!(
                        "invalid Telegram MTProto secret: expected at least 32 even hex characters"
                    );
                }
                parts.push("--secret".to_owned());
                parts.push(trimmed.to_owned());
            }
        }
        if let Some(sp) = cfg.socks_port {
            parts.push("--socks-enabled".to_owned());
            parts.push("--socks-host".to_owned());
            parts.push("127.0.0.1".to_owned());
            parts.push("--socks-port".to_owned());
            parts.push(sp.to_string());
        }
        if cfg.default_domains {
            parts.push("--default-domains".to_owned());
        }

        let mut cli_line = parts.join(" ");
        if let Some(extra) = cfg.extra_args.as_deref()
            && !extra.trim().is_empty()
        {
            cli_line.push(' ');
            cli_line.push_str(extra.trim());
        }

        let tg_cfg = TgConfig::try_from_cli_line(&cli_line)
            .map_err(|e| anyhow::anyhow!("invalid tg-ws-proxy config: {e}"))?;

        let cfg_bind_loopback = cfg.bind_addr.ip().is_loopback();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let (listen_tx, listen_rx) = oneshot::channel::<ListenInfo>();
        let info_holder: Arc<Mutex<Option<TgProxyInfo>>> = Arc::new(Mutex::new(None));
        let info_for_cb = Arc::clone(&info_holder);
        let running = Arc::new(AtomicBool::new(false));
        let running_cb = Arc::clone(&running);
        let running_exit = Arc::clone(&running);
        let last_error: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let last_error_exit = Arc::clone(&last_error);

        let task = tokio::spawn(async move {
            let shutdown_fut = async move {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            };

            let res = run_with_listen(tg_cfg, shutdown_fut, move |li| {
                let tg_link = if cfg_bind_loopback {
                    normalize_loopback_tg_link(&li.tg_link, li.addr.port())
                } else {
                    li.tg_link.clone()
                };
                let snapshot = TgProxyInfo {
                    listen_addr: li.addr,
                    tg_link,
                    socks_addr: li.socks_addr,
                };
                *info_for_cb.lock() = Some(snapshot);
                running_cb.store(true, Ordering::Release);
                let _ = listen_tx.send(li);
            })
            .await;

            running_exit.store(false, Ordering::Release);
            if let Err(err) = res {
                *last_error_exit.lock() = Some(err.to_string());
                warn!(%err, "Telegram WS proxy exited with error");
            }
        });

        // When `--default-domains` is active, tg-ws-proxy-rs performs a 10s-bounded fetch from GitHub
        // before falling back to embedded domains and binding the socket.
        let bind_timeout = if cfg.default_domains {
            Duration::from_secs(25)
        } else {
            Duration::from_secs(5)
        };

        match tokio::time::timeout(bind_timeout, listen_rx).await {
            Ok(Ok(li)) => {
                let logged_link = info_holder
                    .lock()
                    .as_ref()
                    .map(|i| redact_tg_link(&i.tg_link))
                    .unwrap_or_else(|| redact_tg_link(&li.tg_link));
                info!(
                    addr = %li.addr,
                    socks = ?li.socks_addr,
                    link = %logged_link,
                    "Telegram MTProto WS proxy started"
                );
                Ok(Self {
                    info: info_holder,
                    running,
                    last_error,
                    shutdown_tx,
                    task,
                })
            }
            Ok(Err(_)) => {
                let _ = task.await;
                let detail = last_error
                    .lock()
                    .clone()
                    .unwrap_or_else(|| "stopped before binding listener".to_owned());
                bail!("Telegram WS proxy failed to start: {detail}");
            }
            Err(_) => {
                let _ = shutdown_tx.send(true);
                task.abort();
                bail!(
                    "timed out after {}s waiting for Telegram WS proxy to bind",
                    bind_timeout.as_secs()
                );
            }
        }
    }

    pub fn info(&self) -> Option<TgProxyInfo> {
        self.info.lock().clone()
    }

    pub fn snapshot_json(&self) -> String {
        let is_running = self.running.load(Ordering::Acquire);
        let err = self.last_error.lock().clone();
        match self.info() {
            Some(i) => serde_json::json!({
                "running": is_running,
                "listen": i.listen_addr.to_string(),
                "tgLink": redact_tg_link(&i.tg_link),
                "tgLinkRedacted": true,
                "socks": i.socks_addr.map(|s| s.to_string()),
                "error": err,
            })
            .to_string(),
            None => serde_json::json!({
                "running": false,
                "error": err,
            })
            .to_string(),
        }
    }

    pub async fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_millis(800), self.task).await;
        self.running.store(false, Ordering::Release);
        info!("Telegram MTProto WS proxy stopped");
    }
}

/// Masks the MTProto secret in a `tg://proxy?...` link before exposing it in unauthenticated
/// telemetry (`/status`). The full link is still returned to the owner through Tauri state.
pub fn redact_tg_link(raw_link: &str) -> String {
    let mut out = raw_link.to_owned();
    if let Some(start) = out.find("secret=") {
        let val_start = start + "secret=".len();
        let val_end = out[val_start..]
            .find('&')
            .map(|i| val_start + i)
            .unwrap_or(out.len());
        out.replace_range(val_start..val_end, "***redacted***");
    }
    out
}

fn normalize_loopback_tg_link(raw_link: &str, port: u16) -> String {
    let mut out = raw_link.to_owned();
    if let Some(start) = out.find("server=") {
        let val_start = start + "server=".len();
        let val_end = out[val_start..]
            .find('&')
            .map(|i| val_start + i)
            .unwrap_or(out.len());
        out.replace_range(val_start..val_end, "127.0.0.1");
    }
    let port_pat = format!("port={port}");
    if !out.contains(&port_pat)
        && let Some(start) = out.find("port=")
    {
        let val_start = start + "port=".len();
        let val_end = out[val_start..]
            .find('&')
            .map(|i| val_start + i)
            .unwrap_or(out.len());
        out.replace_range(val_start..val_end, &port.to_string());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_loopback_tg_link_server_and_port() {
        let raw = "tg://proxy?server=198.18.0.1&port=443&secret=ee1234";
        let norm = normalize_loopback_tg_link(raw, 1443);
        assert_eq!(norm, "tg://proxy?server=127.0.0.1&port=1443&secret=ee1234");
    }

    #[test]
    fn redacts_secret_from_public_telemetry_link() {
        let raw = "tg://proxy?server=127.0.0.1&port=1443&secret=ee0123456789abcdef";
        assert_eq!(
            redact_tg_link(raw),
            "tg://proxy?server=127.0.0.1&port=1443&secret=***redacted***"
        );
        assert_eq!(
            redact_tg_link("tg://proxy?server=127.0.0.1"),
            "tg://proxy?server=127.0.0.1"
        );
    }
}
