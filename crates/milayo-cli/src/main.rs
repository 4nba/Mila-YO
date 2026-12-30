use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use milayo_core::awg_conf::{
    build_warp_config_from_identity, parse_awg_conf_file, resolve_awg_endpoints,
};
use milayo_core::config::MilaConfig;
use milayo_core::doctor::run_doctor;
use milayo_core::masque::{MasqueServerConfig, MasqueSocksServer, register_masque_account};
use milayo_core::network_probe::{NetworkProbeOptions, run_network_probe};
use milayo_core::tg_proxy::{TgProxyConfig, TgWsProxyServer};
#[cfg(windows)]
use milayo_core::tun_win::{TunMode, TunWinConfig};
use milayo_core::warpscout::{find_warpscout_binary, run_warpscout};
use milayo_core::{MilaEngine, describe_presets};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "milayo",
    version,
    about = "Mila YO — Windows/Desktop anti-censorship daemon (Vela DPI + Autopilot + Smart-DNS + AWG + WARP MASQUE + TG WS + WarpScout)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Mixed proxy bind host (a non-loopback host such as 0.0.0.0 requires --socks-auth)
    #[arg(long, default_value = "127.0.0.1")]
    bind: String,
    /// Preferred mixed proxy TCP port
    #[arg(long, default_value_t = 10808)]
    socks_port: u16,
    /// Credentials for the mixed proxy (`user:password`); mandatory when --bind is non-loopback
    #[arg(long, env = "MILAYO_SOCKS_AUTH")]
    socks_auth: Option<String>,
    /// Local Smart-DNS UDP listen address (pass "off" to disable)
    #[arg(long, default_value = "127.0.0.1:1053")]
    dns: String,
    /// Local Telegram MTProto WS proxy listen address (pass "off" to disable)
    #[arg(long, default_value = "127.0.0.1:1443")]
    tg: String,
    /// Optional fixed 32-char hex MTProto secret for Telegram WS proxy
    #[arg(long)]
    tg_secret: Option<String>,
    /// Optional local Telegram-only SOCKS5 uplink port
    #[arg(long)]
    tg_socks_port: Option<u16>,
    /// Disable runtime auto-fetch of Cloudflare proxy domains for Telegram WS proxy
    #[arg(long)]
    no_tg_default_domains: bool,
    /// Extra CLI flags forwarded to tg-ws-proxy-rs (e.g. "--cf-domain ...")
    #[arg(long)]
    tg_extra: Option<String>,
    /// Local WARP MASQUE SOCKS5 listen address (e.g. "127.0.0.1:10809", or "off" to disable)
    #[arg(long, default_value = "off")]
    masque: String,
    /// Path to WARP MASQUE JSON config
    #[arg(long, default_value = "data/masque-config.json")]
    masque_config: PathBuf,
    /// Use HTTP/2 over TCP for WARP MASQUE (fallback when UDP is blocked)
    #[arg(long)]
    masque_http2: bool,
    /// When HTTP/3 is preferred, probe QUIC first and fall back to HTTP/2 (TCP) automatically
    #[arg(long)]
    masque_auto_fallback: bool,
    /// Custom SNI for WARP MASQUE (e.g. discovered via `milayo warpscout -- find-sni`)
    #[arg(long, default_value = "consumer-masque.cloudflareclient.com")]
    masque_sni: String,
    /// Auto-register WARP MASQUE config if missing
    #[arg(long)]
    masque_auto_register: bool,
    /// Enable Windows system-wide L3 Wintun router (requires Administrator rights)
    #[arg(long)]
    tun: bool,
    /// Windows L3 TUN routing mode: hybrid | dpi | warp | masque (system-wide WARP MASQUE tunnel)
    #[arg(long, default_value = "hybrid")]
    tun_mode: String,
    /// Optional WireGuard / AmneziaWG .conf file for TUN hybrid/warp mode (auto-enrolls WARP if omitted)
    #[arg(long)]
    awg_conf: Option<PathBuf>,
    /// Optional explicit path to signed wintun.dll
    #[arg(long)]
    wintun_dll: Option<PathBuf>,
    /// Extra comma-separated domains forced through WARP Split in TUN hybrid mode
    #[arg(long, value_delimiter = ',')]
    warp_split_domains: Vec<String>,
    /// Extra comma-separated domains bypassed directly without WARP in TUN mode
    #[arg(long, value_delimiter = ',')]
    bypass_domains: Vec<String>,
    /// Automatically configure Windows per-user system HTTP/HTTPS proxy (no UAC needed, restores on exit)
    #[arg(long)]
    system_proxy: bool,
    /// Local HTTP JSON Control API listen address (pass "off" to disable)
    #[arg(long, default_value = "127.0.0.1:17890")]
    api: String,
    /// Bearer token for the control API (`Authorization: Bearer <token>` or `X-MilaYo-Token`)
    #[arg(long, env = "MILAYO_API_TOKEN")]
    api_token: Option<String>,
    /// DPI preset: auto | home | mobile | aggressive16k
    #[arg(long, default_value = "home")]
    preset: String,
    /// Custom ByeDPI/Flowseal DSL strategy (pauses Autopilot auto-overwrite)
    #[arg(long)]
    dsl: Option<String>,
    /// Disable Autopilot screening
    #[arg(long)]
    no_autopilot: bool,
    /// Force fresh canary rescan on startup
    #[arg(long)]
    force_rescan: bool,
    /// Network profile key for ISP triplet caching (`auto` = Wi-Fi SSID or uplink+gateway)
    #[arg(long, default_value = "auto")]
    network_key: String,
    /// ISP ASN tag for triplet caching
    #[arg(long, default_value = "auto")]
    isp_asn: String,
    /// Path to persistent Autopilot triplet store
    #[arg(long, default_value = "data/autopilot-triplets.tsv")]
    store: PathBuf,
    /// Smart-DNS DoH provider: auto | adguard | yandex | cloudflare | quad9 | google | malw | astracat | custom
    #[arg(long, default_value = "auto")]
    dns_provider: String,
    /// Custom DoH URL (when --dns-provider custom)
    #[arg(long, default_value = "")]
    custom_doh_url: String,
    /// AI Smart-DNS DoT SNI front (empty/"auto" = dns.magicdns.ru -> d.webshiftvpn.ru -> dns.bezmezhau.com -> free.pereval.top -> backups)
    #[arg(long, default_value = "")]
    ai_dot_sni: String,
    /// Fallback plain-UDP DNS IP (empty = built-in 1.1.1.1)
    #[arg(long, default_value = "")]
    dns_fallback_ip: String,
    /// Allow AAAA/HTTPS answers and IPv6 inside TUN (disables IPv6 sinkhole)
    #[arg(long)]
    allow_ipv6: bool,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start Mila YO daemon (DPI SOCKS5 + Autopilot + Smart-DNS + TG WS + optional WARP MASQUE + HTTP API)
    Run(Box<RunArgs>),

    /// List built-in Vela DPI presets and their equivalent ByeDPI/Flowseal DSL cascades
    Presets,

    /// Run a live canary test for a custom ByeDPI/Flowseal DSL strategy
    DslTest {
        /// ByeDPI/Flowseal strategy string (e.g. "-r1+s -s0+s -s0+sm")
        strategy: String,
        /// Timeout in milliseconds
        #[arg(long, default_value_t = 12_000)]
        timeout_ms: u64,
        /// Simulate mobile profile
        #[arg(long)]
        mobile: bool,
    },

    /// Register a fresh Cloudflare WARP WireGuard/AWG identity via SNI-less TLS 1.3
    AwgEnroll {
        /// Device model label sent to Cloudflare registration API
        #[arg(long, default_value = "Windows Desktop")]
        device_model: String,
        /// Optional output JSON file path
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Test a WireGuard / AmneziaWG .conf file or auto-enrolled WARP handshake RTT
    AwgProbe {
        /// Path to WireGuard / AmneziaWG .conf file (if omitted, enrolls fresh temporary WARP identity)
        #[arg(long)]
        conf: Option<PathBuf>,
        /// Optional endpoint override (ip:port)
        #[arg(long)]
        endpoint: Option<SocketAddr>,
        /// Probe timeout in milliseconds
        #[arg(long, default_value_t = 6_000)]
        timeout_ms: u64,
    },

    /// Register a fresh Cloudflare WARP MASQUE (ECDSA P-256) account and save config.json
    MasqueRegister {
        /// Output path for MASQUE JSON config
        #[arg(long, default_value = "data/masque-config.json")]
        out: PathBuf,
        /// Device name registered in Cloudflare WARP
        #[arg(long, default_value = "Mila YO")]
        name: String,
    },

    /// Run standalone Cloudflare WARP MASQUE (HTTP/3 or HTTP/2) SOCKS5 proxy
    MasqueSocks {
        /// Local SOCKS5 bind address
        #[arg(long, default_value = "127.0.0.1:10809")]
        bind: SocketAddr,
        /// Path to MASQUE JSON config
        #[arg(long, default_value = "data/masque-config.json")]
        config: PathBuf,
        /// Auto-register config if missing
        #[arg(long)]
        auto_register: bool,
        /// Use HTTP/2 over TCP instead of HTTP/3 QUIC
        #[arg(long)]
        http2: bool,
        /// Probe QUIC first and automatically fall back to HTTP/2 (TCP) when UDP is blocked
        #[arg(long)]
        auto_fallback: bool,
        /// Custom SNI address (e.g. from warpscout find-sni)
        #[arg(long, default_value = "consumer-masque.cloudflareclient.com")]
        sni: String,
        /// Explicit endpoint override (ip:port)
        #[arg(long)]
        endpoint: Option<SocketAddr>,
    },

    /// Run standalone Telegram MTProto WebSocket proxy
    TgProxy {
        /// Local MTProto bind address
        #[arg(long, default_value = "127.0.0.1:1443")]
        bind: SocketAddr,
        /// Optional 32-char hex secret
        #[arg(long)]
        secret: Option<String>,
        /// Optional local Telegram-only SOCKS5 port
        #[arg(long)]
        socks_port: Option<u16>,
        /// Disable runtime auto-fetch of Cloudflare proxy domains
        #[arg(long)]
        no_default_domains: bool,
        /// Extra CLI flags forwarded to tg-ws-proxy-rs
        #[arg(long)]
        extra: Option<String>,
    },

    /// Diagnose local components (Smart-DNS, Wintun, WarpScout, saved configs)
    Doctor {
        /// Skip live DNS probes (offline local check only)
        #[arg(long)]
        offline: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Path to MASQUE config to check
        #[arg(long, default_value = "data/masque-config.json")]
        masque_config: PathBuf,
        /// Path to Autopilot triplet store to check
        #[arg(long, default_value = "data/autopilot-triplets.tsv")]
        store: PathBuf,
    },

    /// Parallel 1-click channel probe across DPI (YouTube), WARP AWG (UDP), and WARP MASQUE (H3/H2)
    Probe {
        /// Optional WireGuard / AmneziaWG .conf file to probe instead of auto-enrolled WARP
        #[arg(long)]
        awg_conf: Option<PathBuf>,
        /// Optional custom DPI strategy to test
        #[arg(long)]
        dsl: Option<String>,
        /// Custom SNI host for MASQUE TLS probe
        #[arg(long, default_value = "consumer-masque.cloudflareclient.com")]
        sni: String,
        /// Use mobile DPI profile
        #[arg(long)]
        mobile: bool,
        /// Cache/reuse the WARP AWG identity at this path instead of enrolling a new one every run
        #[arg(long)]
        warp_identity: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// List built-in DPI strategies (or fetch the remote proxytest_strategies.list catalog)
    Strategies {
        /// Fetch the remote ByeByeDPI catalog (jsDelivr -> GitHub fallback) instead of built-ins
        #[arg(long)]
        remote: bool,
        /// Custom HTTPS URL of a remote strategy catalog (implies --remote)
        #[arg(long)]
        url: Option<String>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Batch-test catalog strategies with the real Vela canary probe and rank the best ones
    BatchTest {
        /// Test the remote ByeByeDPI catalog instead of built-ins
        #[arg(long)]
        remote: bool,
        /// Custom HTTPS URL of a remote strategy catalog (implies --remote)
        #[arg(long)]
        url: Option<String>,
        /// Maximum number of strategies to test (0 = all, up to 120)
        #[arg(long, default_value_t = 0)]
        limit: usize,
        /// Per-strategy probe timeout in milliseconds
        #[arg(long, default_value_t = 5000)]
        timeout_ms: u64,
        /// Probe in parallel (1..=8)
        #[arg(long, default_value_t = 4)]
        concurrency: usize,
        /// Use mobile DPI profile
        #[arg(long)]
        mobile: bool,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Read-only WinDivert self-test (optional LGPL driver staged by scripts/fetch-windivert.ps1)
    WindivertSelftest {
        /// Directory containing WinDivert.dll and WinDivert64.sys
        #[arg(long, default_value = "tools/windivert/runtime")]
        dir: PathBuf,
        /// Sniff duration in milliseconds
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },

    /// Delegate endpoint scanning / junk / SNI discovery to local warpscout.exe
    Warpscout {
        /// Explicit path to warpscout.exe
        #[arg(long)]
        bin: Option<PathBuf>,
        /// Arguments forwarded directly to warpscout (e.g. -- scan, -- find-junk, -- find-sni)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    if milayo_core::guard::run_watchdog_from_args() {
        return Ok(());
    }
    milayo_core::init_crypto();

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => {
            let RunArgs {
                bind,
                socks_port,
                socks_auth,
                dns,
                tg,
                tg_secret,
                tg_socks_port,
                no_tg_default_domains,
                tg_extra,
                masque,
                masque_config,
                masque_http2,
                masque_auto_fallback,
                masque_sni,
                masque_auto_register,
                tun,
                tun_mode,
                awg_conf,
                wintun_dll,
                warp_split_domains,
                bypass_domains,
                system_proxy,
                api,
                api_token,
                preset,
                dsl,
                no_autopilot,
                force_rescan,
                network_key,
                isp_asn,
                store,
                dns_provider,
                custom_doh_url,
                ai_dot_sni,
                dns_fallback_ip,
                allow_ipv6,
            } = *args;
            let socks_auth = parse_proxy_auth(socks_auth.as_deref())?;
            let tun_masque = tun && tun_mode.trim().eq_ignore_ascii_case("masque");
            let tun_mode_effective = if tun_masque {
                "dpi".to_owned()
            } else {
                tun_mode.clone()
            };
            let dns_bind_addr = parse_opt_addr(&dns).context("invalid --dns address")?;
            let api_bind_addr = parse_opt_addr(&api).context("invalid --api address")?;
            let tg_proxy = parse_opt_addr(&tg)
                .context("invalid --tg address")?
                .map(|bind_addr| TgProxyConfig {
                    bind_addr,
                    secret: tg_secret,
                    socks_port: tg_socks_port,
                    default_domains: !no_tg_default_domains,
                    extra_args: tg_extra,
                });
            let mut masque_bind = parse_opt_addr(&masque).context("invalid --masque address")?;
            if tun_masque && masque_bind.is_none() {
                masque_bind = Some(
                    "127.0.0.1:10809"
                        .parse()
                        .expect("valid default masque bind"),
                );
            }
            let masque_cfg = masque_bind.map(|bind_addr| MasqueServerConfig {
                bind_addr,
                config_path: masque_config,
                auto_register: masque_auto_register || tun_masque,
                use_http2: masque_http2,
                auto_fallback: masque_auto_fallback || tun_masque,
                sni_address: masque_sni,
                ..MasqueServerConfig::default()
            });

            let bypass_domains_clone = bypass_domains.clone();
            #[cfg(windows)]
            let tun_cfg = if tun {
                Some(TunWinConfig {
                    mode: TunMode::parse(&tun_mode_effective)?,
                    wintun_dll,
                    awg_conf,
                    custom_warp_split_domains: warp_split_domains,
                    custom_bypass_domains: bypass_domains,
                    ..TunWinConfig::default()
                })
            } else {
                None
            };
            #[cfg(not(windows))]
            if tun {
                let _ = (
                    tun_mode_effective,
                    awg_conf,
                    wintun_dll,
                    warp_split_domains,
                    bypass_domains,
                );
                anyhow::bail!(
                    "--tun is currently implemented for Windows (Wintun); macOS/Linux utun support is planned"
                );
            }

            let api_has_token = api_token.as_deref().is_some_and(|t| !t.trim().is_empty());
            let cfg = MilaConfig {
                socks_bind_host: bind,
                socks_port,
                socks_auth,
                dns_bind_addr,
                api_bind_addr,
                api_token,
                tg_proxy,
                masque: masque_cfg,
                #[cfg(windows)]
                tun: tun_cfg,
                #[cfg(windows)]
                system_proxy,
                dpi_preset: preset,
                custom_dsl: dsl,
                autopilot_enabled: !no_autopilot,
                force_rescan,
                network_key,
                isp_asn,
                store_path: store,
                dns_provider,
                custom_doh_url,
                ai_dot_sni,
                dns_fallback_ip,
                suppress_aaaa: !allow_ipv6,
                bypass_domains: bypass_domains_clone,
                ..MilaConfig::default()
            };

            let engine = MilaEngine::new(cfg);
            let endpoints = engine.start().await?;
            println!("Mila YO running:");
            println!(
                "  Local Proxy: http://{} (HTTP/SOCKS5/SOCKS4a)",
                endpoints.socks_addr
            );
            if let Some(d) = endpoints.dns_addr {
                println!("  Smart-DNS  : udp://{d}");
            }
            if let Some(tg) = endpoints.tg_info {
                println!("  TG WS Proxy: {} ({})", tg.listen_addr, tg.tg_link);
                if let Some(s) = tg.socks_addr {
                    println!("  TG SOCKS5  : socks5://{s}");
                }
            }
            if let Some(m) = endpoints.masque_addr {
                println!("  WARP MASQUE: socks5://{m}");
            }
            if let Some(t) = endpoints.tun_summary {
                println!("  System TUN : {t}");
            }
            if let Some(sp) = endpoints.system_proxy_addr {
                println!("  Win Proxy  : {sp} (restores automatically on exit)");
            }
            if let Some(a) = endpoints.api_addr {
                if api_has_token {
                    println!("  Control API: http://{a}/status (Bearer token required)");
                } else {
                    println!("  Control API: http://{a}/status");
                }
            }
            if let Some(ws) = find_warpscout_binary(None) {
                println!("  WarpScout  : {}", ws.display());
            }
            println!("Press Ctrl+C to stop.");

            tokio::signal::ctrl_c().await?;
            info!("Shutdown signal received");
            engine.stop().await;
        }

        Commands::Presets => {
            for (name, preset, dsl) in describe_presets() {
                println!("[{name}] ({})", preset.as_str());
                println!("  {dsl}\n");
            }
        }

        Commands::DslTest {
            strategy,
            timeout_ms,
            mobile,
        } => {
            let cfg = MilaConfig {
                dpi_preset: if mobile { "mobile" } else { "home" }.to_owned(),
                tg_proxy: None,
                ..MilaConfig::default()
            };
            let engine = MilaEngine::new(cfg);
            let raw_json = tokio::task::spawn_blocking(move || {
                engine.probe_dsl_blocking(&strategy, timeout_ms)
            })
            .await?;
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw_json) {
                println!("{}", serde_json::to_string_pretty(&val)?);
            } else {
                println!("{raw_json}");
            }
        }

        Commands::AwgEnroll { device_model, out } => {
            let identity = vela_awg::enroll_warp_account(&device_model)
                .await
                .map_err(|e| anyhow::anyhow!("WARP enroll failed: {e}"))?;
            let json = identity.to_json_string();
            if let Some(path) = out {
                if let Some(parent) = path.parent()
                    && !parent.as_os_str().is_empty()
                {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, &json)?;
                println!("Saved WARP identity to {}", path.display());
            } else {
                println!("{json}");
            }
        }

        Commands::AwgProbe {
            conf,
            endpoint,
            timeout_ms,
        } => {
            let mut awg_cfg = if let Some(path) = conf {
                let mut parsed = parse_awg_conf_file(&path)?;
                if endpoint.is_none() {
                    resolve_awg_endpoints(&mut parsed).await?;
                }
                println!(
                    "Loaded {} (Jc={}, Jmin={}, Jmax={}, S1={}, S2={}, I-pkts={})",
                    path.display(),
                    parsed.config.jc,
                    parsed.config.jmin,
                    parsed.config.jmax,
                    parsed.config.s1,
                    parsed.config.s2,
                    parsed.config.custom_i_packets.len()
                );
                parsed.config
            } else {
                println!("No --conf provided; enrolling temporary Cloudflare WARP identity...");
                let id = vela_awg::enroll_warp_account("Windows Desktop")
                    .await
                    .map_err(|e| anyhow::anyhow!("WARP enroll failed: {e}"))?;
                build_warp_config_from_identity(&id, Vec::new())?
            };

            if let Some(ep) = endpoint {
                awg_cfg.endpoints = vec![ep];
            }

            match vela_awg::probe_awg_handshake(&awg_cfg, Duration::from_millis(timeout_ms)).await {
                Ok((winner, rtt_ms)) => {
                    println!("AWG Handshake OK: endpoint={winner} rtt={rtt_ms} ms");
                }
                Err(err) => {
                    anyhow::bail!("AWG Handshake failed: {err}");
                }
            }
        }

        Commands::MasqueRegister { out, name } => {
            let cfg = register_masque_account(&out, "PC", "en_US", Some(&name)).await?;
            println!("Saved WARP MASQUE config to {}", out.display());
            println!("  IPv4       : {}", cfg.ipv4);
            println!("  IPv6       : {}", cfg.ipv6);
            println!("  Endpoint V4: {}", cfg.endpoint_v4);
            println!("  Endpoint H2: {}", cfg.endpoint_h2_v4);
        }

        Commands::MasqueSocks {
            bind,
            config,
            auto_register,
            http2,
            auto_fallback,
            sni,
            endpoint,
        } => {
            let srv = MasqueSocksServer::start(&MasqueServerConfig {
                bind_addr: bind,
                config_path: config,
                auto_register,
                use_http2: http2,
                auto_fallback,
                sni_address: sni,
                endpoint_override: endpoint,
                ..MasqueServerConfig::default()
            })
            .await?;
            println!(
                "WARP MASQUE SOCKS5 listening on socks5://{}",
                srv.bind_addr()
            );
            println!("Press Ctrl+C to stop.");
            tokio::signal::ctrl_c().await?;
            srv.stop().await;
        }

        Commands::TgProxy {
            bind,
            secret,
            socks_port,
            no_default_domains,
            extra,
        } => {
            let srv = TgWsProxyServer::start(&TgProxyConfig {
                bind_addr: bind,
                secret,
                socks_port,
                default_domains: !no_default_domains,
                extra_args: extra,
            })
            .await?;
            if let Some(info) = srv.info() {
                println!("Telegram MTProto WS proxy running:");
                println!("  Listen: {}", info.listen_addr);
                println!("  Link  : {}", info.tg_link);
                if let Some(s) = info.socks_addr {
                    println!("  SOCKS5: socks5://{s}");
                }
            }
            println!("Press Ctrl+C to stop.");
            tokio::signal::ctrl_c().await?;
            srv.stop().await;
        }

        Commands::Doctor {
            offline,
            json,
            masque_config,
            store,
        } => {
            let report = run_doctor(&masque_config, &store, !offline).await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("Mila YO v{} — Diagnostics", report.version);
                println!(
                    "  wintun.dll      : {}",
                    report.wintun_dll.as_deref().unwrap_or("not found")
                );
                println!(
                    "  warpscout.exe   : {}",
                    report.warpscout_exe.as_deref().unwrap_or("not found")
                );
                println!(
                    "  MASQUE config   : {}",
                    if report.masque_config_exists {
                        "present"
                    } else {
                        "not registered yet (auto-registers on demand)"
                    }
                );
                println!(
                    "  Autopilot cache : {}",
                    if report.autopilot_store_exists {
                        "present"
                    } else {
                        "empty (populates on first run)"
                    }
                );
                if !report.dns_probes.is_empty() {
                    println!("\nSmart-DNS live probes (out-of-the-box, zero registration):");
                    for p in &report.dns_probes {
                        let status = if p.ok { "OK" } else { "FAIL" };
                        let ips: Vec<String> = p.ips.iter().map(ToString::to_string).collect();
                        println!(
                            "  [{status}] {:<20} ({:<14}) {:>4} ms -> {}",
                            p.domain,
                            p.category,
                            p.elapsed_ms,
                            if ips.is_empty() {
                                "-".to_owned()
                            } else {
                                ips.join(", ")
                            }
                        );
                    }
                }
            }
        }

        Commands::Probe {
            awg_conf,
            dsl,
            sni,
            mobile,
            warp_identity,
            json,
        } => {
            let report = run_network_probe(NetworkProbeOptions {
                is_mobile: mobile,
                dpi_strategy: dsl,
                awg_conf,
                masque_sni: sni,
                warp_identity_path: warp_identity,
            })
            .await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let fmt_ch = |name: &str, ch: &milayo_core::network_probe::ProbeChannelStatus| {
                    let badge = if ch.ok { "OK  " } else { "FAIL" };
                    println!(
                        "  [{badge}] {:<14} {:>4} ms  ({})",
                        name, ch.rtt_ms, ch.detail
                    );
                };
                println!("Mila YO Channel Probe ({} ms):", report.elapsed_ms);
                fmt_ch("DPI YouTube", &report.dpi);
                fmt_ch("WARP AWG UDP", &report.awg);
                fmt_ch("WARP MASQUE", &report.masque);
                println!(
                    "\nRecommended mode: {} (masque_http2={})",
                    report.recommended_mode.as_deref().unwrap_or("none"),
                    report.recommend_masque_http2
                );
                println!("Reason: {}", report.reason_ru);
            }
        }

        Commands::Strategies { remote, url, json } => {
            let use_remote = remote || url.is_some();
            let entries: Vec<milayo_core::strategy_catalog::StrategyTemplate> = if use_remote {
                let catalog = milayo_core::strategy_catalog::fetch_remote_catalog(url)
                    .await
                    .map_err(|e| anyhow::anyhow!("remote strategy catalog failed: {e}"))?;
                eprintln!(
                    "Loaded {} strategies from {}",
                    catalog.entries.len(),
                    catalog.source_url
                );
                catalog.entries
            } else {
                milayo_core::strategy_catalog::builtin_templates()
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                for (i, t) in entries.iter().enumerate() {
                    let warn = if t.windows_warnings.is_empty() {
                        String::new()
                    } else {
                        format!("  [Windows: {} нюанс(ов)]", t.windows_warnings.len())
                    };
                    println!("{:2}. {} ({}){warn}", i + 1, t.name, t.id);
                    println!("    {}", t.description);
                    println!("    {}", t.dsl);
                }
            }
        }

        Commands::BatchTest {
            remote,
            url,
            limit,
            timeout_ms,
            concurrency,
            mobile,
            json,
        } => {
            let use_remote = remote || url.is_some();
            let mut entries: Vec<String> = if use_remote {
                let catalog = milayo_core::strategy_catalog::fetch_remote_catalog(url.clone())
                    .await
                    .map_err(|e| anyhow::anyhow!("remote strategy catalog failed: {e}"))?;
                eprintln!(
                    "Loaded {} strategies from {}",
                    catalog.entries.len(),
                    catalog.source_url
                );
                catalog.entries.into_iter().map(|t| t.dsl).collect()
            } else {
                milayo_core::strategy_catalog::builtin_templates()
                    .into_iter()
                    .map(|t| t.dsl)
                    .collect()
            };
            if limit > 0 && entries.len() > limit {
                entries.truncate(limit);
            }
            let report = milayo_core::strategy_batch::run_batch_test(
                milayo_core::strategy_batch::BatchTestOptions {
                    strategies: entries,
                    mobile,
                    timeout_ms,
                    concurrency,
                },
            )
            .await;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Batch tested {} strategies: {} OK in {} ms",
                    report.tested, report.ok_count, report.elapsed_ms
                );
                for (rank, r) in report.results.iter().take(10).enumerate() {
                    let badge = if r.ok { "OK  " } else { "FAIL" };
                    let warn = if r.windows_warnings.is_empty() {
                        String::new()
                    } else {
                        format!(" [Windows caveats: {}]", r.windows_warnings.len())
                    };
                    println!(
                        "{:2}. [{badge}] score={:.1} hs={}ms {}/{} rtt={}ms{warn}  {}",
                        rank + 1,
                        r.score,
                        r.handshake_ms,
                        r.domains_passed,
                        r.domains_total,
                        r.rtt_ms,
                        r.dsl
                    );
                }
                match &report.best_dsl {
                    Some(dsl) => println!("\nBest strategy:\n  {dsl}"),
                    None => println!("\nNo strategy passed the canary probe."),
                }
            }
        }

        Commands::WindivertSelftest {
            dir,
            timeout_ms,
            json,
        } => {
            #[cfg(windows)]
            {
                let report = tokio::task::spawn_blocking(move || {
                    milayo_core::windivert::run_selftest(&dir, timeout_ms)
                })
                .await
                .map_err(|e| anyhow::anyhow!("selftest task panicked: {e}"))?
                .map_err(|e| anyhow::anyhow!(e))?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "WinDivert self-test OK: captured {} packets ({} bytes) in {} ms via {} ({})",
                        report.packets,
                        report.bytes,
                        report.elapsed_ms,
                        report.dll_path,
                        report.filter
                    );
                }
            }
            #[cfg(not(windows))]
            {
                let _ = (dir, timeout_ms, json);
                anyhow::bail!("WinDivert is Windows-only");
            }
        }

        Commands::Warpscout { bin, args } => {
            let fwd = if args.is_empty() {
                vec!["--help".to_owned()]
            } else {
                args
            };
            let res = run_warpscout(bin.as_deref(), &fwd, None).await?;
            if !res.stdout.is_empty() {
                print!("{}", res.stdout);
            }
            if !res.stderr.is_empty() {
                eprint!("{}", res.stderr);
            }
            if res.exit_code != 0 {
                std::process::exit(res.exit_code);
            }
        }
    }

    Ok(())
}

fn parse_opt_addr(raw: &str) -> Result<Option<SocketAddr>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return Ok(None);
    }
    Ok(Some(trimmed.parse::<SocketAddr>()?))
}

fn parse_proxy_auth(raw: Option<&str>) -> Result<Option<milayo_core::config::ProxyAuth>> {
    let Some(raw) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Some((username, password)) = raw.split_once(':') else {
        anyhow::bail!("--socks-auth must be in `user:password` format");
    };
    if username.trim().is_empty() || password.is_empty() {
        anyhow::bail!("--socks-auth requires a non-empty username and password");
    }
    Ok(Some(milayo_core::config::ProxyAuth {
        username: username.trim().to_owned(),
        password: password.to_owned(),
    }))
}
