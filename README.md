# Mila YO

Clean-room Windows / Desktop anti-censorship suite (**100% MIT open-source**, zero proprietary `.so` blobs, zero registration required) with a native **Tauri 2 desktop UI (`MilaYO.exe`)** and standalone CLI (`milayo.exe`), combining:

- **`VelaMirel` Rust core** — cascade TCP/UDP DPI desynchronizer, deterministic Autopilot with ISP/ASN caching, Smart-DNS (DoH/DoT, AI Smart-DNS, Game Smart-DNS, YouTube EU no-ECS), pure-Rust WireGuard/AmneziaWG (`Jc`/`Jmin`/`Jmax`/`S1`/`S2`/`H1..H4`/`I1..I5`), and `smoltcp` L3/L4 TUN router.
- **`usque-rs`** — Cloudflare WARP MASQUE over HTTP/3 (QUIC) and HTTP/2 (TCP fallback when UDP is blocked).
- **`tg-ws-proxy-rs`** — Telegram MTProto WebSocket + SOCKS5 bridge with automatic Cloudflare domain updates.
- **Windows L3 Wintun Hybrid Router** — system-wide traffic interception via signed `wintun.dll` with Winsock `IP_UNICAST_IF` loop protection and crash-safe `store=active` split-default routes.

---

## Install on Another PC (No Rust / No Build Needed)

1. Download **`milayo-v0.3.0-windows-x86_64.zip`** from **GitHub Releases** and extract it to any folder (for example, `C:\MilaYO\`).
2. **Run `MilaYO.exe`** (native window + system tray, no console window):
   - **Local Proxy mode (default, no Administrator rights):** click **Подключить** — starts SOCKS5 DPI (`127.0.0.1:10808`), Smart-DNS (`127.0.0.1:1053`), and Telegram WS (`127.0.0.1:1443`), and optionally sets Windows per-user system SOCKS5 proxy automatically (restoring previous settings on stop/exit).
   - **1-Click Channel Probe (`Тест каналов`):** measures live RTT across `DPI · YouTube`, `WARP AWG · UDP`, and `WARP MASQUE (H3/H2)` in parallel and recommends the best mode for your ISP.
   - **System-wide L3 Hybrid mode (all apps automatically):** place signed 64-bit **`wintun.dll`** (from `wintun.net` or an existing WireGuard / AmneziaVPN / Tailscale install) next to `MilaYO.exe`, switch to **Системный TUN (весь ПК)**, and click **Перезапустить от имени администратора**. All outbound sockets (`vela-dpi`, `vela-dns`, `vela-awg`, `usque-masque`) are protected against loops via Winsock `IP_UNICAST_IF`.
   - Closing the window hides Mila YO to the system tray without interrupting active connections; right-click the tray icon to disconnect or exit cleanly.

---

## CLI Quick Reference (`milayo-cli.exe`)

```powershell
# Self-diagnostics (checks wintun.dll, warpscout, and live out-of-the-box Smart-DNS)
.\milayo.exe doctor

# Standard daemon (DPI SOCKS5 :10808 + Smart-DNS :1053 + TG WS :1443 + Control API :17890)
.\milayo.exe run

# System-wide Windows L3 Hybrid TUN (DPI + Smart-DNS + TG WS + WARP AWG)
.\milayo.exe run --tun --tun-mode hybrid

# System-wide L3 TUN with your own AmneziaWG / WireGuard .conf
.\milayo.exe run --tun --tun-mode warp --awg-conf C:\path\to\profile.conf

# Enable embedded WARP MASQUE SOCKS5 on :10809 (HTTP/3 or --masque-http2 TCP fallback)
.\milayo.exe run --masque 127.0.0.1:10809 --masque-auto-register
.\milayo.exe run --masque 127.0.0.1:10809 --masque-http2 --masque-auto-register

# Standalone utilities
.\milayo.exe presets
.\milayo.exe dsl-test "-r1+s -s0+s -s0+sm"
.\milayo.exe awg-enroll --out data/warp-awg.json
.\milayo.exe awg-probe --conf C:\path\to\profile.conf
.\milayo.exe masque-register --out data/masque-config.json
.\milayo.exe tg-proxy --bind 127.0.0.1:1443
```

---

## Building From Source & Syncing Upstreams

```powershell
# 1. Clone repo
gh repo clone 4nba/Mila-YO
cd Mila-YO

# 2. Bootstrap upstream MIT repositories and apply local patches (h3 + Windows socket protector)
powershell -ExecutionPolicy Bypass -File .\scripts\update-upstreams.ps1 -PrepareOnly

# 3. Build frontend UI (React + TypeScript)
cd ui
npm ci
npm run build
cd ..

# 4. Test & build release binaries (MilaYO.exe + milayo.exe)
cargo test --workspace
cargo build --release -p milayo-desktop -p milayo-cli
```

## HTTP Control API (`127.0.0.1:17890`)

- `GET /health` — liveness check
- `GET /status` — combined DPI, Autopilot, Smart-DNS, Telegram WS Proxy, WARP MASQUE, System TUN, and WarpScout JSON telemetry
- `POST /autopilot/rescan` — force fresh canary screening
- `POST /dpi/dsl` — hot-swap manual ByeDPI/Flowseal DSL strategy (empty body returns to Autopilot)
