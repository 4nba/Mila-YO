# Mila YO

Clean-room Windows / Desktop anti-censorship suite (**100% MIT open-source**, zero proprietary `.so` blobs, zero registration required) combining:

- **`VelaMirel` Rust core** — cascade TCP/UDP DPI desynchronizer, deterministic Autopilot with ISP/ASN caching, Smart-DNS (DoH/DoT, AI Smart-DNS, Game Smart-DNS, YouTube EU no-ECS), pure-Rust WireGuard/AmneziaWG (`Jc`/`Jmin`/`Jmax`/`S1`/`S2`/`H1..H4`/`I1..I5`), and `smoltcp` L3/L4 TUN router.
- **`usque-rs`** — Cloudflare WARP MASQUE over HTTP/3 (QUIC) and HTTP/2 (TCP fallback when UDP is blocked).
- **`tg-ws-proxy-rs`** — Telegram MTProto WebSocket + SOCKS5 bridge with automatic Cloudflare domain updates.
- **Windows L3 Wintun Hybrid Router** — system-wide traffic interception via signed `wintun.dll` with Winsock `IP_UNICAST_IF` loop protection and crash-safe `store=active` split-default routes.

---

## Install on Another PC (No Rust / No Build Needed)

1. Download **`milayo-vX.Y.Z-windows-x86_64.zip`** from **GitHub Releases** and extract it to any folder (for example, `C:\MilaYO\`).
2. **Option A — User-space mode (no Administrator rights needed):**
   - Double-click **`start-milayo.cmd`** (or run `milayo.exe run`).
   - Point your browser/system proxy to `socks5://127.0.0.1:10808`, Telegram to the printed `tg://proxy?...` link, and optional DNS to `127.0.0.1:1053`.
3. **Option B — System-wide L3 Hybrid mode (all apps automatically):**
   - Place signed **`wintun.dll`** (64-bit, from `wintun.net` or an existing WireGuard/AmneziaVPN/Tailscale install) next to `milayo.exe`.
   - Double-click **`start-milayo-tun-admin.cmd`** (auto-elevates to Administrator).
   - YouTube & fast traffic go through DPI directly, blocked services & Telegram VoIP go through auto-enrolled Cloudflare WARP AWG, and Russian domestic sites stay direct. Press `Ctrl+C` to stop and restore routes.

---

## CLI Quick Reference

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

# Share DPI SOCKS5 across LAN
.\milayo.exe run --bind 0.0.0.0 --socks-port 10808

# Standalone utilities
.\milayo.exe presets
.\milayo.exe dsl-test "-r1+s -s0+s -s0+sm"
.\milayo.exe awg-enroll --out data/warp-awg.json
.\milayo.exe awg-probe --conf C:\path\to\profile.conf
.\milayo.exe masque-register --out data/masque-config.json
.\milayo.exe masque-socks --bind 127.0.0.1:10809 --auto-register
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

# 3. Test & build release binary
cargo test --workspace
cargo build --release
```

To check or pull upstream updates (`VelaMirel`, `usque-rs`, `tg-ws-proxy-rs`), reapply patches, run tests, and rebuild `dist\milayo.exe`:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\update-upstreams.ps1 -CheckOnly
powershell -ExecutionPolicy Bypass -File .\scripts\update-upstreams.ps1
```

## HTTP Control API (`127.0.0.1:17890`)

- `GET /health` — liveness check
- `GET /status` — combined DPI, Autopilot, Smart-DNS, Telegram WS Proxy, WARP MASQUE, System TUN, and WarpScout JSON telemetry
- `POST /autopilot/rescan` — force fresh canary screening
- `POST /dpi/dsl` — hot-swap manual ByeDPI/Flowseal DSL strategy (empty body returns to Autopilot)
