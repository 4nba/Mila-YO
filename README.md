# Mila YO

Clean-room Windows / Desktop anti-censorship suite (**100% MIT open-source**, zero proprietary `.so` blobs, zero registration required) with a native **Tauri 2 desktop UI (`MilaYO.exe`)** and standalone CLI (`milayo-cli.exe`), combining:

- **`VelaMirel` Rust core** — cascade TCP/UDP DPI desynchronizer, deterministic Autopilot with per-network (Wi-Fi SSID / uplink+gateway) ISP caching, Smart-DNS (DoH/DoT, AI Smart-DNS, Game Smart-DNS, YouTube EU no-ECS), pure-Rust WireGuard/AmneziaWG (`Jc`/`Jmin`/`Jmax`/`S1`/`S2`/`H1..H4`/`I1..I5`), and `smoltcp` L3/L4 TUN router.
- **`usque-rs`** — Cloudflare WARP MASQUE over HTTP/3 (QUIC) with automatic HTTP/2 (TCP) fallback when UDP is blocked.
- **`tg-ws-proxy-rs`** — Telegram MTProto WebSocket + SOCKS5 bridge with automatic Cloudflare domain updates.
- **Windows L3 Wintun Hybrid Router** — system-wide IPv4 **and IPv6 sinkhole** interception via Authenticode-verified `wintun.dll`, Winsock `IP_UNICAST_IF` loop protection, crash-safe `store=active` split-default routes, catch-all NRPT Smart-DNS rule (no DNS leaks via the physical adapter), and a guard watchdog that restores proxy/NRPT/routes after an abnormal exit.

Upstream commits are pinned in `scripts/upstream-pins.json`; third-party licenses are listed in `THIRD-PARTY-NOTICES.md`.

---

## Install on Another PC (No Rust / No Build Needed)

1. Download the latest **`milayo-v*-windows-x86_64.zip`** (and verify `SHA256SUMS.txt` / `.sha256`) from **GitHub Releases** and extract it to any folder (for example, `C:\MilaYO\`).
2. **Run `MilaYO.exe`** (native window + system tray, no console window, single instance):
   - **Local Proxy mode (default, no Administrator rights):** click **Подключить** — starts a unified **HTTP CONNECT + HTTP + SOCKS5 + SOCKS4a** local proxy (`127.0.0.1:10808`) backed by built-in **Smart-DNS** (AI Smart-DNS + YouTube EU no-ECS DoH) and DPI desync (or WARP MASQUE), plus Smart-DNS UDP/TCP (`127.0.0.1:1053`) and Telegram WS (`127.0.0.1:1443`). **AI Smart-DNS** (as in the original VelaMirel, expanded) resolves Gemini, Antigravity (`antigravity.google`, `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`), AI Studio (`aistudio.google.com`, `ai.studio`), NotebookLM, ChatGPT, Claude, Grok and the other AI domains through an SNI-proxy cascade: `dns.magicdns.ru` (DoT) → `d.webshiftvpn.ru` (DoT) → `dns.bezmezhau.com` (DoT) → `free.pereval.top` (DoT) → `dns.wlrus.cfd` / `dns.zapret.moe` (DoH); the domain resolves to the proxy IP and TLS goes there directly with the original SNI, so the connection exits from a non-RU country (Cloudflare WARP/MASQUE and AWG exit with `loc=RU`, which Google still treats as Russia; MagicDNS-first also avoids Google's `/sorry` anti-bot page that the shared webshift IP sometimes returns). Default `ai_dot_sni = auto` uses this cascade; any custom DoT/DoH SNI front (such as `dns.malw.link`) can be set explicitly in Smart-DNS tuning. Automatically configures the Windows per-user HTTP/HTTPS proxy for browsers; the previous settings are restored on stop/exit and by the **guard watchdog** (`--guard-watchdog`) if the process is killed or crashes. The next launch also recovers any leftover state.
   - **WARP MASQUE** works both in Local Proxy mode and as a **system-wide L3 TUN tunnel** (`Wintun raw IP <-> usque TunnelSupervisor`, adapter `MilaYO-Masque`, split-default on-link routes, DNS `1.1.1.1` / `2606:4700:4700::1111` via NRPT, guard-watchdog cleanup). Registration automatically falls back to an **SNI-less Zero-Trust transport** when `api.cloudflareclient.com` is SNI-blocked. If the default SNI `consumer-masque.cloudflareclient.com` is blocked by your ISP, Mila YO automatically probes and switches to `www.cloudflare.com` (same endpoint and pinned WARP key). HTTP/3 is preferred; the HTTP/2 (TCP) fallback is patched for connection-level flow control (`patches/usque-h2-flow-control.patch`) and verified live.
   - **LAN sharing (`Раздавать mixed-прокси в локальную сеть`):** binds only the mixed proxy to `0.0.0.0` and **requires a username/password** (SOCKS5 RFC 1929 / HTTP Basic; SOCKS4a is disabled while auth is on). Smart-DNS, Telegram WS and MASQUE stay on `127.0.0.1`.
   - **1-Click Channel Probe (`Тест каналов`):** measures live RTT across `DPI · YouTube`, `WARP AWG · UDP`, and `WARP MASQUE (H3/H2)` in parallel, caches the reusable WARP AWG identity in the data directory, and recommends the best mode for your ISP.
   - **System-wide L3 Hybrid mode (all apps automatically):** place a **signed** 64-bit **`wintun.dll`** (from wintun.net, WireGuard, AmneziaVPN or Tailscale) next to `MilaYO.exe`; its Authenticode signature is verified with `WinVerifyTrust` before loading (unsigned/tampered DLLs are rejected). Switch to **Системный TUN (весь ПК)** and click **Перезапустить от имени администратора**. All outbound sockets (`vela-dpi`, `vela-dns`, `vela-awg`, `usque-masque`) are protected against loops via Winsock `IP_UNICAST_IF`; IPv4 routes `0.0.0.0/1`, `128.0.0.0/1` and IPv6 sinkhole routes `::/1`, `8000::/1` keep all traffic inside Wintun, and a catch-all NRPT rule routes Windows DNS Client exclusively to the virtual Smart-DNS (`192.0.2.3` / `2001:db8:1111::3`).
   - **Strategy Studio (`Автопилот и DPI`):** built-in Windows-friendly strategy catalog + the four Vela presets, a validated online catalog (`proxytest_strategies.list` from ByeByeDPI via jsDelivr → GitHub or your own HTTPS URL, 256 KiB / 200 strategies cap), saved user strategies (up to 32), live canary testing and apply. Every catalog entry is parsed by the real `vela-dpi` DSL parser and shows Windows-specific flag caveats.
   - **Smart-DNS tuning:** DoH provider selection (`auto`, AdGuard, Yandex, Cloudflare, Quad9, Google, Malw, AstraCat, `custom` with your own HTTPS DoH URL), AI DoT SNI front, fallback UDP resolver IP and the AAAA/HTTPS(65) suppression (IPv6 sinkhole) toggle. AI Smart-DNS uses the SNI-proxy cascade (`dns.magicdns.ru` → `d.webshiftvpn.ru` → `dns.bezmezhau.com` → `free.pereval.top` → `dns.wlrus.cfd` / `dns.zapret.moe`) for **Gemini, Antigravity, AI Studio, NotebookLM, Flow, Jules, ChatGPT, Claude, Grok, Perplexity, Cursor, Windsurf, GitHub Copilot, OpenCode, OpenRouter, Groq, DeepL and the Gemini/Cloudcode backends** — this is the only tested path that gives Google a non-RU exit (WARP/MASQUE/AWG egress here geolocates as RU). MagicDNS returns its own SNI-proxy IPs (`109.120.187.249` / `217.144.190.216`), verified with a real browser (Edge headless loaded the full Gemini page, ~2.0 MB DOM, no `/sorry` and no country block); if MagicDNS fails, the resolver cascades to webshift, bezmezhau, pereval and the DoH backups. It works in local proxy mode and in TUN DPI/Hybrid mode: the TUN router connects AI SNI-proxy IPs verbatim without DPI fragmentation, and if a browser resolves an AI domain through its own Secure DNS (DoH) and connects to a real Google IP, the router detects the domain by SNI and relays that flow through the AI SNI-proxy anyway (`patches/vela-tun-ai-sni-fallback.patch`). For Antigravity IDE / CLI (`agy`), either run System TUN or set `HTTP_PROXY`/`HTTPS_PROXY=http://127.0.0.1:10808` (and `sandboxProxy` in `~/.gemini/antigravity-cli/settings.json`). If Google occasionally shows the anti-bot “unusual traffic” page through the shared proxy IP, wait a minute and reload (the page is not a geo-block); `cURL`-style automated requests trigger it much more often than real browsers.
   - **Telegram WS proxy resilience:** in both local and TUN modes `tg-ws-proxy-rs` routes its Cloudflare domain connections through the protected local `vela-dpi` SOCKS5 listener (unless overridden), uses a 5-second Cloudflare connect timeout, keeps one stable MTProto secret across restarts, and is supervised with exponential backoff (`1 → 2 → 4 → 8 → 15 s`, reported as `restarts` in telemetry). Override with `--outbound-proxy` / `--no-outbound-proxy` in extra args if needed.
   - **Bypass Russian (three layers):** Russian domestic, banking, government and Russian Trusted Root CA (Минцифры) services stay on direct ISP routing: (1) Windows `ProxyOverride` excludes `*.ru`, `*.su`, `*.xn--p1ai` (`.рф`) plus major Russian ecosystem/bank domains (`vk.com`, `yandex.net`, `sberbank.com`, `moex.com`, `tinkoff.com`, `ozon.com`, `ozonusercontent.com`, `bitrix.info`, `2gis.com`, `kaspersky.com`, `drweb.com`, etc.); (2) `MixedProxyServer` connects those hosts directly without DPI fragmentation even when apps ignore `ProxyOverride`; (3) TUN bypasses DPI cadence for them by SNI (`patches/vela-tun-ru-direct-bypass.patch`). Note: the Russian Trusted Root CA certificates and GOST TLS support must still be installed in Windows / the browser as usual — Mila YO never intercepts TLS.
   - **Self-healing subsystem:** the 3-second engine tick auto-recovers the internal `vela-dpi` SOCKS5 listener if it stops, and after sleep/hibernation resume (wall-clock gap) or a network change it flushes stale DNS and DPI host-strategy caches.
   - **Strategy batch test:** one click screens the selected built-in or online catalog strategies against the real Vela canary probe, shows the top-10 ranking with Windows flag caveats and can apply the best strategy immediately (`milayo-cli batch-test --remote`).
   - **Desktop niceties:** global **Ctrl+Alt+M** hotkey toggles the connection from any app, optional **auto-connect on launch**, **autostart** (`HKCU\...\Run`, launched with `--minimized`), JSON settings export/import (including saved strategies and LAN credentials), and an **About dialog** («О программе») with the app version, MIT license, developer credit and links to the GitHub repository, releases and issue tracker.
   - **SOCKS5 UDP ASSOCIATE** is supported by the mixed proxy (direct UDP relay with Smart-DNS name resolution; it bypasses the TCP DPI desynchronizer, so UDP desync is only applied inside TUN mode).
   - Closing the window hides Mila YO to the system tray without interrupting active connections; right-click the tray icon to disconnect or exit cleanly.
3. **Data directory:** `%LOCALAPPDATA%\MilaYO` (settings, logs, autopilot cache, MASQUE config, API token). Portable `data\` from older versions is migrated automatically.

### Windows notes / limitations

- **WARP AWG / Hybrid** are only available in System TUN mode (Administrator + signed `wintun.dll`).
- **Windows DPI caveats:** `vela-dpi` flags that rely on Linux/Android kernel features degrade on Windows — `-o` / `--oob`, `-q` / `--disoob` (no `MSG_OOB`), `-Y` / `--drop-sack` (no cBPF), `--wssize` / `-W` / `--anti-16kb` (no `TCP_WINDOW_CLAMP`), `-f` / `--fake` / `--chameleon` (no `vmsplice` fake chunks) and `--rcvbuf`. The UI shows a warning when you apply such a strategy.
- **SOCKS5** in the mixed proxy supports TCP `CONNECT` and `UDP ASSOCIATE` (direct UDP relay; TCP DPI desync/upstream chain is not applied to relayed datagrams). Plain HTTP proxy connections are closed after one request (`Connection: close`) by design.
- **Smart-DNS listener** answers only loopback/private/link-local peers and supports UDP + TCP fallback.

### Optional WinDivert module (not bundled)

WinDivert is a third-party LGPLv3/GPLv2 packet-filtering driver (`WinDivert.dll` + `WinDivert64.sys`). It is **not** part of the MIT Mila YO archive and is not required for the core product. To use the optional driver-backed features:

```powershell
# Downloads official WinDivert 2.2.2-A x64, verifies pinned SHA-256 hashes + Authenticode of the .sys
powershell -ExecutionPolicy Bypass -File .\scripts\fetch-windivert.ps1 -TargetDir .\target\release

# Elevated PowerShell: read-only self-test (SNIFF handle, counts outbound non-loopback packets)
.\milayo-cli.exe windivert-selftest --dir .\target\release --timeout-ms 2000 --json
```

Mila YO loads `WinDivert.dll` dynamically and verifies the Authenticode signature of `WinDivert64.sys` before use. Per-app split tunneling and Windows-native fake-packet DPI tricks are being built on top of this loader as an opt-in stage.

---

## CLI Quick Reference (`milayo-cli.exe`)

```powershell
# Self-diagnostics (checks signed wintun.dll, warpscout, live Smart-DNS)
.\milayo-cli.exe doctor

# Parallel 1-click channel probe (caches WARP identity in data/warp-identity.json)
.\milayo-cli.exe probe --warp-identity data\warp-identity.json

# Standard daemon (Mixed HTTP/SOCKS5/SOCKS4a + Smart-DNS :1053 + TG WS :1443 + Control API :17890)
.\milayo-cli.exe run

# Local daemon with automatic Windows per-user HTTP/HTTPS proxy + crash watchdog
.\milayo-cli.exe run --system-proxy

# Protect the control API with a bearer token
.\milayo-cli.exe run --api-token "your-long-random-token"

# Share the mixed proxy on the LAN (authentication is mandatory for non-loopback bind)
.\milayo-cli.exe run --bind 0.0.0.0 --socks-auth "milayo:strong-password"

# System-wide Windows L3 Hybrid TUN (DPI + Smart-DNS + TG WS + WARP AWG)
.\milayo-cli.exe run --tun --tun-mode hybrid

# System-wide L3 TUN with your own AmneziaWG / WireGuard .conf
.\milayo-cli.exe run --tun --tun-mode warp --awg-conf C:\path\to\profile.conf

# System-wide WARP MASQUE TUN (HTTP/3; use --masque-sni www.cloudflare.com if default SNI is blocked)
.\milayo-cli.exe run --tun --tun-mode masque --masque-sni www.cloudflare.com

# Embedded WARP MASQUE SOCKS5 on :10809 (local proxy mode; HTTP/3 with automatic HTTP/2 fallback)
.\milayo-cli.exe run --masque 127.0.0.1:10809 --masque-auto-register --masque-auto-fallback
.\milayo-cli.exe run --masque 127.0.0.1:10809 --masque-http2 --masque-auto-register

# Standalone utilities
.\milayo-cli.exe presets
.\milayo-cli.exe strategies                 # built-in Strategy Studio catalog
.\milayo-cli.exe strategies --remote --json # online proxytest_strategies.list (validated)
.\milayo-cli.exe batch-test --remote --limit 8 --json # probe, rank and pick the best DPI strategy
.\milayo-cli.exe dsl-test "-r1+s -s0+s -s0+sm"
.\milayo-cli.exe awg-enroll --out data/warp-awg.json
.\milayo-cli.exe awg-probe --conf C:\path\to\profile.conf
.\milayo-cli.exe masque-register --out data/masque-config.json
.\milayo-cli.exe masque-socks --bind 127.0.0.1:10809 --auto-register --auto-fallback
.\milayo-cli.exe tg-proxy --bind 127.0.0.1:1443
```

TUN + WARP MASQUE is enabled with `--tun --tun-mode masque` (auto-registers a WARP identity if `--masque-config` is missing, prefers HTTP/3 with HTTP/2 fallback, uses `www.cloudflare.com` as SNI when the provider blocks the default MASQUE SNI). Autopilot caching uses `--network-key auto` by default (detects Wi-Fi SSID or `<uplink alias>:<gateway>` and rescans when the network changes); pass an explicit key to pin a profile.

---

## Building From Source & Syncing Upstreams

```powershell
# 1. Clone repo
gh repo clone 4nba/Mila-YO
cd Mila-YO

# 2. Bootstrap upstream MIT repositories at the pinned commits and apply local patches
powershell -ExecutionPolicy Bypass -File .\scripts\update-upstreams.ps1 -PrepareOnly
# Read-only status: local HEAD vs pin vs upstream HEAD
powershell -ExecutionPolicy Bypass -File .\scripts\update-upstreams.ps1 -CheckOnly

# 3. Build frontend UI (React + TypeScript)
cd ui
npm ci
npm run build
cd ..

# 4. Quality gate (fmt, clippy, tests, UI build, optional cargo audit/deny) + release build
powershell -ExecutionPolicy Bypass -File .\scripts\check.ps1
cargo build --release -p milayo-desktop -p milayo-cli
```

`deny.toml` configures license/advisory/source policy for `cargo deny check`; `scripts/check.ps1` runs it (and `cargo audit`) automatically when those tools are installed.

Upstream SHAs live in `scripts/upstream-pins.json`; bump them deliberately (never build releases from floating branches). The release zip includes `THIRD-PARTY-NOTICES.md`, `upstream-pins.json`, `SHA256SUMS.txt` and an external `.sha256` file for the archive.

---

## HTTP Control API (`127.0.0.1:17890`)

- `GET /health` — liveness check (always open)
- `GET /status` — combined DPI, Autopilot, Smart-DNS, Telegram WS Proxy, WARP MASQUE, System TUN, and WarpScout JSON telemetry (`tgLink` secret is redacted)
- `POST /autopilot/rescan` — force fresh canary screening
- `POST /dpi/dsl` — hot-swap manual ByeDPI/Flowseal DSL strategy (empty body returns to Autopilot when enabled by config); response includes `windows_warnings`

The desktop app always sets a bearer token, stored in `%LOCALAPPDATA%\MilaYO\api-token.txt`. Pass it as `Authorization: Bearer <token>` or `X-MilaYo-Token: <token>` for every endpoint except `/health`. The CLI optionally protects the API with `--api-token` / `MILAYO_API_TOKEN`; binding the API to a non-loopback address without a token is refused.

### Elevated live smoke test

`scripts/admin-tun-smoke.ps1` (run from an elevated PowerShell) starts `milayo-cli.exe --tun --tun-mode dpi`, checks the Wintun adapter IPv4/IPv6 addresses, DNS, split routes, NRPT rule, live DNS/HTTPS traffic, then kills the CLI process with `-Force` and verifies the guard watchdog removed NRPT/routes and restored connectivity. Transcript: `dist\tun-admin-smoke.log`.
