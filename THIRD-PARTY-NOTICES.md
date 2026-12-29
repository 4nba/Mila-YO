# Third-Party Notices

Mila YO is distributed under the MIT License (see `LICENSE`). It links against and/or builds upon the following open-source projects. Their copyright notices and license texts are reproduced or referenced below.

Pinned upstream commits are recorded in `scripts/upstream-pins.json`.

## VelaMirel (`vela-proto`, `vela-dpi`, `vela-dns`, `vela-awg`, `vela-tun`, `vela-autopilot`)

- Source: https://github.com/FershAni/VelaMirel (pinned commit in `scripts/upstream-pins.json`; local Windows socket-protector patches in `patches/vela-windows-protect.patch`)
- License: MIT — Copyright (c) 2026 FershAni / Vela Mirel
- The upstream MIT license text applies in full (same permission text as `LICENSE`).

## tg-ws-proxy-rs

- Source: https://github.com/valnesfjord/tg-ws-proxy-rs (pinned commit in `scripts/upstream-pins.json`)
- A Rust port of https://github.com/Flowseal/tg-ws-proxy
- License: MIT — Copyright (c) 2026 valnesfjord

## usque-rs (`usque-config`, `usque-crypto`, `usque-cloudflare-api`, `usque-masque`, `usque-tunnel-core`, `usque-virtual-net`, `usque-proxy-socks`)

- Source: https://github.com/FireMasterK/usque-rs (pinned commit in `scripts/upstream-pins.json`; local patches in `patches/usque-windows-protect.patch`, `patches/usque-h2-flow-control.patch` and `vendor/h3` `CF_CONNECT_IP` protocol patch applied by `scripts/update-upstreams.ps1`)
- License: MIT — Copyright (c) 2025 github.com/Diniboy1123 and usque-rs contributors
- Bundles an internal patched copy of the `h3` crate (MIT, Copyright (c) 2020 Carl Lerche and contributors).

## MIT License (common text for the projects above)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## Rust crates from crates.io

Direct and transitive dependencies are pinned in `Cargo.lock`. They are distributed primarily under MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, MPL-2.0, Zlib, Unicode-3.0, CDLA-Permissive-2.0 and 0BSD licenses. The full dependency graph with exact versions and checksums is available in `Cargo.lock`; license texts are available from each crate's repository/published package and can be enumerated locally with `cargo metadata` / `cargo about` / `cargo deny`.

Notable runtime dependencies include: `tokio`, `serde`, `serde_json`, `anyhow`, `base64`, `parking_lot`, `tracing`, `tracing-subscriber`, `getrandom`, `windows-sys`, `wintun-bindings`, `tauri`, `rustls`, `ring`, `quinn`, `h3`, `quiche`, `smoltcp`, `rustls-platform-verifier` and their transitive dependencies.

## Frontend (npm)

The React + Vite UI bundles `react`, `react-dom`, `@tauri-apps/api` and build-time tooling pinned in `ui/package-lock.json` (MIT / Apache-2.0 licenses).

## Optional external tools (not bundled)

- **Wintun** (`wintun.dll`, https://www.wintun.net/) — required for Windows L3 TUN mode; user-supplied, signed by WireGuard LLC / Tailscale Inc. and governed by its own GPL-2.0 / MIT dual license. Mila YO verifies its Authenticode signature before loading and does not redistribute it.
- **WarpScout** (`warpscout.exe`) — optional external CLI located on the user's machine; not bundled or redistributed by Mila YO.

## Not included

The Android Vela Mirel prebuilt libraries `libmirrlyengine.so` and `libmasquevpn.so` are proprietary third-party binaries and are **not** used, bundled or redistributed by Mila YO. The desktop build replaces them with the open-source `tg-ws-proxy-rs` and `usque-rs` crates listed above.
