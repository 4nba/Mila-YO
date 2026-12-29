# Mila YO — план доработок (v0.4.0) — ВЫПОЛНЕНО

Основание: `docs/REVIEW-2026-12-29.md`. Цель: закрыть P1, ключевые P2/P3 и добавить улучшения, чтобы десктопная версия превосходила Android-оригинал.

## Фаза 1 — P1 (выполнено)
- [x] 1.1 TUN + MASQUE: запрет комбинации в ядре (`MilaEngine::start_inner`), CLI (`run`) и UI (баннер + блокировка кнопки + «Применить» переключает на local); MASQUE-сервер больше не поднимается в TUN.
- [x] 1.2 IPv6 + DNS: IPv6 ULA `fd00:7665:6c61::1/126`, маршруты `::/1`, `8000::/1`, `2001:db8:1111::3/128`, IPv6 DNS на Wintun; catch-all NRPT (`Add-DnsClientNrptRule -Namespace '.'`) на виртуальные Smart-DNS + очистка при остановке/после аварии.
- [x] 1.3 Сетевые профили автопилота: `network_key=auto` → `wifi:<SSID>` (WLAN API) или `lan:<alias>:<gateway>` (GetBestInterface/GetIpForwardTable); тик движка каждые 3 с ловит смену сети и пересканирует.
- [x] 1.4 Живучесть: `guard.rs` (guard-state.json), watchdog `--guard-watchdog` (ждёт PID родителя, восстанавливает системный прокси, NRPT, маршруты), очистка при старте движка, проверка живого loopback-прокси перед восстановлением; watchdogs одноразовые на процесс.
- [x] 1.5 Безопасность: `WinVerifyTrust` для `wintun.dll` (`verify_authenticode`, `find_wintun_dll` с кэшем), данные в `%LOCALAPPDATA%\MilaYO` с миграцией из `data\`, single-instance mutex для GUI.
- [x] 1.6 Поставка: `scripts/upstream-pins.json` + пиннинг SHA в `update-upstreams.ps1`, `THIRD-PARTY-NOTICES.md`, `SHA256SUMS.txt` + `.zip.sha256` в release workflow.

## Фаза 2 — P2 (выполнено)
- [x] 2.1 LAN share: только mixed-прокси на 0.0.0.0 с обязательной аутентификацией (SOCKS5 RFC 1929 + HTTP Basic, SOCKS4a отключён при auth), креды генерируются в UI; DNS/TG/MASQUE только loopback; DNS allowlist (loopback/private/link-local/CGNAT/ULA).
- [x] 2.2 CSP в `tauri.conf.json` (strict, connect-src ipc + http://ipc.localhost).
- [x] 2.3 Control API: bearer-токен (`Authorization: Bearer` / `X-MilaYo-Token`; файл `api-token.txt` в data dir / `--api-token`), `/health` открыт, `/status` больше не отдаёт секрет MTProto (`redact_tg_link`), non-loopback без токена запрещён.
- [x] 2.4 Детект аплинка: сначала `GetBestInterface`, затем скан default-маршрутов с `IF_TYPE` (Ethernet/Wi-Fi/PPP/WWAN) и без широких фильтров `miniport`/`vpn`/`bluetooth`.
- [x] 2.5 Single-instance, явная ошибка занятого порта mixed-прокси (без тихого fallback), `set_custom_dsl(None)` уважает `config.autopilot_enabled`, rescan в UI очищает `custom_dsl`, functional updates настроек.
- [x] 2.6 `dpi_notes.rs`: предупреждения о Windows-несовместимых флагах (`-o/-q/-Y/--wssize/-W/-f/--fake/--chameleon/--rcvbuf`), возвращаются в `/dpi/dsl` и показываются в UI.
- [x] 2.7 Mixed proxy: plain HTTP формулируется с `Connection: close` (один запрос на соединение), SOCKS5 auth, порт без fallback.
- [x] 2.8 DNS-сервер: TCP-фолбэк + allowlist источников.
- [x] 2.9 Кэш WARP identity (`warp-identity.json`) для теста каналов; авто-фолбэк MASQUE H3→H2 (QUIC-проба, `auto_fallback`; в desktop включён при снятой галочке «Принудительно HTTP/2», в CLI `--masque-auto-fallback` / `--auto-fallback`).

## Фаза 3 — улучшения и гигиена (выполнено)
- [x] 3.1 UI: баннеры совместимости и LAN-креды, автозапуск, импорт/экспорт JSON, обновлённые подписи, версия 0.4.0.
- [x] 3.2 Автозапуск HKCU Run + `--minimized` (старт скрытым в трей).
- [x] 3.3 Экспорт/импорт настроек (буфер обмена / JSON-текст, команда `import_settings`).
- [x] 3.4 `status_json` через `serde_json::json!`, дата в логах, README обновлён.
- [x] 3.5 Тесты: 28 unit + 3 integration (31) — mixed proxy auth/порт, API token/redaction, DNS allowlist, guard, network_profile, dpi_notes, WinVerifyTrust (kernel32/fake), live listener, route specs; clippy `-D warnings`; `tsc && vite build`.

## Проверка
- `cargo test --workspace` — 31/31; `cargo clippy -p milayo-core -p milayo-cli -p milayo-desktop --all-targets -- -D warnings` — чисто; `ui: npm run build` — ok.
- Живые smoke-тесты (без администратора): CLI `run` с `--api-token` (health 200, status 401/200), `--tun --masque` отклонён, `--bind 0.0.0.0` без пароля отклонён, `doctor` нашёл подписанный wintun.dll, watchdog дождался завершения родителя и удалил guard-файл, детект сети вернул `wifi:astro22-5g`.
- Не проверялось вживую (нет прав администратора в сессии): реальный TUN с маршрутами/IPv6/NRPT, UAC-перезапуск, системный прокси в реестре. Логика покрыта юнит-тестами/сборкой; проверять на отдельном стенде с UAC.
- Git: изменения не закоммичены и не отправлены (по правилам — только с явного разрешения).

## v0.5.0 — внедрение оставшихся улучшений (выполнено, см. docs/REVIEW-v0.5.0.md)
- [x] Strategy Studio: встроенный каталог + онлайн proxytest_strategies.list + сохранённые стратегии + предупреждения Windows; Tauri-команды + CLI `strategies`.
- [x] Smart-DNS: провайдер DoH/свой URL/AI DoT SNI/fallback IP/AAAA-sinkhole (ядро + десктоп + CLI).
- [x] Автоподключение при запуске, глобальный хоткей Ctrl+Alt+M, путь к API-токену в диагностике.
- [x] SOCKS5 UDP ASSOCIATE в mixed-прокси (прямой relay, Smart-DNS резолв) + bypass-домены в локальном режиме.
- [x] deny.toml, scripts/check.ps1, версия 0.5.0, README/обзоры обновлены; релиз dist/milayo-v0.5.0-windows-x86_64.zip.
- Проверки: 36/36 тестов, clippy/fmt чисто, UI build ок, `strategies --remote --json` = 59 стратегий, check.ps1 зелёный.
- Не внедрено осознанно: MASQUE в TUN (нужен общий SOCKS-uplink в vela-tun + живой тест под админом), per-app/WFP kill switch/служба (нужен драйверный слой и админ-тесты), SHA-пиннинг GitHub Actions.

## Блок 5 (v0.5.0) — MASQUE-in-TUN + авто-SNI-фолбэк (выполнено, 29.12.2026)
- [x] `masque_tun.rs`: системный TUN через WARP MASQUE (Wintun `MilaYO-Masque` <-> usque TunnelSupervisor), on-link split routes, DNS 1.1.1.1/v6, NRPT, watchdog, фильтр link-local/мультикаст/hoplimit-1 шума.
- [x] `masque_reg.rs`: SNI-less Zero-Trust регистрация MASQUE (fallback при блокировке api.cloudflareclient.com).
- [x] CLI `--tun --tun-mode masque`; UI разблокирован (TUN + WARP MASQUE).
- [x] Авто-SNI-фолбэк: при блокировке consumer-masque.cloudflareclient.com prepare_masque сам переключается на www.cloudflare.com.
- [x] Живые админ-тесты: TUN MASQUE H3 (example.com 200, youtube 200 ~912КБ), kill -Force -> watchdog cleanup; авто-фолбэк SNI подтверждён.
- [ ] Следующее: per-app маршрутизация / WFP kill switch / служба Windows — требует драйверного слоя (WFP callout / WinDivert) и отдельного проекта; НЕ реализовано.

## Блок 6 (v0.5.0) — батч-тест + авто-выбор; исследование и откат risky-идеи (29.12.2026)
- [x] `strategy_batch.rs` + CLI `batch-test` + Tauri `batch_test_strategies` + UI (топ-10, «Применить лучшую»); живой тест 8/8 OK за 5.5 с.
- [x] HTTP/2 flow-control патч usque (`patches/usque-h2-flow-control.patch`), живой TUN MASQUE H2: youtube 200 (~915 КБ).
- [x] Более надёжная авто-SNI-проба (без проверки сертификата, только факт handshake).
- [x] Решено НЕ внедрять domain-bypass в MASQUE TUN через IP host-routes (CDN/GeoDNS ротация + общие anycast IP → утечка) — см. docs/RESEARCH-2026-12-29.md §6.
- [ ] WinDivert/per-app/kill switch — драйверный этап, отдельное решение по LGPL/поставке.


## Блок 7 (v0.5.1) — Gemini: фикс AI Smart-DNS и WARP MASQUE sidecar (29.12.2026)
- [x] `patches/vela-ai-dns-google-direct.patch`: Google AI-домены убраны из AI SNI-прокси (webshift давал /sorry и битые сертификаты), остальные AI-сервисы (ChatGPT/Claude/Grok/Perplexity) остались на нём; патч подключён в `update-upstreams.ps1`.
- [x] `mixed_proxy.rs`: `GOOGLE_AI_DOMAINS` (15 доменов), `is_google_ai_domain()`, `masque_upstream` в `MixedSmartDns`; Google AI уходит в WARP MASQUE по имени, fallback на DPI.
- [x] `lib.rs`: локальный режим DPI + WARP MASQUE sidecar (`MilaConfig::masque_ai_split`), не фатальный при недоступности WARP; TUN Hybrid дополняет WARP Split доменами Google AI.
- [x] Desktop/UI: `ai_via_masque` (default true) + переключатель «Gemini и AI Studio через WARP MASQUE»; CLI `--masque-ai-split`.
- [x] Живые тесты: sidecar (Gemini 200/app 200 без country-block, остальной трафик ip=78.85.21.51 RU) — `dist/gemini-sidecar-smoke.log`; полный WARP MASQUE (colo=ARN, Gemini OK); приложение v0.5.1 перезапущено.
- [x] Проверки: 43/43 тестов (40 unit + 3 integration), vela-dns 24/24, clippy/fmt/UI чисто; релиз `dist/milayo-v0.5.1-windows-x86_64.zip`.
- [x] WinDivert: загрузчик + read-only selftest (SNIFF, 545 пакетов за 2.5 с под админом, `dist/windivert-selftest-admin.log`), рантайм тянется скриптом `scripts/fetch-windivert.ps1` (SHA-256 + Authenticode). Per-app и Windows-native fake-packet DPI — следующий драйверный этап.


## Блок 9 (v0.5.2) — возврат AI Smart-DNS (webshift) для Gemini, откат WARP-надстроек (29.12.2026)
- [x] Установлено: WARP (MASQUE и AWG) выходит с `loc=RU`/`gl=RU` → Google не снимает страновой блок; рабочий путь — SNI-proxy webshift (31.31.207.68), как в VelaMirel Android и VERAMILA.
- [x] Откат: удалён `patches/vela-ai-dns-google-direct.patch` (и вызов в `update-upstreams.ps1`), восстановлен `vela-dns/src/lib.rs` из пина; удалены `masque_ai_split`, `masque_upstream`, `GOOGLE_AI_DOMAINS`, `is_google_ai_domain`, WARP-split/prewarm для Google, CLI `--masque-ai-split`, desktop `ai_via_masque`, UI-переключатель.
- [x] Возвращены подписи AI Smart-DNS (Gemini) и `doctor.rs`; версия 0.5.2.
- [x] Живой браузерный тест (Edge headless): webshift-путь даёт полную страницу Gemini (DOM 2,07 МБ, title Google Gemini, без /sorry); `dist/gemini-edge-paths.log`.
- [x] Пересборка, переустановка в `C:\MilaYO-v0.5.1` (каталог можно переименовать), перезапуск приложения и live-чек — `dist/gemini-v052-tun-check.log`.


## Блок 10 (v0.5.2) — MagicDNS-first AI Smart-DNS + устойчивый SNI fallback (29.12.2026)
- [x] `vela-dns`: каскад AI Smart-DNS MagicDNS-first (`dns.magicdns.ru` → `d.webshiftvpn.ru` → `wlrus`/`zapret.moe` → `comss`), default `ai_dot_sni = "auto"`, `pub fn ai_split_enabled()`.
- [x] `milayo-core`: `ai_dot_bootstrap_for_sni()` (IP bootstrap для явных SNI-фронтов), UI/CLI/десктоп defaults/placeholder на `auto`.
- [x] `vela-tun`: SNI-fallback для браузерного DoH выбирает только валидный `ai_proxy_ips`-IP, помечает мёртвый прокси; `mixed_proxy.rs` аналогично.
- [x] Патчи `patches/vela-ai-dns-magicdns-first.patch` + `patches/vela-tun-ai-sni-fallback.patch`, проверены на чистом клоне, подключены в `update-upstreams.ps1`.
- [x] Живой тест Edge headless через MagicDNS SNI-proxy: 2 023 956 Б DOM / title Google Gemini / без `/sorry` и страны (`dist/gemini-magicdns-edge.log`).
- [x] Проверки: vela-dns 24/24, workspace 41/41, clippy/fmt/UI чисто; release-сборка, обновление `C:\MilaYO\MilaYO.exe` (+ `C:\MilaYO-v0.5.1`), запуск и финальный live-чек.
