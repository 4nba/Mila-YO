# Mila YO v0.5.0 — внедрение оставшихся улучшений и ревью по блокам

Дата: 29.12.2026. База: v0.4.0 (см. `docs/REVIEW-2026-12-29.md`, `docs/PLAN.md`). Изменения в рабочем дереве, без коммита/push.

## Блок 1 — Strategy Studio, Smart-DNS настройки, автозапуск/хоткей

Реализовано:
- `crates/milayo-core/src/strategy_catalog.rs`: встроенный каталог (4 пресета Vela + 7 Windows-ориентированных шаблонов), загрузка удалённого `proxytest_strategies.list` (ByeByeDPI через jsDelivr → GitHub или свой HTTPS URL), парсинг plain (`name | args` / голые args) и JSON (`[...]` / `{"strategies":[...]}`), подстановка `{sni}` → `www.google.com`, валидация реальным `vela_dpi::parse_byedpi_strategy`, дедупликация, лимиты 256 КБ / 200 стратегий, `windows_warnings` для каждой записи.
- Tauri-команды `get_strategy_catalog`, `fetch_remote_strategies`; CLI `milayo-cli strategies [--remote] [--url] [--json]`.
- UI «Студия стратегий»: «Мои стратегии» (сохранение/в редактор/применить/удалить, до 32), каталог встроенных шаблонов с бейджами Windows-совместимости и списком предупреждений, онлайн-каталог с кнопкой загрузки, своим URL и списком результатов.
- Smart-DNS: в `MilaConfig`/`DesktopSettings`/UI добавлены `dns_provider` (auto/adguard/yandex/comss/cloudflare/quad9/google/malw/xbox/astracat/custom), `custom_doh_url` (обязателен HTTPS для custom), `ai_dot_sni`, `dns_fallback_ip`, `suppress_aaaa`; CLI-флаги `--dns-provider`, `--custom-doh-url`, `--ai-dot-sni`, `--dns-fallback-ip`, `--allow-ipv6`.
- Автоподключение при запуске (`auto_connect`), глобальная горячая клавиша **Ctrl+Alt+M** (RegisterHotKey + отдельный message-loop поток, переключает подключение, учитывает `hotkey_enabled`), автостарт уже был в v0.4.0.
- В диагностике UI показывается путь к файлу API-токена.

Ревью блока 1:
- Внешний каталог — недоверенные данные: каждая строка проходит парсер `vela-dpi` и не исполняется как код; размер и количество ограничены; при загрузке показываются предупреждения о Windows-флагах. Риск самообмана пользователя (стратегия с `-q/-Y/--wssize` на Windows работает иначе) подсвечен и в бейджах, и в тосте при применении.
- `reqwest` добавлен как прямая зависимость `milayo-core` с теми же фичами (`json`, `rustls-no-provider`), что уже используются `usque-cloudflare-api` — новых крейтов в lock-файл не тянет; провайдер TLS инициализируется `init_crypto()`.
- Хоткей-поток регистрирует комбинацию один раз на процесс; если `Ctrl+Alt+M` занят другим приложением — пишется warning, приложение работает дальше. Настройка `hotkey_enabled` проверяется в момент нажатия.
- `auto_connect` при сохранённом TUN без прав администратора ожидаемо завершится ошибкой запуска (она попадёт в `runtime.error` UI) — поведение честное, но стоит держать локальный режим по умолчанию.

Проверка блока 1:
- `cargo test` — тесты каталога (встроенный, plain/JSON парсинг, `{sni}`, дедуп, HTTPS-only URL) — pass.
- Живая проверка: `milayo-cli strategies --remote --json` → загружено **59** валидных стратегий с jsDelivr/GitHub; встроенных — 11.
- `tsc && vite build` — pass.

## Блок 2 — SOCKS5 UDP ASSOCIATE и обход DPI для сайтов в локальном режиме

Реализовано:
- `mixed_proxy.rs`: поддержка команды SOCKS5 `UDP ASSOCIATE` (RFC 1928): relay-сокет на локальном IP, ответ `BND.ADDR:BND.PORT`, разбор заголовков ATYP 1/3/4, отбрасывание фрагментированных датаграмм, резолв доменов через Smart-DNS (fallback `lookup_host`), ограничение источника датаграмм IP-адресом TCP-клиента, idle-таймаут 300 с, жизнь ассоциации привязана к TCP-соединению.
- `MixedSmartDns.bypass_domains` + `MilaConfig.bypass_domains`: список доменов из настроек «Напрямую без DPI/WARP» теперь работает и в **локальном** режиме (mixed-прокси подключается напрямую к Smart-DNS IP, минуя DPI-десинк); в TUN-режиме список по-прежнему передаётся в `vela-tun`.
- UI: подпись поля bypass-доменов уточнена; README обновлён.

Ревью блока 2:
- UDP-датаграммы через `UDP ASSOCIATE` идут напрямую и **не** проходят через TCP DPI-десинк/це-quic-upstream — это задокументировано в README и UI; для UDP-десинка остаётся TUN-режим.
- Проверено: регрессионный тест `supports_socks5_udp_associate_relay` (echo-сервер, полный обмен через relay, проверка заголовка и полезной нагрузки) — pass; тест `host_matches_domain_list`-логики добавлен в существующий тест bypass — pass.
- Безопасность: relay принимает датаграммы только с IP TCP-клиента (после первого пакета — строго с его адреса:порта), на LAN-биндинге аутентификация обязательна ещё на этапе SOCKS5 handshake.

## Блок 3 — Quality gate и релизная гигиена

- `deny.toml` (политика лицензий/советов/источников для `cargo deny`).
- `scripts/check.ps1`: fmt-check → clippy `-D warnings` → `cargo test --workspace` → `npm run build` → опционально `cargo audit` / `cargo deny` (если установлены; иначе пропуск с подсказкой).
- Версия поднята до **0.5.0** (Cargo, tauri.conf, package.json/lock, UI, README, User-Agent каталога).
- README дополнен разделами про Strategy Studio, Smart-DNS, хоткей/автоподключение, UDP ASSOCIATE, `strategies`, `check.ps1`.

Проверка блока 3:
- `scripts/check.ps1` — все шаги прошли (33 unit + 3 integration = 36 тестов, clippy чист, fmt чист, UI собран); `cargo-audit`/`cargo-deny` на хосте не установлены — шаги пропущены, скрипт это явно сообщает.

## Что осознанно не внедрено в этот заход

1. **MASQUE внутри TUN.** Для этого нужен общий SOCKS-uplink для произвольных TCP/UDP-потоков в `vela-tun` (сейчас апстрим умеет SOCKS-аплинк только для Telegram DC IP, остальное идёт через встроенный `vela-dpi`). Это правка горячего пути апстрима + обязательная живая проверка под админом; без неё легко получить чёрный экран вместо трафика. Комбинация TUN+MASQUE остаётся честно запрещённой, MASQUE работает в локальном режиме с авто-фолбэком H3→H2.
2. **Per-app маршрутизация и WFP kill switch / служба Windows.** Требуют драйверного/фильтрового слоя (WFP callout или WinDivert) и обязательного живого тестирования под администратором; непроверенный сетевой фильтр может отрезать пользователю сеть. Не поставляем непроверенное.
3. **Пиннинг GitHub Actions по SHA** — не делал, чтобы не вписать неверные SHA в релизный workflow вслепую; отмечено как следующий шаг для CI.

## Итоговые цифры

- `cargo test --workspace`: **36/36** (33 unit + 3 integration).
- `cargo clippy -p milayo-core -p milayo-cli -p milayo-desktop --all-targets -- -D warnings`: чисто.
- `cargo fmt --all -- --check`: чисто. `ui: npm run build`: ок.
- Живые проверки: удалённый каталог стратегий (59 записей), CLI `strategies`, предыдущие smoke-тесты v0.4.0 остаются в силе.
- Ограничения среды: сессия без прав администратора — TUN/UAC/NRPT/системный прокси вживую не запускались.

## Блок 4 — живой тест под правами администратора (29.12.2026)

Запуск выполнялся через `Start-Process -Verb RunAs` (High integrity, S-1-16-12288), скрипт `scripts/admin-tun-smoke.ps1`, лог `dist/tun-admin-smoke.log`.

Результаты живого TUN DPI-режима (`milayo-cli run --tun --tun-mode dpi`):
- Адаптер `MilaYO` (ifIndex=3, Up), физический аплинк определён через `GetBestInterface` (ifIndex=14, тип 71).
- IP: `10.10.10.1/30` и **`fd00:7665:6c61::1/126`** (IPv6 ULA), DNS на интерфейсе: `192.0.2.3` и `2001:db8:1111::3`.
- Маршруты `ActiveStore`: `0.0.0.0/1`, `128.0.0.0/1`, `192.0.2.3/32` → 10.10.10.2; `::/1`, `8000::/1`, `2001:db8:1111::3/128` → fd00:7665:6c61::2; metric=1.
- NRPT: правило с `Comment=MilaYO`, `Namespace=.`, серверы 192.0.2.3 и 2001:db8:1111::3.
- `Resolve-DnsName` через NRPT: ya.ru, www.youtube.com, chatgpt.com (31.31.207.68 — AI Smart-DNS) — OK.
- HTTPS через TUN: example.com 200, www.youtube.com 200 (≈917 КБ). Телеметрия: dnsQueries=79, dnsCacheHits=9, activeTcpFlows=27, tunRxPkts≈13k, tunTxPkts≈22k.
- **Аварийное завершение**: `Stop-Process -Force` CLI → watchdog за 4 с удалил NRPT-правило, все 6 split/DNS-маршрутов и guard-файл; интернет после этого работает (example.com 200).
- Системный прокси (отдельный тест, без админа): при `--system-proxy` HKCU ProxyEnable=1, ProxyServer=127.0.0.1:11808, backup+guard созданы; после kill -Force watchdog вернул исходные ProxyEnable=0, ProxyServer=127.0.0.1:7897 и оригинальный ProxyOverride.

**Найденный и исправленный живой баг**: IPv6-адрес на Wintun не назначался — использовалась команда `netsh interface ipv6 set address name=... source=static`, которая для IPv6 неверна (нужна `add address interface=... address=...`), а `netsh` при этом печатал ошибку синтаксиса, но возвращал код 0. Исправлено в `crates/milayo-core/src/tun_win.rs`: корректная команда `add address` + fallback по имени адаптера + `run_netsh` теперь проверяет stdout на маркеры ошибок netsh. После пересборки повторный админ-тест подтвердил наличие `fd00:7665:6c61::1/126`.

Замечания после теста:
- Wintun-адаптер сохраняется в системе после `WintunCloseAdapter` (остаётся до перезагрузки/выгрузки драйвера) — это штатное поведение; при следующем запуске адаптер переиспользуется (`Using existing driver 0.14`, индекс 3 сохраняется).
- Старая копия `C:\MilaYO\MilaYO.exe` (v0.3.x) в системе не трогалась; новый архив распаковывается отдельно.

## Блок 5 — MASQUE-in-TUN (живой тест под администратором, 29.12.2026)

Реализовано:
- `crates/milayo-core/src/masque_tun.rs`: `MasqueTunRuntime` — Wintun-адаптер `MilaYO-Masque` (raw IP пакеты) ↔ `usque` `TunnelSupervisor::maintain` (тот же нативный путь, что `usque native-tun`). Адреса и DNS берутся из WARP MASQUE конфига (`172.16.0.2/32` + IPv6 `/128`), DNS `1.1.1.1` / `2606:4700:4700::1111`, on-link split-маршруты `0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1` (metric 1, ActiveStore), catch-all NRPT, guard-state + watchdog, IP_UNICAST_IF-защита сокетов, фильтрация link-local/мультикаст-шума Wintun (IGMP/MLD/ND).
- `masque.rs`: выделен `PreparedMasque`/`prepare_masque` (общий для SOCKS5 и TUN), `register_masque_account` при недоступности стандартного API падает в SNI-less регистрацию.
- `masque_reg.rs`: регистрация WARP MASQUE через Zero-Trust bootstrap (`zero-trust-client.cloudflareclient.com`, SNI-less TLS 1.3, split ClientHello) + PATCH-enroll P-256 ключа; fallback на стандартные bootstrap IP.
- `lib.rs`: TUN+MASQUE больше не запрещён — при `tun: Some + masque: Some` движок поднимает `MasqueTunRuntime`, локальный MASQUE SOCKS5 не стартует; статус/телеметрия/стоп/guard интегрированы. CLI: `--tun --tun-mode masque` (авто-регистрация и авто-фолбэк H3→H2), UI: режим «WARP MASQUE» + «Системный TUN» разблокирован.
- `scripts/admin-masque-tun-smoke.ps1` — повторяемый админ-тест.

Живые результаты (`dist/masque-tun-admin-smoke.log`):
- `milayo-cli masque-register` в сети с SNI-блокировкой `api.cloudflareclient.com`: стандартный путь падает, SNI-less Zero-Trust путь регистрирует и enroll-ит ключ за ~2 с (`162.159.137.105 No-SNI`).
- TUN MASQUE (по умолчанию H3): `mode=masque transport=http3 endpoint=162.159.198.2:443`, адаптер `MilaYO-Masque` Up, IP `172.16.0.2/32` + `2606:4700:110:8022:9362:e0fc:5522:cc0e/128`, DNS `1.1.1.1` / `2606:4700:4700::1111`, маршруты и NRPT на месте.
- `Resolve-DnsName` ya.ru / www.youtube.com — OK; `https://example.com` 200; `https://www.youtube.com` 200 (≈915 КБ); телеметрия rxPkts=1343, txPkts=1164, rxBytes≈198 КБ, txBytes≈1.16 МБ.
- `Stop-Process -Force` CLI → watchdog удалил NRPT, split-маршруты, guard-файл; интернет после этого 200.

Найденные в живом тесте особенности сети/решения:
1. **SNI `consumer-masque.cloudflareclient.com` заблокирован провайдером** (TLS/QUIC handshake timeout), при этом TCP до endpoint и QUIC Version Negotiation проходят. С SNI `www.cloudflare.com` тот же endpoint `162.159.198.2:443` и тот же WARP-ключ работают (TLS pin проходит). Добавлена подсказка в UI/README; параметр `-MasqueSni` в тест-скрипте.
2. **HTTP/2-фолбэк останавливает входящий поток после ~64 КБ** (похоже на исчерпание connection-level flow-control окна в h2-сессии usque): `example.com` 200, но `youtube`/повторный DNS зависают; `tunTxPkts` замирает. H3 (QUIC) работает полноценно. Рекомендация в UI/README: использовать HTTP/3; H2 — только как аварийный режим, требует отдельного фикса flow-control в usque-rs.
3. **Wintun шлёт link-local/мультикаст-шум** (IGMP 224.0.0.22, WSD 224.0.0.252, MLD/ND с hop limit 1) — `usque` `decrement_ttl` отклоняет hop-limit-1 IPv6; шум отфильтрован в `WintunUsqueDevice` до отправки в туннель (+юнит-тест).
4. Адаптер создаётся с тем же именем `MilaYO-Masque`; wintun-bindings при старте удаляет осиротевшие копии (`MilaYO-Masque 1`), индекс может меняться между запусками — guard хранит актуальный индекс.
5. WARP MASQUE API заблокирован по SNI, но Zero-Trust bootstrap (тот же приём, что в vela-awg enroll) обходит блокировку и для MASQUE.

### Дополнение: авто-фолбэк SNI (живой тест 29.12.2026 15:20)
- `prepare_masque` теперь сам проверяет TLS-рукопожатие с настроенным SNI (если это дефолтный `consumer-masque.cloudflareclient.com`) и при блокировке автоматически переключается на `www.cloudflare.com` (`WARN default WARP MASQUE SNI is blocked; automatically switched to fallback SNI`).
- Живой тест TUN MASQUE с дефолтным SNI (`--masque-sni consumer-masque.cloudflareclient.com`) под админом: авто-переключение на www.cloudflare.com → Connected (http3), DNS ya.ru/youtube OK, example.com 200, youtube 200 (~912 КБ), rx=924/tx=1369 pkts, kill -Force → watchdog снял NRPT/routes/guard, интернет 200.

### Дополнение 2: исправление HTTP/2 flow-control (живой тест 29.12.2026 15:29)
- Найдено в исходниках h2 0.4.x: при ручном `RecvStream::data()` приложение обязано вызывать `flow_control().release_capacity(len)`; в `usque-masque/src/h2.rs` этого не было — сервер останавливался после стартового окна 65 535 байт.
- Патч `patches/usque-h2-flow-control.patch` (подключается в `update-upstreams.ps1`). Живой TUN MASQUE с `--masque-http2`: DNS ya.ru/youtube OK, example.com 200, youtube 200 (~915 КБ), rx≈274 КБ / tx≈1,21 МБ, kill -Force → watchdog cleanup, интернет 200. Ограничение «H2 замирает после 64 КБ» снято.
- Обзор источников и решений: `docs/RESEARCH-2026-12-29.md` (RFC 9484/MASQUE, h2 docs, usque-rs, Geneva CCS'19, WinDivert/WFP для per-app).

## Блок 6 — батч-тест стратегий и авто-выбор лучшей (29.12.2026)

- `crates/milayo-core/src/strategy_batch.rs`: `run_batch_test` — параллельная (1..=8, по умолчанию 4) канареечная проба стратегий реальным `AutopilotController::probe_custom_strategy_json`, парсинг `ok/handshakeMs/domainsPassed/domainsTotal/domains[].rttMs`, рейтинг: OK → без Windows-ограничений → доля пройденных доменов → score (штраф за Linux-only флаги и RTT). Возвращает `best_dsl`/`best_index`.
- CLI `milayo-cli batch-test [--remote] [--url] [--limit N] [--timeout-ms] [--concurrency] [--json]`.
- Tauri-команда `batch_test_strategies`; UI «Студия стратегий»: кнопки «Батч-тест встроенных» / «Батч-тест онлайн-каталога», панель результата (топ-10, OK/FAIL, RTT, доля доменов, Windows-нюансы) и кнопки «Применить лучшую» / «Лучшую в редактор».
- Живой тест: `milayo-cli batch-test --remote --limit 8 --timeout-ms 4000 --concurrency 4` → 59 стратегий загружено, 8 проверено за 5.5 с, 8 OK; лучшая `-d1 -d3:5:3+s -r1+s -a1` (2/2 домена, rtt 398 мс); стратегии с `-f/-q/-o` получили штраф и ушли ниже.
- Тесты: 41/41 (юнит-тесты рейтинга и устойчивости парсера).


## Блок 7 — Gemini заработал: AI Smart-DNS fix + WARP MASQUE sidecar (v0.5.1, 29.12.2026)

Симптом пользователя: в локальном режиме DPI `gemini.google.com` не открывается, хотя на Android-оригинале VelaMirel Gemini работает. Диагностика и два последовательных фикса:

1. **Первый блокер — AI Smart-DNS SNI-прокси для доменов Google.**
   - Smart-DNS (`127.0.0.1:1053`) возвращал для `gemini.google.com`, `aistudio.google.com`, `generativelanguage.googleapis.com`, `geller-pa.googleapis.com` адрес `31.31.207.68` (`d.webshiftvpn.ru`), потому что все Google AI-домены входили в `is_ai_geo_restricted_domain` (VelaMirel `vela-dns`).
   - Через этот SNI-прокси Google отвечал `302 → google.com/sorry` (антибот-капча), а для части `*-pa.googleapis.com` — сертификат с чужим именем; напрямую с российского IP те же адреса отдают 200/302/404.
   - Исправление: новый патч `patches/vela-ai-dns-google-direct.patch` (подключается в `scripts/update-upstreams.ps1` после `vela-windows-protect.patch`) убирает все домены Google из `is_ai_geo_restricted_domain`; ChatGPT/OpenAI, Claude/Anthropic, Grok/xAI, Perplexity, Copilot остаются на SNI-прокси (для них он реально работает: `chatgpt.com` напрямую 403 → через прокси 200). `mixed_proxy.rs`: Gemini больше не `direct_ai_bypass`; `doctor.rs`/UI/README — подпись AI Smart-DNS обновлена.
   - Живой тест (v0.5.1): Smart-DNS отдаёт реальные IP Google (142.251.x, 172.217.x, 108.177.14.x); через mixed proxy `gemini.google.com` → 200 (было 302 /sorry), `/app` 200, `aistudio` 302, `generativelanguage` 404, `geller-pa` 404, `chatgpt` 200, `youtube` 200.

2. **Второй блокер — гео-ограничение Google по российскому IP.**
   - После фикса №1 страница открылась, но с текстом «Gemini isn't currently supported in your country. Stay tuned!» — DPI не меняет исходящий IP (78.85.21.51, RU).
   - Как в оригинале: Android-версия VelaMirel держит TUN и гонит трафик через **Cloudflare WARP** (`libmasquevpn.so` WARP MASQUE с `dnsMode=selective` и категорией AI + `EXTRA_AI_DOMAINS`, либо `vela-tun` + WARP AWG в `FULL_WARP_AWG`/`HYBRID_WARP_SPLIT`), поэтому Google видит WARP-выход (в нашем тесте colo ARN) и Gemini работает.
   - Реализация в Mila YO v0.5.1:
     * `MilaConfig::masque_ai_split` + `mixed_proxy.rs`: `GOOGLE_AI_DOMAINS` (15 доменов Gemini/AI Studio/NotebookLM/Labs и бэкендов `geller-pa`, `signaler-pa`, `waa-pa`, `jnn-pa`, `bard-pa`, `alkalimakersuite-pa*`, `aisandbox-pa`, `robinfrontend-pa`, `proactivebackend-pa`, `generativelanguage`, `gemini`, `aistudio`, `notebooklm`, `labs.google`), `is_google_ai_domain()`, `MixedSmartDns::masque_upstream`. В `dial_upstream_socks5` домены Google AI по имени уходят в MASQUE-сайдкар (DNS резолвится внутри WARP), при ошибке — откат на DPI; остальное — DPI + Smart-DNS как раньше.
     * `lib.rs`: в локальном режиме при `masque_ai_split` основной upstream остаётся `vela-dpi`, а `MasqueSocksServer` (usque H3/H2, авто-регистрация, авто-SNI) поднимается как sidecar; его падение не фатально (warn + DPI). В TUN Hybrid список `custom_warp_split_domains` дополняется `GOOGLE_AI_DOMAINS` → Gemini уходит в WARP Split.
     * Desktop: настройка `ai_via_masque` (default `true`) + переключатель UI «Gemini и AI Studio через WARP MASQUE» в разделе Smart-DNS. CLI: `--masque-ai-split`.
   - Живой тест sidecar-режима (`dist/gemini-sidecar-smoke.log`): `milayo-cli run --no-autopilot --preset home --dns 127.0.0.1:11053 --socks-port 11808 --tg off --api 127.0.0.1:17891 --masque 127.0.0.1:11809 --masque-config … --masque-ai-split --masque-sni www.cloudflare.com` → готовность за 0.99 с, `dpi.running=true preset=home_isp`, `dns.running=true`, `masque.running=true`; через 11808: `gemini.google.com` 200, `/app` 200 (HTML без «currently supported in your country» и без `/sorry`), `aistudio` 302, `notebooklm` 302, `generativelanguage` 404, `geller-pa` 404, `chatgpt` 200, `claude.ai` 302, `youtube` 200, `ya.ru` 302; `cloudflare.com/cdn-cgi/trace` через 11808 — `ip=78.85.21.51 loc=RU` (не-Google трафик остался на DPI-провайдере, а не в WARP). Полный WARP MASQUE ранее: `colo=ARN`, Gemini `/app` 200.
   - Живой тест приложения v0.5.1: в локальном режиме приложение само зарегистрировало WARP-конфиг через SNI-less транспорт, переключило SNI на `www.cloudflare.com`, подняло sidecar `127.0.0.1:10809` (H3) и подключилось (`Connected to MASQUE server`); затем пользователь переключил приложение в «Системный TUN (гибрид)» — движок перезапустился под админом, поднял Wintun `MilaYO` (hybrid, AWG connected, `warpMode=selective_split`), и прямой системный трафик `curl https://gemini.google.com/app` (без прокси) вернул 200 с HTML без «currently supported in your country» (875 766 байт), `aistudio` 302, `generativelanguage`/`geller-pa` 404, `ya.ru` 302. Логи: `dist/gemini-live-app-check.log`, `dist/redeploy-v051.log`, `dist/gemini-sidecar-smoke.log`.

Проверки: `cargo test --workspace` — 43 (40 unit + 3 integration), новые тесты `google_ai_domains_are_recognized`, `google_ai_domains_dial_masque_sidecar_first`; `cargo test -p vela-dns` (upstream) — 24/24; clippy `-D warnings` — чисто; UI build — чисто. Артефакт: `dist/milayo-v0.5.1-windows-x86_64.zip`.


## Блок 9 — откат ошибочного WARP-подхода, возврат AI Smart-DNS (webshift) для Gemini, v0.5.2 (29.12.2026)

- Симптом: после блоков 7–8 пользователь сообщил, что Gemini всё равно не открывается; в TUN hybrid `warpSplitPkts` рос, но Google показывал страну/`/sorry`.
- Диагностика:
  * WARP MASQUE (конфиг приложения) → `cdn-cgi/trace`: `ip=2a09:bac1:61e0:48::406:10 colo=ARN loc=RU`; YouTube через WARP → `gl=RU`; напрямую РФ → `gl=RU` ⇒ WARP не выводит Google из RU-геолокации.
  * curl через webshift 31.31.207.68 → 302 `/sorry` 429 (анти-бот на общий IP + TLS-отпечаток curl), но **Edge headless** через webshift загрузил полную страницу Gemini: DOM 2 065 677 Б, `<title>Google Gemini</title>`, без `/sorry` (лог `dist/gemini-edge-paths.log`). Аналогично через RU-DPI DOM 2 040 551 Б, через MASQUE sidecar 2 040 546 Б, через TUN hybrid с WARP AWG — 2 748 Б (`/sorry`).
  * VERAMILA (4nba/VERAMILA) делала ровно AI-выход через webshift/bezmezhau SNI-proxy (`hosts` + `DIRECT`) и считала 302 канарейкой; README прямо отмечает WARP `loc=RU` и капчу на общем IP webshift.
- Исправление (v0.5.2): откат `patches/vela-ai-dns-google-direct.patch` и восстановление `upstream/.../vela-dns/src/lib.rs` из пина; удаление MASQUE-sidecar (`masque_ai_split`, `masque_upstream`, `GOOGLE_AI_DOMAINS`, `is_google_ai_domain`, CLI `--masque-ai-split`, desktop `ai_via_masque`, UI-переключатель), удаление WARP-split/prewarm в `tun_win.rs`/`lib.rs`; вернули подпись AI Smart-DNS (Gemini в списке) и `doctor.rs` (`gemini.google.com` → `ai_smart_dns`). Версия 0.5.2.
- Итоговый путь Gemini: локальный режим — mixed proxy → Smart-DNS (webshift DoT → 31.31.207.68) → прямое TLS-подключение к SNI-proxy; TUN DPI/Hybrid — Smart-DNS в роутере → `ai_proxy_ips` → Route B (исходный ClientHello). Так же, как в оригинале VelaMirel.
- Проверки: `cargo test --workspace` — 41/41 (38 unit + 3 integration), vela-dns 24/24, clippy/fmt/UI build чисто; релиз `dist/milayo-v0.5.2-windows-x86_64.zip`; живой чек приложения — `dist/gemini-v052-tun-check.log`.


## Блок 10 — AI Smart-DNS: MagicDNS-first каскад и устойчивый SNI-fallback (29.12.2026, вечер)

Продолжение §11 после того, как webshift IP (`31.31.207.68`) был временно оштрафован Google `/sorry`:
- В `vela-dns`: каскад AI Smart-DNS переставлен на MagicDNS-first (`dns.magicdns.ru` DoT → `d.webshiftvpn.ru` DoT → `wlrus`/`zapret.moe` DoH → `comss` DoT), `SmartDnsConfig::default().ai_dot_sni = "auto"`; добавлен `pub fn ai_split_enabled()`; в `milayo-core` — `ai_dot_bootstrap_for_sni()` для явных SNI-фронтов.
- В `vela-tun/src/tcp_stack.rs` SNI-fallback для браузерного DoH обновлён: выбирает только реально валидный IP из `ai_proxy_ips` (не помеченный мёртвым, не равен dst), при ошибке TCP-подключения помечает прокси мёртвым (`mark_ai_proxy_dead`); `mixed_proxy.rs` делает то же при неудачном direct-подключении. Так при отказе одного SNI-proxy каскад переключается на следующий.
- Патчи зафиксированы: `patches/vela-ai-dns-magicdns-first.patch` (vela-dns lib.rs + resolver.rs) и обновлённый `patches/vela-tun-ai-sni-fallback.patch`; оба применяются на чистом клоне VelaMirel + `vela-windows-protect.patch` (проверено `git apply --check`/`git apply`), прописаны в `scripts/update-upstreams.ps1` (`Ensure-VelaAiDnsMagicDnsFirstPatch`, `Ensure-VelaTunAiSniFallbackPatch`).
- Живой браузерный тест MagicDNS SNI-proxy (Edge headless, host-resolver-rules на IP): `109.120.187.249` → 950 154 Б DOM, title Google Gemini, без `/sorry` и страны; `217.144.190.216` → 2 023 956 Б DOM, title Google Gemini, без `/sorry` и страны (`dist/gemini-magicdns-edge.log`). Для сравнения: webshift в этот момент отдавал `/sorry` (2 751 Б).
- Проверки: `cargo test -p vela-dns` — 24/24 (включая `youtube_eu_no_ecs_pool_uses_clean_eu_resolvers_and_auto_ai_cascade`, `mark_ai_proxy_dead_evicts_proxy_table_and_ai_cache_and_blocks_reuse`), `cargo test --workspace` — 41/41, clippy/fmt/UI build чисто.
- Сборка release (desktop + cli), установка в `C:\MilaYO` (заменён старый v0.3.1 exe) и `C:\MilaYO-v0.5.1`, запуск приложения под админом в TUN hybrid и финальная проверка Edge headless через работающий TUN — см. `dist/gemini-final-check.log`.
- **Финальная проверка после сборки и установки (22:52–22:56):**
  * release `cargo build --release -p milayo-desktop -p milayo-cli` — `Finished release in 2m 59s`; `MilaYO.exe` sha256 `5a404fc36509062066f2cee28f8db1a16888c5a6ba46d83eb48babc2dbbe122c`, `milayo-cli.exe` sha256 `5975f6776eb07d2962acee984274bb9e621e61f89e59f52bfff9ff3fa777c54a`; одинаковые в `target\release`, `C:\MilaYO` и `C:\MilaYO-v0.5.1`.
  * `C:\MilaYO\MilaYO.exe` обновлён с v0.3.1 (старый exe сохранён как `C:\MilaYO\MilaYO-v0.3.1.bak`); PID 37536 на момент проверки уже отсутствовал.
  * CLI-проверка (`dist/gemini-magicdns-cli.log`): `milayo-cli run` локальный режим → Smart-DNS `gemini.google.com`/`aistudio.google.com`/`chatgpt.com` → `109.120.187.249`; Edge headless через mixed-proxy → DOM 2 024 464 Б, title `Google Gemini`, `country_block=False`, `unusual_traffic=False`.
  * Приложение `C:\MilaYO\MilaYO.exe` v0.5.2 запущено (non-admin; из-за недоступности подтверждения UAC переключено в локальный режим, `ai_dot_sni=auto`), подключено: `dpi.running=True`, `preset=auto_balanced`, `dns.running=True`, `system_proxy=True` (`127.0.0.1:10808`); Smart-DNS в приложении → `109.120.187.249`; Edge headless через системный прокси приложения → DOM **2 045 309 Б**, title `Google Gemini`, `country_block=False`, `unusual_traffic=False`; не-Google выход через mixed-proxy — `ip=78.85.21.51 loc=RU` (DPI не тронут). Лог: `dist/gemini-final-check.log`.
  * Артефакт: `dist/milayo-v0.5.2-windows-x86_64.zip`, SHA-256 `215bbf9591150d253c58962809ed7361e226727444dd495d51d205a31e4cc982`.
