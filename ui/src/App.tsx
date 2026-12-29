import { useCallback, useEffect, useMemo, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import type {
  AppRuntimeState,
  AwgProbeResult,
  DesktopSettings,
  DoctorReport,
  LogEntry,
  NavTab,
  NetworkProbeReport,
  PresetItem,
  RoutingMode,
  TransportScope,
} from "./types";

const DEFAULT_SETTINGS: DesktopSettings = {
  theme: "daylight",
  transport_scope: "local",
  routing_mode: "hybrid",
  dpi_preset: "home",
  autopilot_enabled: true,
  custom_dsl: "",
  socks_port: 10808,
  lan_share: false,
  dns_enabled: true,
  dns_port: 1053,
  ai_smart_dns: true,
  game_smart_dns: true,
  youtube_eu_doh: true,
  tg_enabled: true,
  tg_port: 1443,
  tg_secret: "",
  tg_default_domains: true,
  masque_port: 10809,
  masque_http2: false,
  masque_sni: "consumer-masque.cloudflareclient.com",
  awg_conf_path: "",
  warp_split_domains: "",
  bypass_domains: "",
  system_proxy: true,
  minimize_to_tray: true,
};

const MODES: { id: RoutingMode; title: string; badge?: string; desc: string }[] = [
  {
    id: "hybrid",
    title: "Гибрид",
    badge: "Авто",
    desc: "YouTube и быстрые сайты через DPI, заблокированные и звонки TG — через WARP AWG",
  },
  {
    id: "dpi",
    title: "DPI",
    desc: "Локальный каскадный desync + Smart-DNS + Telegram WS без внешнего VPN-туннеля",
  },
  {
    id: "warp",
    title: "WARP AWG",
    desc: "Полный L3-туннель WireGuard / AmneziaWG (авто-WARP или свой .conf)",
  },
  {
    id: "masque",
    title: "WARP MASQUE",
    desc: "Туннель Cloudflare поверх HTTP/3 (QUIC) или резервный HTTP/2 TCP",
  },
];

function formatBytes(bytes?: number): string {
  if (!bytes || bytes <= 0) return "0 Б";
  const units = ["Б", "КБ", "МБ", "ГБ"];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val < 10 && idx > 0 ? val.toFixed(1) : Math.round(val)} ${units[idx]}`;
}

function phaseLabel(phase: AppRuntimeState["phase"]): string {
  switch (phase) {
    case "running":
      return "Подключено";
    case "starting":
      return "Подключение…";
    case "stopping":
      return "Остановка…";
    case "error":
      return "Ошибка запуска";
    default:
      return "Ожидание";
  }
}

export default function App() {
  const [tab, setTab] = useState<NavTab>("dashboard");
  const [settings, setSettings] = useState<DesktopSettings>(DEFAULT_SETTINGS);
  const [runtime, setRuntime] = useState<AppRuntimeState>({
    phase: "stopped",
    error: null,
    is_admin: false,
    wintun_path: null,
    warpscout_path: null,
    socks_addr: null,
    dns_addr: null,
    tg_link: null,
    tg_listen: null,
    masque_addr: null,
    tun_summary: null,
    system_proxy_addr: null,
    api_addr: null,
    conflicting_tuns: [],
    log_file_path: "",
    status: null,
  });
  const [presets, setPresets] = useState<PresetItem[]>([]);
  const [doctor, setDoctor] = useState<DoctorReport | null>(null);
  const [doctorBusy, setDoctorBusy] = useState(false);
  const [channelProbe, setChannelProbe] = useState<NetworkProbeReport | null>(null);
  const [probeBusy, setProbeBusy] = useState(false);
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [dslInput, setDslInput] = useState("");
  const [dslTestResult, setDslTestResult] = useState<string | null>(null);
  const [dslBusy, setDslBusy] = useState(false);
  const [awgConfText, setAwgConfText] = useState("");
  const [awgProbe, setAwgProbe] = useState<AwgProbeResult | null>(null);
  const [awgBusy, setAwgBusy] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const showToast = useCallback((msg: string) => {
    setToast(msg);
    window.setTimeout(() => {
      setToast((prev) => (prev === msg ? null : prev));
    }, 2600);
  }, []);

  const refreshState = useCallback(async () => {
    try {
      const next = await invoke<AppRuntimeState>("get_state");
      setRuntime(next);
    } catch {
      // ignore transient polling errors
    }
  }, []);

  const refreshLogs = useCallback(async () => {
    try {
      const items = await invoke<LogEntry[]>("get_logs");
      setLogs(items);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const [loaded, loadedPresets, initialState] = await Promise.all([
          invoke<DesktopSettings>("get_settings"),
          invoke<PresetItem[]>("get_presets"),
          invoke<AppRuntimeState>("get_state"),
        ]);
        if (!active) return;
        setSettings(loaded);
        setDslInput(loaded.custom_dsl || "");
        setPresets(loadedPresets);
        setRuntime(initialState);
      } catch (err) {
        showToast(`Не удалось загрузить настройки: ${String(err)}`);
      }
    })();
    return () => {
      active = false;
    };
  }, [showToast]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", settings.theme);
  }, [settings.theme]);

  useEffect(() => {
    const id = window.setInterval(() => {
      void refreshState();
      if (tab === "diagnostics") {
        void refreshLogs();
      }
    }, 2000);
    return () => window.clearInterval(id);
  }, [refreshState, refreshLogs, tab]);

  useEffect(() => {
    if (tab === "diagnostics") {
      void refreshLogs();
    }
  }, [tab, refreshLogs]);

  const updateSettings = useCallback(
    async (patch: Partial<DesktopSettings>) => {
      const next = { ...settings, ...patch };
      setSettings(next);
      try {
        await invoke("save_settings", { settings: next });
      } catch (err) {
        showToast(`Ошибка сохранения: ${String(err)}`);
      }
    },
    [settings, showToast],
  );

  const isBusy = runtime.phase === "starting" || runtime.phase === "stopping";
  const isRunning = runtime.phase === "running";
  const needsAdminForTun = settings.transport_scope === "tun" && !runtime.is_admin;
  const needsWintunForTun = settings.transport_scope === "tun" && !runtime.wintun_path;

  const handleTogglePower = async () => {
    if (isBusy) return;
    if (isRunning) {
      setRuntime((r) => ({ ...r, phase: "stopping" }));
      try {
        await invoke("stop_engine");
        await refreshState();
        showToast("Mila YO остановлен");
      } catch (err) {
        showToast(`Ошибка остановки: ${String(err)}`);
        await refreshState();
      }
      return;
    }

    setRuntime((r) => ({ ...r, phase: "starting", error: null }));
    try {
      await invoke("save_settings", { settings });
      const next = await invoke<AppRuntimeState>("start_engine", { settings });
      setRuntime(next);
      showToast("Mila YO запущен");
    } catch (err) {
      await refreshState();
      showToast(`Ошибка запуска: ${String(err)}`);
    }
  };

  const handleCopy = async (text: string, label: string) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`Скопировано: ${label}`);
    } catch {
      showToast("Не удалось скопировать в буфер");
    }
  };

  const handleOpenExternal = async (url: string) => {
    try {
      await invoke("open_external", { url });
    } catch (err) {
      showToast(`Не удалось открыть ссылку: ${String(err)}`);
    }
  };

  const handleRelaunchAdmin = async () => {
    try {
      await invoke("save_settings", { settings: { ...settings, transport_scope: "tun" } });
      await invoke("relaunch_as_admin", { autoTun: true });
    } catch (err) {
      showToast(`Не удалось запросить права администратора: ${String(err)}`);
    }
  };

  const handleRunDoctor = async () => {
    setDoctorBusy(true);
    try {
      const rep = await invoke<DoctorReport>("run_doctor");
      setDoctor(rep);
      showToast("Диагностика сети завершена");
    } catch (err) {
      showToast(`Ошибка диагностики: ${String(err)}`);
    } finally {
      setDoctorBusy(false);
    }
  };

  const handleRunChannelProbe = async () => {
    setProbeBusy(true);
    try {
      await invoke("save_settings", { settings });
      const rep = await invoke<NetworkProbeReport>("run_channel_probe");
      setChannelProbe(rep);
      showToast(`Тест каналов завершён (${rep.elapsed_ms} мс)`);
    } catch (err) {
      showToast(`Ошибка теста каналов: ${String(err)}`);
    } finally {
      setProbeBusy(false);
    }
  };

  const handleApplyRecommendedMode = async () => {
    if (!channelProbe?.recommended_mode) return;
    const mode = channelProbe.recommended_mode;
    const needsTun = mode === "hybrid" || mode === "warp";
    const nextPatch: Partial<DesktopSettings> = {
      routing_mode: mode,
      masque_http2: channelProbe.recommend_masque_http2,
      ...(needsTun && runtime.is_admin && runtime.wintun_path
        ? { transport_scope: "tun" as TransportScope }
        : {}),
    };
    await updateSettings(nextPatch);
    showToast(
      `Выбран режим: ${MODES.find((m) => m.id === mode)?.title ?? mode}${
        mode === "masque" && channelProbe.recommend_masque_http2 ? " (HTTP/2 TCP)" : ""
      }`,
    );
  };

  const handleRescanAutopilot = async () => {
    try {
      await invoke("trigger_rescan");
      showToast("Запущено пересканирование Автопилота");
      await refreshState();
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleApplyDsl = async (dsl: string | null) => {
    const clean = dsl?.trim() ?? "";
    await updateSettings({
      custom_dsl: clean,
      autopilot_enabled: clean.length === 0,
    });
    if (isRunning) {
      try {
        const res = await invoke<string>("set_custom_dsl", {
          dsl: clean.length > 0 ? clean : null,
        });
        const parsed = JSON.parse(res);
        if (parsed.ok) {
          showToast(
            clean.length > 0
              ? `Применена ручная стратегия (${parsed.groups ?? 1} гр.)`
              : "Автопилот снова активен",
          );
        } else {
          showToast(`Ошибка DSL: ${parsed.error}`);
        }
      } catch (err) {
        showToast(`Ошибка DSL: ${String(err)}`);
      }
    } else {
      showToast(clean.length > 0 ? "Ручная стратегия сохранена" : "Включён режим Автопилота");
    }
  };

  const handleTestDsl = async () => {
    const candidate = dslInput.trim();
    if (!candidate) {
      showToast("Введите стратегию для проверки");
      return;
    }
    setDslBusy(true);
    setDslTestResult(null);
    try {
      const raw = await invoke<string>("test_dsl", {
        strategy: candidate,
        mobile: settings.dpi_preset === "mobile",
      });
      try {
        setDslTestResult(JSON.stringify(JSON.parse(raw), null, 2));
      } catch {
        setDslTestResult(raw);
      }
    } catch (err) {
      setDslTestResult(`Ошибка теста: ${String(err)}`);
    } finally {
      setDslBusy(false);
    }
  };

  const handleSaveAwgConf = async () => {
    if (!awgConfText.trim()) {
      showToast("Вставьте текст .conf файла");
      return;
    }
    try {
      const savedPath = await invoke<string>("save_awg_conf_text", { content: awgConfText });
      await updateSettings({ awg_conf_path: savedPath });
      showToast(`Конфиг проверен и сохранён: ${savedPath}`);
    } catch (err) {
      showToast(`Ошибка .conf: ${String(err)}`);
    }
  };

  const handleProbeAwg = async () => {
    setAwgBusy(true);
    setAwgProbe(null);
    try {
      const res = await invoke<AwgProbeResult>("probe_awg", {
        confPath: settings.awg_conf_path.trim() ? settings.awg_conf_path.trim() : null,
      });
      setAwgProbe(res);
      showToast(res.ok ? `AWG OK (${res.rtt_ms} мс)` : "Рукопожатие AWG не прошло");
    } catch (err) {
      setAwgProbe({ ok: false, endpoint: null, rtt_ms: null, error: String(err) });
    } finally {
      setAwgBusy(false);
    }
  };

  const totalRx = useMemo(() => {
    const dpiRx = runtime.status?.dpi?.rxBytes ?? 0;
    return formatBytes(dpiRx);
  }, [runtime.status]);

  const totalTx = useMemo(() => {
    const dpiTx = runtime.status?.dpi?.txBytes ?? 0;
    return formatBytes(dpiTx);
  }, [runtime.status]);

  const activeConns =
    (runtime.status?.dpi?.activeConns ?? 0) +
    (runtime.status?.tun?.router?.activeTcpFlows ?? 0);

  const dnsQueries =
    (runtime.status?.dns?.queriesTotal ?? 0) +
    (runtime.status?.tun?.router?.dnsQueries ?? 0);

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            M
          </div>
          <div>
            <div className="brand-title">Mila YO</div>
            <div className="brand-sub">v0.3.1 · MIT</div>
          </div>
        </div>

        <nav className="nav-list" role="tablist" aria-label="Разделы Mila YO">
          <button
            type="button"
            role="tab"
            aria-selected={tab === "dashboard"}
            className="nav-btn"
            onClick={() => setTab("dashboard")}
          >
            <span>Обзор</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "autopilot"}
            className="nav-btn"
            onClick={() => setTab("autopilot")}
          >
            <span>Автопилот и DPI</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "network"}
            className="nav-btn"
            onClick={() => setTab("network")}
          >
            <span>Сеть и туннели</span>
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "diagnostics"}
            className="nav-btn"
            onClick={() => setTab("diagnostics")}
          >
            <span>Диагностика и логи</span>
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="pill-row">
            <span>Права ПК</span>
            <span className={`badge ${runtime.is_admin ? "ok" : ""}`}>
              {runtime.is_admin ? "Админ" : "Обычные"}
            </span>
          </div>
          <div className="pill-row">
            <span>Wintun</span>
            <span className={`badge ${runtime.wintun_path ? "ok" : "warn"}`}>
              {runtime.wintun_path ? "Готов" : "Нет DLL"}
            </span>
          </div>
          <button
            type="button"
            className="theme-toggle"
            onClick={() =>
              void updateSettings({
                theme: settings.theme === "daylight" ? "obsidian" : "daylight",
              })
            }
          >
            <span>Тема</span>
            <strong>{settings.theme === "daylight" ? "Daylight" : "Obsidian"}</strong>
          </button>
        </div>
      </aside>

      <main className="main-pane">
        <header className="topbar">
          <div className="status-pill" aria-live="polite">
            <span className={`dot ${runtime.phase}`} />
            <span>{phaseLabel(runtime.phase)}</span>
            {runtime.tun_summary && <span className="badge ok">TUN</span>}
            {runtime.system_proxy_addr && <span className="badge ok">Прокси Windows</span>}
            {isRunning && !runtime.tun_summary && !runtime.system_proxy_addr && (
              <span className="badge accent">Локально</span>
            )}
          </div>

          <div className="topbar-meta tabular">
            <span>
              Автопилот:{" "}
              <strong>{runtime.status?.autopilot?.diagnosis ?? runtime.status?.autopilot?.state ?? "—"}</strong>
            </span>
            <span>·</span>
            <span>
              Режим: <strong>{MODES.find((m) => m.id === settings.routing_mode)?.title}</strong>
            </span>
          </div>
        </header>

        <div className="content-scroll">
          {runtime.error && (
            <div className="banner err" role="alert">
              <span>{runtime.error}</span>
            </div>
          )}

          {tab === "dashboard" && (
            <>
              <section className="card hero-card">
                <div>
                  <div className="card-title">Управление подключением</div>
                  <p className="card-sub">
                    {settings.transport_scope === "tun"
                      ? "Системный L3 TUN перехватывает весь трафик ПК (браузеры, игры, Telegram, AI) без настройки прокси."
                      : "Локальный режим без прав администратора: SOCKS5 DPI, Smart-DNS и Telegram WS Proxy."}
                  </p>
                  <div style={{ marginTop: 10 }}>
                    <div
                      className="segmented"
                      role="radiogroup"
                      aria-label="Способ перехвата трафика"
                    >
                      {(
                        [
                          { id: "local", label: "Локальный прокси (без UAC)" },
                          { id: "tun", label: "Системный TUN (весь ПК)" },
                        ] as { id: TransportScope; label: string }[]
                      ).map((opt) => (
                        <button
                          key={opt.id}
                          type="button"
                          role="radio"
                          aria-checked={settings.transport_scope === opt.id}
                          className="seg-btn"
                          disabled={isRunning || isBusy}
                          onClick={() => void updateSettings({ transport_scope: opt.id })}
                        >
                          {opt.label}
                        </button>
                      ))}
                    </div>
                  </div>
                  {settings.transport_scope === "local" && (
                    <label
                      style={{
                        display: "inline-flex",
                        alignItems: "center",
                        gap: 8,
                        marginTop: 10,
                        fontSize: 12,
                        color: "var(--text-muted)",
                        cursor: isRunning || isBusy ? "not-allowed" : "pointer",
                      }}
                    >
                      <input
                        type="checkbox"
                        checked={settings.system_proxy}
                        disabled={isRunning || isBusy}
                        onChange={(e) =>
                          void updateSettings({ system_proxy: e.target.checked })
                        }
                      />
                      <span>
                        Автонастройка прокси Windows (браузеры работают сразу без прав админа; откатывается при остановке)
                      </span>
                    </label>
                  )}
                </div>

                <button
                  type="button"
                  className={`power-btn ${isRunning ? "is-running" : ""}`}
                  disabled={isBusy || (!isRunning && (needsAdminForTun || needsWintunForTun))}
                  onClick={() => void handleTogglePower()}
                >
                  {isBusy
                    ? runtime.phase === "starting"
                      ? "Подключение…"
                      : "Остановка…"
                    : isRunning
                      ? "Отключить"
                      : "Подключить"}
                </button>
              </section>

              {needsAdminForTun && (
                <div className="banner warn">
                  <span>
                    Для системного L3 TUN (Wintun) нужны права администратора. Обычный режим прокси работает без них.
                  </span>
                  <button
                    type="button"
                    className="btn btn-warn btn-sm"
                    onClick={() => void handleRelaunchAdmin()}
                  >
                    Перезапустить от имени администратора
                  </button>
                </div>
              )}

              {needsWintunForTun && (
                <div className="banner warn">
                  <span>
                    Не найден подписанный <code>wintun.dll</code>. Положите 64-битный <code>wintun.dll</code> рядом с{" "}
                    <code>MilaYO.exe</code>.
                  </span>
                </div>
              )}

              {settings.transport_scope === "tun" && runtime.conflicting_tuns.length > 0 && (
                <div className="banner warn">
                  <span>
                    Активен другой VPN-туннель:{" "}
                    <strong>{runtime.conflicting_tuns.join(", ")}</strong>. Отключите его TUN-режим,
                    чтобы маршруты не конфликтовали с Mila YO.
                  </span>
                </div>
              )}

              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">Режим маршрутизации</h2>
                    <p className="card-sub">
                      {isRunning
                        ? "Остановите подключение, чтобы сменить режим маршрутизации."
                        : "Выберите оптимальный сценарий для вашей сети."}
                    </p>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    disabled={probeBusy}
                    onClick={() => void handleRunChannelProbe()}
                  >
                    {probeBusy ? "Проверяем каналы…" : "Тест каналов"}
                  </button>
                </div>

                {channelProbe && (
                  <div
                    style={{
                      marginBottom: 12,
                      padding: "10px 12px",
                      borderRadius: 8,
                      border: "1px solid var(--stroke)",
                      background: "var(--bg)",
                    }}
                  >
                    <div className="endpoints-grid tabular" style={{ marginBottom: 8 }}>
                      {[
                        { name: "DPI · YouTube", ch: channelProbe.dpi },
                        { name: "WARP AWG · UDP", ch: channelProbe.awg },
                        { name: "WARP MASQUE", ch: channelProbe.masque },
                      ].map((item) => (
                        <div key={item.name} className="metric-tile">
                          <div className="mode-head">
                            <span className="metric-label">{item.name}</span>
                            <span className={`badge ${item.ch.ok ? "ok" : "err"}`}>
                              {item.ch.ok ? `${item.ch.rtt_ms} мс` : "FAIL"}
                            </span>
                          </div>
                          <div
                            className="mono"
                            style={{ fontSize: 11.5, marginTop: 4, color: "var(--text-muted)" }}
                          >
                            {item.ch.detail}
                          </div>
                        </div>
                      ))}
                    </div>
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 10,
                        fontSize: 12,
                      }}
                    >
                      <span>{channelProbe.reason_ru}</span>
                      {channelProbe.recommended_mode && !isRunning && !isBusy && (
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          onClick={() => void handleApplyRecommendedMode()}
                        >
                          Применить{" "}
                          {MODES.find((m) => m.id === channelProbe.recommended_mode)?.title}
                        </button>
                      )}
                    </div>
                  </div>
                )}

                <div className="mode-grid" role="radiogroup" aria-label="Режим маршрутизации">
                  {MODES.map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      role="radio"
                      aria-checked={settings.routing_mode === m.id}
                      className="mode-card"
                      disabled={isRunning || isBusy}
                      onClick={() => void updateSettings({ routing_mode: m.id })}
                    >
                      <div className="mode-head">
                        <span className="mode-name">{m.title}</span>
                        {m.badge && <span className="badge accent">{m.badge}</span>}
                      </div>
                      <span className="mode-desc">{m.desc}</span>
                    </button>
                  ))}
                </div>

                {settings.transport_scope === "local" &&
                  (settings.routing_mode === "hybrid" || settings.routing_mode === "warp") && (
                    <div className="banner warn" style={{ marginTop: 10 }}>
                      <span>
                        Туннель <strong>WARP AWG</strong> работает в режиме{" "}
                        <strong>Системный TUN</strong>. В локальном прокси без прав админа
                        используйте <strong>DPI</strong> или <strong>WARP MASQUE</strong>.
                      </span>
                      {!isRunning && !isBusy && (
                        <button
                          type="button"
                          className="btn btn-warn btn-sm"
                          onClick={() => void updateSettings({ transport_scope: "tun" })}
                        >
                          Переключить на TUN
                        </button>
                      )}
                    </div>
                  )}
              </section>

              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">Локальные точки доступа и телеметрия</h2>
                  {runtime.api_addr && (
                    <span className="badge mono">API {runtime.api_addr}</span>
                  )}
                </div>

                <div className="endpoints-grid">
                  <div className="endpoint-box">
                    <span className="endpoint-label">HTTP / SOCKS5 прокси</span>
                    <span className="endpoint-value mono">
                      {runtime.socks_addr ? `http://${runtime.socks_addr}` : "Не запущен"}
                    </span>
                    <div className="endpoint-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={!runtime.socks_addr}
                        onClick={() =>
                          runtime.socks_addr &&
                          void handleCopy(`http://${runtime.socks_addr}`, "HTTP / SOCKS5 прокси")
                        }
                      >
                        Копировать
                      </button>
                    </div>
                  </div>

                  <div className="endpoint-box">
                    <span className="endpoint-label">Smart-DNS (UDP)</span>
                    <span className="endpoint-value mono">
                      {runtime.dns_addr ?? "Отключён"}
                    </span>
                    <div className="endpoint-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={!runtime.dns_addr}
                        onClick={() =>
                          runtime.dns_addr && void handleCopy(runtime.dns_addr, "Smart-DNS")
                        }
                      >
                        Копировать
                      </button>
                    </div>
                  </div>

                  <div className="endpoint-box">
                    <span className="endpoint-label">Telegram WS Proxy</span>
                    <span className="endpoint-value mono">
                      {runtime.tg_listen ?? "Отключён"}
                    </span>
                    <div className="endpoint-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={!runtime.tg_link}
                        onClick={() =>
                          runtime.tg_link && void handleCopy(runtime.tg_link, "tg://proxy")
                        }
                      >
                        Копировать
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={!runtime.tg_link}
                        onClick={() =>
                          runtime.tg_link && void handleOpenExternal(runtime.tg_link)
                        }
                      >
                        Открыть TG
                      </button>
                    </div>
                  </div>
                </div>

                {runtime.masque_addr && (
                  <div className="banner ok" style={{ marginTop: 10 }}>
                    <span className="mono">
                      WARP MASQUE ({settings.masque_http2 ? "HTTP/2 TCP" : "HTTP/3 QUIC"}): socks5://
                      {runtime.masque_addr}
                    </span>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        runtime.masque_addr &&
                        void handleCopy(`socks5://${runtime.masque_addr}`, "WARP MASQUE")
                      }
                    >
                      Копировать
                    </button>
                  </div>
                )}

                <div className="metrics-grid tabular" style={{ marginTop: 10 }}>
                  <div className="metric-tile">
                    <div className="metric-label">Активные потоки</div>
                    <div className="metric-val">{activeConns}</div>
                  </div>
                  <div className="metric-tile">
                    <div className="metric-label">Успешных TLS</div>
                    <div className="metric-val">{runtime.status?.dpi?.handshakeOk ?? 0}</div>
                  </div>
                  <div className="metric-tile">
                    <div className="metric-label">Запросов DNS</div>
                    <div className="metric-val">{dnsQueries}</div>
                  </div>
                  <div className="metric-tile">
                    <div className="metric-label">Трафик ↓ / ↑</div>
                    <div className="metric-val">
                      {totalRx} / {totalTx}
                    </div>
                  </div>
                </div>
              </section>

              {doctor && (
                <section className="card">
                  <div className="card-header">
                    <h2 className="card-title">Быстрый результат Smart-DNS проб</h2>
                    <span className="badge ok">Без регистрации</span>
                  </div>
                  <table className="table tabular">
                    <thead>
                      <tr>
                        <th>Домен</th>
                        <th>Канал</th>
                        <th>Статус</th>
                        <th>RTT</th>
                        <th>IP</th>
                      </tr>
                    </thead>
                    <tbody>
                      {doctor.dns_probes.map((p) => (
                        <tr key={p.domain}>
                          <td className="mono">{p.domain}</td>
                          <td>{p.category}</td>
                          <td>
                            <span className={`badge ${p.ok ? "ok" : "err"}`}>
                              {p.ok ? "OK" : "FAIL"}
                            </span>
                          </td>
                          <td>{p.elapsed_ms} мс</td>
                          <td className="mono">{p.ips.slice(0, 2).join(", ") || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </section>
              )}
            </>
          )}

          {tab === "autopilot" && (
            <>
              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">Автопилот DPI (Vela Autopilot)</h2>
                    <p className="card-sub">
                      Канареечный подбор каскада под ТСПУ вашего провайдера и кэш по ISP/ASN.
                    </p>
                  </div>
                  <div className="row-actions">
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={!isRunning}
                      onClick={() => void handleRescanAutopilot()}
                    >
                      Пересканировать сеть
                    </button>
                  </div>
                </div>

                <div className="metrics-grid tabular">
                  <div className="metric-tile">
                    <div className="metric-label">Состояние</div>
                    <div className="metric-val">{runtime.status?.autopilot?.state ?? "idle"}</div>
                  </div>
                  <div className="metric-tile">
                    <div className="metric-label">Диагноз ТСПУ</div>
                    <div className="metric-val">
                      {runtime.status?.autopilot?.diagnosis ?? "—"}
                    </div>
                  </div>
                  <div className="metric-tile">
                    <div className="metric-label">RTT рукопожатия</div>
                    <div className="metric-val">
                      {runtime.status?.autopilot?.handshakeMs
                        ? `${runtime.status.autopilot.handshakeMs} мс`
                        : "—"}
                    </div>
                  </div>
                  <div className="metric-tile">
                    <div className="metric-label">Кэш триплетов / мутации</div>
                    <div className="metric-val">
                      {runtime.status?.autopilot?.cachedTriplets ?? 0} /{" "}
                      {runtime.status?.autopilot?.mutationsCount ?? 0}
                    </div>
                  </div>
                </div>

                {runtime.status?.autopilot?.synthesizedArgs && (
                  <div className="field" style={{ marginTop: 12 }}>
                    <label>Активный синтезированный каскад</label>
                    <div className="endpoint-box">
                      <span className="endpoint-value mono">
                        {runtime.status.autopilot.synthesizedArgs}
                      </span>
                    </div>
                  </div>
                )}
              </section>

              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">Студия стратегий (ByeDPI / Flowseal DSL)</h2>
                    <p className="card-sub">
                      Базовый пресет для старта или ручная DSL-строка с живой проверкой.
                    </p>
                  </div>
                </div>

                <div className="field">
                  <label>Встроенный пресет</label>
                  <div className="preset-chips" role="radiogroup" aria-label="Пресет DPI">
                    {presets.map((p) => (
                      <button
                        key={p.key}
                        type="button"
                        role="radio"
                        aria-checked={settings.dpi_preset === p.key}
                        className={`btn btn-sm ${settings.dpi_preset === p.key ? "btn-primary" : ""}`}
                        onClick={() => {
                          void updateSettings({ dpi_preset: p.key });
                          setDslInput(p.dsl);
                        }}
                      >
                        {p.key}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="field" style={{ marginTop: 12 }}>
                  <label htmlFor="dsl-textarea">Ручная стратегия DSL (пустая строка = Автопилот)</label>
                  <textarea
                    id="dsl-textarea"
                    className="textarea"
                    value={dslInput}
                    onChange={(e) => setDslInput(e.target.value)}
                    placeholder="-r1+s -r1+sm -s0+s -s0+sm -s0+se"
                  />
                </div>

                <div className="row-actions" style={{ marginTop: 10 }}>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => void handleApplyDsl(dslInput)}
                  >
                    Применить стратегию
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={dslBusy}
                    onClick={() => void handleTestDsl()}
                  >
                    {dslBusy ? "Тестируем…" : "Проверить (Canary)"}
                  </button>
                  <button
                    type="button"
                    className="btn"
                    onClick={() => {
                      setDslInput("");
                      void handleApplyDsl(null);
                    }}
                  >
                    Вернуть Автопилот
                  </button>
                </div>

                {dslTestResult && (
                  <pre className="log-box" style={{ marginTop: 10, maxHeight: 170 }}>
                    {dslTestResult}
                  </pre>
                )}
              </section>
            </>
          )}

          {tab === "network" && (
            <>
              <section className="card">
                <div className="card-header">
                  <h2 className="card-title">Smart-DNS и локальные сервисы</h2>
                </div>

                <div className="toggle-row">
                  <div>
                    <strong>AI Smart-DNS (Gemini, ChatGPT, Claude, Grok)</strong>
                    <div className="card-sub">Работает из коробки без регистрации</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.ai_smart_dns}
                    onChange={(e) => void updateSettings({ ai_smart_dns: e.target.checked })}
                  />
                </div>
                <div className="toggle-row">
                  <div>
                    <strong>YouTube EU no-ECS DoH</strong>
                    <div className="card-sub">Европейские DNS без российской привязки кэша</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.youtube_eu_doh}
                    onChange={(e) => void updateSettings({ youtube_eu_doh: e.target.checked })}
                  />
                </div>
                <div className="toggle-row">
                  <div>
                    <strong>Game Smart-DNS</strong>
                    <div className="card-sub">Разблокировка игровых доменов</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.game_smart_dns}
                    onChange={(e) => void updateSettings({ game_smart_dns: e.target.checked })}
                  />
                </div>
                <div className="toggle-row">
                  <div>
                    <strong>Telegram MTProto WS Proxy</strong>
                    <div className="card-sub">Автообновление доменов Cloudflare (--default-domains)</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.tg_enabled}
                    onChange={(e) => void updateSettings({ tg_enabled: e.target.checked })}
                  />
                </div>
                <div className="toggle-row">
                  <div>
                    <strong>Раздавать SOCKS5 в локальную сеть (0.0.0.0)</strong>
                    <div className="card-sub">Для телевизора, телефона и других устройств в Wi-Fi</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.lan_share}
                    onChange={(e) => void updateSettings({ lan_share: e.target.checked })}
                  />
                </div>
                <div className="toggle-row">
                  <div>
                    <strong>Автонастройка системного прокси Windows (без UAC)</strong>
                    <div className="card-sub">
                      Прописывает SOCKS5 в параметрах Windows для браузеров и возвращает обратно при остановке
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.system_proxy}
                    onChange={(e) => void updateSettings({ system_proxy: e.target.checked })}
                  />
                </div>
                <div className="toggle-row">
                  <div>
                    <strong>Сворачивать в трей при закрытии окна</strong>
                    <div className="card-sub">Не обрывает соединение при нажатии ×</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.minimize_to_tray}
                    onChange={(e) => void updateSettings({ minimize_to_tray: e.target.checked })}
                  />
                </div>

                <div className="form-grid" style={{ marginTop: 12 }}>
                  <div className="field">
                    <label htmlFor="socks-port">Порт SOCKS5 DPI</label>
                    <input
                      id="socks-port"
                      type="number"
                      className="input mono"
                      value={settings.socks_port}
                      onChange={(e) =>
                        void updateSettings({ socks_port: Number(e.target.value) || 10808 })
                      }
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="dns-port">Порт Smart-DNS (UDP)</label>
                    <input
                      id="dns-port"
                      type="number"
                      className="input mono"
                      value={settings.dns_port}
                      onChange={(e) =>
                        void updateSettings({ dns_port: Number(e.target.value) || 1053 })
                      }
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="tg-port">Порт Telegram WS</label>
                    <input
                      id="tg-port"
                      type="number"
                      className="input mono"
                      value={settings.tg_port}
                      onChange={(e) =>
                        void updateSettings({ tg_port: Number(e.target.value) || 1443 })
                      }
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="masque-port">Порт WARP MASQUE</label>
                    <input
                      id="masque-port"
                      type="number"
                      className="input mono"
                      value={settings.masque_port}
                      onChange={(e) =>
                        void updateSettings({ masque_port: Number(e.target.value) || 10809 })
                      }
                    />
                  </div>
                </div>
              </section>

              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">WARP AWG (.conf) и WARP MASQUE</h2>
                    <p className="card-sub">
                      Оставьте путь пустым для автоматической анонимной регистрации Cloudflare WARP.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={awgBusy}
                    onClick={() => void handleProbeAwg()}
                  >
                    {awgBusy ? "Проверка…" : "Тест AWG рукопожатия"}
                  </button>
                </div>

                <div className="form-grid">
                  <div className="field">
                    <label htmlFor="awg-path">Путь к своему .conf (опционально)</label>
                    <input
                      id="awg-path"
                      className="input mono"
                      value={settings.awg_conf_path}
                      onChange={(e) => void updateSettings({ awg_conf_path: e.target.value })}
                      placeholder="Авто-регистрация Cloudflare WARP"
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="masque-sni">SNI для WARP MASQUE</label>
                    <input
                      id="masque-sni"
                      className="input mono"
                      value={settings.masque_sni}
                      onChange={(e) => void updateSettings({ masque_sni: e.target.value })}
                    />
                  </div>
                </div>

                <div className="toggle-row" style={{ marginTop: 8 }}>
                  <div>
                    <strong>WARP MASQUE поверх HTTP/2 (TCP)</strong>
                    <div className="card-sub">Резервный режим, если провайдер режет UDP/QUIC</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.masque_http2}
                    onChange={(e) => void updateSettings({ masque_http2: e.target.checked })}
                  />
                </div>

                <div className="field" style={{ marginTop: 10 }}>
                  <label htmlFor="awg-paste">Быстрый импорт текста WireGuard / AmneziaWG .conf</label>
                  <textarea
                    id="awg-paste"
                    className="textarea"
                    value={awgConfText}
                    onChange={(e) => setAwgConfText(e.target.value)}
                    placeholder="[Interface]&#10;PrivateKey = ...&#10;Jc = 4&#10;..."
                  />
                  <div className="row-actions" style={{ marginTop: 4 }}>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => void handleSaveAwgConf()}
                    >
                      Проверить и сохранить .conf
                    </button>
                    {settings.awg_conf_path && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => void updateSettings({ awg_conf_path: "" })}
                      >
                        Сбросить на авто-WARP
                      </button>
                    )}
                  </div>
                </div>

                {awgProbe && (
                  <div
                    className={`banner ${awgProbe.ok ? "ok" : "err"}`}
                    style={{ marginTop: 10 }}
                  >
                    <span className="mono">
                      {awgProbe.ok
                        ? `AWG Handshake OK: ${awgProbe.endpoint} (${awgProbe.rtt_ms} мс)`
                        : `AWG Handshake FAIL: ${awgProbe.error}`}
                    </span>
                  </div>
                )}

                <div className="form-grid" style={{ marginTop: 12 }}>
                  <div className="field">
                    <label htmlFor="split-domains">Через WARP (домены через запятую)</label>
                    <input
                      id="split-domains"
                      className="input mono"
                      value={settings.warp_split_domains}
                      onChange={(e) =>
                        void updateSettings({ warp_split_domains: e.target.value })
                      }
                      placeholder="discord.com, instagram.com"
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="bypass-domains">Напрямую без WARP (домены через запятую)</label>
                    <input
                      id="bypass-domains"
                      className="input mono"
                      value={settings.bypass_domains}
                      onChange={(e) => void updateSettings({ bypass_domains: e.target.value })}
                      placeholder="my-local-site.ru"
                    />
                  </div>
                </div>
              </section>
            </>
          )}

          {tab === "diagnostics" && (
            <>
              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">Диагностика системы (Doctor)</h2>
                    <p className="card-sub">
                      Проверка локальных драйверов и живого резолва Smart-DNS без регистрации.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={doctorBusy}
                    onClick={() => void handleRunDoctor()}
                  >
                    {doctorBusy ? "Замеряем…" : "Запустить Doctor"}
                  </button>
                </div>

                <div className="metrics-grid">
                  <div className="metric-tile">
                    <div className="metric-label">wintun.dll</div>
                    <div className="metric-val" style={{ fontSize: 12 }}>
                      {runtime.wintun_path ? "Найден" : "Не найден"}
                    </div>
                  </div>
                  <div className="metric-tile">
                    <div className="metric-label">warpscout.exe</div>
                    <div className="metric-val" style={{ fontSize: 12 }}>
                      {runtime.warpscout_path ? "Найден" : "Опционально"}
                    </div>
                  </div>
                  <div className="metric-tile">
                    <div className="metric-label">MASQUE конфиг</div>
                    <div className="metric-val" style={{ fontSize: 12 }}>
                      {doctor?.masque_config_exists ? "Сохранён" : "Авто-рег"}
                    </div>
                  </div>
                  <div className="metric-tile">
                    <div className="metric-label">Кэш Автопилота</div>
                    <div className="metric-val" style={{ fontSize: 12 }}>
                      {doctor?.autopilot_store_exists ? "Есть" : "Пуст"}
                    </div>
                  </div>
                </div>

                {doctor && (
                  <table className="table tabular" style={{ marginTop: 10 }}>
                    <thead>
                      <tr>
                        <th>Домен</th>
                        <th>Канал</th>
                        <th>Статус</th>
                        <th>RTT</th>
                        <th>Ответ IPv4</th>
                      </tr>
                    </thead>
                    <tbody>
                      {doctor.dns_probes.map((p) => (
                        <tr key={p.domain}>
                          <td className="mono">{p.domain}</td>
                          <td>{p.category}</td>
                          <td>
                            <span className={`badge ${p.ok ? "ok" : "err"}`}>
                              {p.ok ? "OK" : "FAIL"}
                            </span>
                          </td>
                          <td>{p.elapsed_ms} мс</td>
                          <td className="mono">{p.ips.join(", ") || "—"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </section>

              <section className="card">
                <div className="card-header">
                  <div>
                    <h2 className="card-title">Живой журнал ядра ({logs.length})</h2>
                    {runtime.log_file_path && (
                      <div className="card-sub mono">{runtime.log_file_path}</div>
                    )}
                  </div>
                  <div className="row-actions">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => void refreshLogs()}
                    >
                      Обновить
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        const text = logs
                          .map((l) => `${l.ts} [${l.level}] ${l.message}`)
                          .join("\n");
                        void handleCopy(text || "(пусто)", "логи");
                      }}
                    >
                      Копировать
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={async () => {
                        await invoke("clear_logs");
                        setLogs([]);
                      }}
                    >
                      Очистить
                    </button>
                  </div>
                </div>

                <div className="log-box" role="log" aria-live="polite">
                  {logs.length === 0 ? (
                    <div style={{ color: "var(--text-muted)" }}>
                      Логи появятся после запуска подключения или диагностики.
                    </div>
                  ) : (
                    logs.map((entry, idx) => (
                      <div key={idx} className="log-line">
                        <span className="log-ts">{entry.ts}</span>
                        <span className={`log-lvl-${entry.level}`}>{entry.level}</span>
                        <span>{entry.message}</span>
                      </div>
                    ))
                  )}
                </div>
              </section>
            </>
          )}
        </div>
      </main>

      {toast && (
        <div className="toast" role="status" aria-live="polite">
          {toast}
        </div>
      )}
    </div>
  );
}
