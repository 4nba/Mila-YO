import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { AboutDialog } from "./AboutDialog";
import { Icon, type IconName } from "./icons";
import type {
  AppRuntimeState,
  AwgProbeResult,
  BatchTestReport,
  DesktopSettings,
  DoctorReport,
  LogEntry,
  NavTab,
  NetworkProbeReport,
  PresetItem,
  RemoteCatalog,
  RoutingMode,
  SavedStrategy,
  StrategyTemplate,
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
  lan_user: "milayo",
  lan_pass: "",
  autostart: false,
  auto_connect: false,
  hotkey_enabled: true,
  dns_provider: "auto",
  custom_doh_url: "",
  ai_dot_sni: "auto",
  dns_fallback_ip: "1.1.1.1",
  suppress_aaaa: true,
  saved_strategies: [],
};

const DNS_PROVIDERS: { id: string; label: string }[] = [
  { id: "auto", label: "Auto (встроенный набор)" },
  { id: "adguard", label: "AdGuard DNS" },
  { id: "yandex", label: "Яндекс DNS" },
  { id: "cloudflare", label: "Cloudflare 1.1.1.1" },
  { id: "quad9", label: "Quad9" },
  { id: "google", label: "Google Public DNS" },
  { id: "malw", label: "Malw (dns.malw.link)" },
  { id: "astracat", label: "AstraCat DNS" },
  { id: "custom", label: "Свой DoH URL (HTTPS)" },
];

function generateLanPassword(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
  const bytes = new Uint8Array(20);
  crypto.getRandomValues(bytes);
  let out = "";
  for (const b of bytes) {
    out += alphabet[b % alphabet.length];
  }
  return out;
}

const APP_VERSION = __APP_VERSION__;

const NAV_ITEMS: { id: NavTab; label: string; icon: IconName }[] = [
  { id: "dashboard", label: "Обзор", icon: "dashboard" },
  { id: "autopilot", label: "Автопилот и DPI", icon: "bolt" },
  { id: "network", label: "Сеть и туннели", icon: "network" },
  { id: "diagnostics", label: "Диагностика и логи", icon: "pulse" },
];

const MODES: {
  id: RoutingMode;
  title: string;
  badge?: string;
  desc: string;
  hint: string;
  icon: IconName;
}[] = [
  {
    id: "hybrid",
    title: "Гибрид",
    badge: "Авто",
    icon: "layers",
    desc: "DPI и туннель для заблокированных сайтов",
    hint: "YouTube и быстрые сайты через DPI, заблокированные сайты и звонки Telegram — через WARP AWG",
  },
  {
    id: "dpi",
    title: "DPI",
    icon: "bolt",
    desc: "DPI-обход, Smart-DNS и Telegram без VPN",
    hint: "Локальный каскадный desync + Smart-DNS + Telegram WS без внешнего VPN-туннеля",
  },
  {
    id: "warp",
    title: "WARP AWG",
    icon: "shield",
    desc: "Полный туннель WireGuard / AmneziaWG",
    hint: "Полный L3-туннель WireGuard / AmneziaWG (авто-WARP или свой .conf)",
  },
  {
    id: "masque",
    title: "WARP MASQUE",
    icon: "cloud",
    desc: "Cloudflare WARP через QUIC или TCP",
    hint: "Туннель Cloudflare поверх HTTP/3 (QUIC) или HTTP/2 TCP; в TUN — системный туннель всего ПК",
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

type Tone = "ok" | "warn" | "err" | "muted";

const DIAGNOSIS_INFO: Record<string, { label: string; tone: Tone }> = {
  idle: { label: "Ожидание", tone: "muted" },
  probing: { label: "Проверка сети…", tone: "warn" },
  dpi_bypass_active: { label: "DPI-обход активен", tone: "ok" },
  tspu_throttled_16kb: { label: "Ограничение 16 КБ", tone: "warn" },
  tspu_hard_block: { label: "Жёсткая блокировка", tone: "err" },
  regional_whitelist: { label: "Белый список провайдера", tone: "warn" },
  offline: { label: "Сеть недоступна", tone: "err" },
};

const AUTOPILOT_STATE_LABELS: Record<string, string> = {
  idle: "Ожидание",
  probing: "Сканирование сети…",
  active: "Активен",
  warp_recommended: "Рекомендован WARP",
  offline: "Нет сети",
};

function diagnosisInfo(raw?: string | null): { label: string; tone: Tone } {
  if (!raw) return { label: "—", tone: "muted" };
  return DIAGNOSIS_INFO[raw] ?? { label: raw, tone: "muted" };
}

function autopilotStateLabel(raw?: string | null): string {
  if (!raw) return "—";
  return AUTOPILOT_STATE_LABELS[raw] ?? raw;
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
    api_token_path: "",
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
  const [aboutOpen, setAboutOpen] = useState(false);
  const [copiedField, setCopiedField] = useState<string | null>(null);
  const [importText, setImportText] = useState("");
  const [catalog, setCatalog] = useState<StrategyTemplate[]>([]);
  const [remoteCatalog, setRemoteCatalog] = useState<RemoteCatalog | null>(null);
  const [remoteUrl, setRemoteUrl] = useState("");
  const [remoteBusy, setRemoteBusy] = useState(false);
  const [remoteError, setRemoteError] = useState<string | null>(null);
  const [savedName, setSavedName] = useState("");
  const [batchBusy, setBatchBusy] = useState<false | "builtin" | "remote">(false);
  const [batchReport, setBatchReport] = useState<BatchTestReport | null>(null);
  const [batchSource, setBatchSource] = useState<"builtin" | "remote">("builtin");
  const [batchError, setBatchError] = useState<string | null>(null);
  const settingsRef = useRef<DesktopSettings>(DEFAULT_SETTINGS);
  const copiedTimer = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (copiedTimer.current) window.clearTimeout(copiedTimer.current);
    },
    [],
  );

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
        const [loaded, loadedPresets, loadedCatalog, initialState] = await Promise.all([
          invoke<DesktopSettings>("get_settings"),
          invoke<PresetItem[]>("get_presets"),
          invoke<StrategyTemplate[]>("get_strategy_catalog"),
          invoke<AppRuntimeState>("get_state"),
        ]);
        if (!active) return;
        // New fields may be absent in settings files written by older versions.
        const merged: DesktopSettings = { ...DEFAULT_SETTINGS, ...loaded };
        merged.saved_strategies = Array.isArray(loaded.saved_strategies)
          ? loaded.saved_strategies
          : [];
        settingsRef.current = merged;
        setSettings(merged);
        setDslInput(merged.custom_dsl || "");
        setPresets(loadedPresets);
        setCatalog(loadedCatalog);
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
    async (patch: Partial<DesktopSettings>): Promise<DesktopSettings> => {
      const next = { ...settingsRef.current, ...patch };
      settingsRef.current = next;
      setSettings(next);
      try {
        await invoke("save_settings", { settings: next });
      } catch (err) {
        showToast(`Ошибка сохранения: ${String(err)}`);
      }
      return next;
    },
    [showToast],
  );

  const isBusy = runtime.phase === "starting" || runtime.phase === "stopping";
  const isRunning = runtime.phase === "running";
  const needsAdminForTun = settings.transport_scope === "tun" && !runtime.is_admin;
  const needsWintunForTun = settings.transport_scope === "tun" && !runtime.wintun_path;
  const needsLanPassword =
    settings.lan_share && settings.transport_scope === "local" && !settings.lan_pass.trim();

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
      const current = settingsRef.current;
      await invoke("save_settings", { settings: current });
      const next = await invoke<AppRuntimeState>("start_engine", { settings: current });
      setRuntime(next);
      showToast("Mila YO запущен");
    } catch (err) {
      await refreshState();
      showToast(`Ошибка запуска: ${String(err)}`);
    }
  };

  const handleCopy = async (text: string, label: string, key?: string) => {
    try {
      await navigator.clipboard.writeText(text);
      if (key) {
        setCopiedField(key);
        if (copiedTimer.current) window.clearTimeout(copiedTimer.current);
        copiedTimer.current = window.setTimeout(() => setCopiedField(null), 1800);
      }
      showToast(`Скопировано: ${label}`);
    } catch {
      showToast("Не удалось скопировать в буфер");
    }
  };

  const closeAbout = useCallback(() => setAboutOpen(false), []);

  const handleOpenExternal = async (url: string) => {
    try {
      await invoke("open_external", { url });
    } catch (err) {
      showToast(`Не удалось открыть ссылку: ${String(err)}`);
    }
  };

  const handleRelaunchAdmin = async () => {
    try {
      const next = { ...settingsRef.current, transport_scope: "tun" as TransportScope };
      await updateSettings(next);
      await invoke("save_settings", { settings: next });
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
      await invoke("save_settings", { settings: settingsRef.current });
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
      setDslInput("");
      await updateSettings({ custom_dsl: "", autopilot_enabled: true });
      await invoke("trigger_rescan");
      showToast("Запущено пересканирование Автопилота");
      await refreshState();
    } catch (err) {
      showToast(String(err));
    }
  };

  const handleToggleLanShare = async (enabled: boolean) => {
    if (!enabled) {
      await updateSettings({ lan_share: false });
      return;
    }
    const current = settingsRef.current;
    const pass = current.lan_pass.trim() ? current.lan_pass : generateLanPassword();
    await updateSettings({
      lan_share: true,
      lan_user: current.lan_user.trim() || "milayo",
      lan_pass: pass,
    });
  };

  const handleImportSettings = async () => {
    const payload = importText.trim();
    if (!payload) {
      showToast("Вставьте JSON настроек для импорта");
      return;
    }
    try {
      const imported = await invoke<DesktopSettings>("import_settings", { payload });
      const merged: DesktopSettings = { ...DEFAULT_SETTINGS, ...imported };
      settingsRef.current = merged;
      setSettings(merged);
      setDslInput(merged.custom_dsl || "");
      setImportText("");
      showToast("Настройки импортированы");
    } catch (err) {
      showToast(`Ошибка импорта: ${String(err)}`);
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
          const winWarnings: string[] = Array.isArray(parsed.windows_warnings)
            ? parsed.windows_warnings
            : [];
          if (clean.length > 0) {
            showToast(
              winWarnings.length > 0
                ? `Стратегия применена, но ${winWarnings.length} флаг(ов) не работают на Windows: ${winWarnings[0]}`
                : `Применена ручная стратегия (${parsed.groups ?? 1} гр.)`,
            );
          } else if (parsed.autopilot_enabled === false) {
            showToast("Стратегия снята, но Автопилот был отключён при запуске — перезапустите подключение");
          } else {
            showToast("Автопилот снова активен");
          }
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

  const handleLoadRemoteCatalog = async () => {
    setRemoteBusy(true);
    setRemoteError(null);
    try {
      const cat = await invoke<RemoteCatalog>("fetch_remote_strategies", {
        url: remoteUrl.trim() ? remoteUrl.trim() : null,
      });
      setRemoteCatalog(cat);
      showToast(`Загружено стратегий: ${cat.entries.length}`);
    } catch (err) {
      setRemoteError(String(err));
      showToast(`Каталог: ${String(err)}`);
    } finally {
      setRemoteBusy(false);
    }
  };

  const handleBatchTest = async (source: "builtin" | "remote") => {
    const entries = source === "remote" ? remoteCatalog?.entries ?? [] : catalog;
    const strategies = entries.map((e) => e.dsl).slice(0, 80);
    if (strategies.length === 0) {
      showToast(source === "remote" ? "Сначала загрузите онлайн-каталог" : "Каталог пуст");
      return;
    }
    setBatchBusy(source);
    setBatchError(null);
    setBatchSource(source);
    try {
      const rep = await invoke<BatchTestReport>("batch_test_strategies", {
        strategies,
        mobile: settingsRef.current.dpi_preset === "mobile",
        timeoutMs: 5000,
      });
      setBatchReport(rep);
      showToast(
        rep.best_dsl
          ? `Лучшая найдена: OK ${rep.ok_count}/${rep.tested} за ${(rep.elapsed_ms / 1000).toFixed(1)} с`
          : `Ни одна из ${rep.tested} стратегий не прошла пробу`,
      );
    } catch (err) {
      setBatchError(String(err));
      showToast(`Батч-тест: ${String(err)}`);
    } finally {
      setBatchBusy(false);
    }
  };

  const handleSaveCurrentStrategy = async () => {
    const dsl = dslInput.trim();
    if (!dsl) {
      showToast("Введите DSL-стратегию для сохранения");
      return;
    }
    const name = (savedName.trim() || `Моя стратегия ${new Date().toLocaleTimeString("ru-RU")}`).slice(0, 48);
    const existing = settingsRef.current.saved_strategies ?? [];
    const item: SavedStrategy = { id: `saved_${Date.now()}`, name, dsl };
    const next = [item, ...existing.filter((s) => s.name !== name)].slice(0, 32);
    setSavedName("");
    await updateSettings({ saved_strategies: next });
    showToast(`Сохранено: ${name}`);
  };

  const handleDeleteSavedStrategy = async (id: string) => {
    const next = (settingsRef.current.saved_strategies ?? []).filter((s) => s.id !== id);
    await updateSettings({ saved_strategies: next });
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

  const currentMode =
    MODES.find((m) => m.id === settings.routing_mode) ?? MODES[0];
  const activeNav = NAV_ITEMS.find((n) => n.id === tab) ?? NAV_ITEMS[0];
  const autoStateRaw = runtime.status?.autopilot?.state ?? null;
  const autoDiagRaw = runtime.status?.autopilot?.diagnosis ?? null;
  const autoDiag = diagnosisInfo(autoDiagRaw);
  const autopilotLabel = isRunning
    ? autoDiag.label
    : autoStateRaw
      ? autopilotStateLabel(autoStateRaw)
      : "Не запущен";
  const autopilotTone: Tone = isRunning ? autoDiag.tone : "muted";
  const heroTone: "idle" | "starting" | "running" | "error" = isRunning
    ? "running"
    : isBusy
      ? "starting"
      : runtime.phase === "error"
        ? "error"
        : "idle";
  const heroTitle =
    heroTone === "running"
      ? "Подключено"
      : heroTone === "starting"
        ? runtime.phase === "stopping"
          ? "Остановка…"
          : "Подключение…"
        : heroTone === "error"
          ? "Ошибка запуска"
          : "Готово к подключению";
  const heroIcon: IconName =
    heroTone === "running"
      ? "shieldCheck"
      : heroTone === "starting"
        ? "bolt"
        : heroTone === "error"
          ? "alert"
          : "power";
  const heroDescription = isRunning
    ? `Режим «${currentMode.title}» · ${
        settings.transport_scope === "tun"
          ? "весь трафик ПК идёт через системный TUN"
          : "локальный прокси для браузеров и приложений"
      }`
    : settings.transport_scope === "tun"
      ? "Системный L3 TUN перехватывает весь трафик ПК без настройки прокси."
      : "Локальный режим без прав администратора: SOCKS5 DPI, Smart\u2011DNS и Telegram WS Proxy.";
  const heroHint = settings.hotkey_enabled
    ? "Ctrl+Alt+M — быстрое управление"
    : settings.transport_scope === "tun"
      ? "Нужны права администратора"
      : "Без прав администратора";
  const isDaylight = settings.theme === "daylight";

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            M
          </div>
          <div>
            <div className="brand-title">Mila YO</div>
            <div className="brand-sub">v{APP_VERSION} · MIT</div>
          </div>
        </div>

        <nav className="nav-list" role="tablist" aria-label="Разделы Mila YO">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              className="nav-btn"
              onClick={() => setTab(item.id)}
            >
              <span className="nav-icon">
                <Icon name={item.icon} size={18} />
              </span>
              <span>{item.label}</span>
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="side-pills">
            <div
              className="pill-row"
              title="Уровень прав процесса: для системного TUN нужен администратор"
            >
              <span className="pill-label">
                <Icon name="key" size={14} />
                Права
              </span>
              <span className={`badge ${runtime.is_admin ? "ok" : ""}`}>
                {runtime.is_admin ? "Администратор" : "Обычные"}
              </span>
            </div>
            <div
              className="pill-row"
              title="Подписанный драйвер Wintun для системного L3 TUN"
            >
              <span className="pill-label">
                <Icon name="shield" size={14} />
                Wintun
              </span>
              <span className={`badge ${runtime.wintun_path ? "ok" : "warn"}`}>
                {runtime.wintun_path ? "Готов" : "Не найден"}
              </span>
            </div>
          </div>
          <button
            type="button"
            className="theme-toggle"
            title="Переключить тему оформления"
            onClick={() =>
              void updateSettings({
                theme: isDaylight ? "obsidian" : "daylight",
              })
            }
          >
            <span>Тема</span>
            <strong className="theme-current">
              <Icon name={isDaylight ? "sun" : "moon"} size={15} />
              {isDaylight ? "Светлая" : "Тёмная"}
            </strong>
          </button>
          <button
            type="button"
            className="about-link"
            title="Сведения о программе, версии и репозитории"
            onClick={() => setAboutOpen(true)}
          >
            <span className="about-link-label">
              <Icon name="info" size={16} />
              О программе
            </span>
            <span className="about-version mono">v{APP_VERSION}</span>
          </button>
        </div>
      </aside>

      <main className="main-pane">
        <header className="topbar">
          <div className="topbar-heading">
            <span className="topbar-icon" aria-hidden="true">
              <Icon name={activeNav.icon} size={17} />
            </span>
            <h1>{activeNav.label}</h1>
          </div>

          <div className="topbar-meta">
            <span
              className={`autopilot-chip tone-${autopilotTone}`}
              title={autoDiagRaw ? `Диагноз: ${autoDiagRaw}` : "Состояние автопилота"}
            >
              <span className="autopilot-chip-label">Автопилот</span>
              <span className="autopilot-chip-value">
                <span className="dot" />
                {autopilotLabel}
              </span>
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
              <section className={`card hero-card is-${heroTone}`}>
                <div className="hero-content">
                  <div className="hero-heading">
                    <div className={`hero-icon is-${heroTone}`} aria-hidden="true">
                      <Icon name={heroIcon} size={26} strokeWidth={1.9} />
                    </div>
                    <div className="hero-copy" aria-live="polite">
                      <div className="eyebrow">Управление подключением</div>
                      <h2 className="hero-title">{heroTitle}</h2>
                      <p className="hero-sub">{heroDescription}</p>
                    </div>
                  </div>

                  <div className="hero-controls">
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
                    {settings.transport_scope === "local" && (
                      <label
                        className={`check-line ${isRunning || isBusy ? "is-disabled" : ""}`}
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
                          Автонастройка прокси Windows для браузеров — откат при остановке
                        </span>
                      </label>
                    )}
                  </div>
                </div>

                <div className="hero-side">
                  <button
                    type="button"
                    className={`power-btn ${isRunning ? "is-running" : ""} ${isBusy ? "is-busy" : ""}`}
                    disabled={
                      isBusy ||
                      (!isRunning &&
                        (needsAdminForTun || needsWintunForTun || needsLanPassword))
                    }
                    onClick={() => void handleTogglePower()}
                  >
                    <Icon name={isBusy ? "bolt" : "power"} size={18} strokeWidth={2} />
                    <span>
                      {isBusy
                        ? runtime.phase === "starting"
                          ? "Подключение…"
                          : "Остановка…"
                        : isRunning
                          ? "Отключить"
                          : "Подключить"}
                    </span>
                  </button>
                  <span className="hero-hint">{heroHint}</span>
                </div>
              </section>

              {needsLanPassword && (
                <div className="banner warn">
                  <span>
                    Для раздачи прокси в локальную сеть нужен логин и пароль (обязательная
                    аутентификация mixed-прокси).
                  </span>
                  {!isRunning && !isBusy && (
                    <button
                      type="button"
                      className="btn btn-warn btn-sm"
                      onClick={() => void handleToggleLanShare(true)}
                    >
                      Сгенерировать пароль
                    </button>
                  )}
                </div>
              )}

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
                    <Icon name="bolt" size={15} />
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
                  {MODES.map((m) => {
                    const selected = settings.routing_mode === m.id;
                    return (
                      <button
                        key={m.id}
                        type="button"
                        role="radio"
                        aria-checked={selected}
                        className="mode-card"
                        disabled={isRunning || isBusy}
                        title={m.hint}
                        onClick={() => void updateSettings({ routing_mode: m.id })}
                      >
                        <div className="mode-head">
                          <span className="mode-title-wrap">
                            <span className="mode-icon" aria-hidden="true">
                              <Icon name={m.icon} size={17} />
                            </span>
                            <span className="mode-name">{m.title}</span>
                          </span>
                          <span className="mode-tail">
                            {m.badge && <span className="badge accent">{m.badge}</span>}
                            <span className="mode-check" aria-hidden="true">
                              {selected && <Icon name="check" size={13} strokeWidth={2.6} />}
                            </span>
                          </span>
                        </div>
                        <span className="mode-desc">{m.desc}</span>
                      </button>
                    );
                  })}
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
                        className={`btn btn-sm copy-btn ${copiedField === "socks" ? "is-copied" : ""}`}
                        disabled={!runtime.socks_addr}
                        onClick={() =>
                          runtime.socks_addr &&
                          void handleCopy(
                            `http://${runtime.socks_addr}`,
                            "HTTP / SOCKS5 прокси",
                            "socks",
                          )
                        }
                      >
                        <Icon name={copiedField === "socks" ? "check" : "copy"} size={14} />
                        {copiedField === "socks" ? "Скопировано" : "Копировать"}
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
                        className={`btn btn-sm copy-btn ${copiedField === "dns" ? "is-copied" : ""}`}
                        disabled={!runtime.dns_addr}
                        onClick={() =>
                          runtime.dns_addr &&
                          void handleCopy(runtime.dns_addr, "Smart-DNS", "dns")
                        }
                      >
                        <Icon name={copiedField === "dns" ? "check" : "copy"} size={14} />
                        {copiedField === "dns" ? "Скопировано" : "Копировать"}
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
                        className={`btn btn-sm copy-btn ${copiedField === "tg" ? "is-copied" : ""}`}
                        disabled={!runtime.tg_link}
                        onClick={() =>
                          runtime.tg_link &&
                          void handleCopy(runtime.tg_link, "tg://proxy", "tg")
                        }
                      >
                        <Icon name={copiedField === "tg" ? "check" : "copy"} size={14} />
                        {copiedField === "tg" ? "Скопировано" : "Копировать"}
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
                        <Icon name="external" size={13} />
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
                      className={`btn btn-sm copy-btn ${copiedField === "masque" ? "is-copied" : ""}`}
                      onClick={() =>
                        runtime.masque_addr &&
                        void handleCopy(`socks5://${runtime.masque_addr}`, "WARP MASQUE", "masque")
                      }
                    >
                      <Icon name={copiedField === "masque" ? "check" : "copy"} size={14} />
                      {copiedField === "masque" ? "Скопировано" : "Копировать"}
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
                    <div className="metric-val metric-text">
                      {autopilotStateLabel(runtime.status?.autopilot?.state ?? "idle")}
                    </div>
                  </div>
                  <div
                    className="metric-tile"
                    title={
                      runtime.status?.autopilot?.diagnosis
                        ? `Код диагноза: ${runtime.status.autopilot.diagnosis}`
                        : undefined
                    }
                  >
                    <div className="metric-label">Диагноз ТСПУ</div>
                    <div className="metric-val metric-text">
                      {diagnosisInfo(runtime.status?.autopilot?.diagnosis).label}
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

                <div style={{ borderTop: "1px solid var(--stroke)", marginTop: 14, paddingTop: 12 }}>
                  <h3 className="card-title" style={{ fontSize: 14 }}>Мои стратегии</h3>
                  <div className="row-actions" style={{ marginTop: 6 }}>
                    <input
                      className="input mono"
                      style={{ flex: "1 1 180px" }}
                      value={savedName}
                      onChange={(e) => setSavedName(e.target.value)}
                      placeholder="Название стратегии"
                      maxLength={48}
                    />
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      onClick={() => void handleSaveCurrentStrategy()}
                    >
                      Сохранить текущую DSL
                    </button>
                  </div>
                  {(settings.saved_strategies ?? []).length === 0 ? (
                    <p className="card-sub" style={{ marginTop: 6 }}>
                      Сохранённых стратегий пока нет — введите DSL выше и нажмите «Сохранить».
                    </p>
                  ) : (
                    <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 8 }}>
                      {(settings.saved_strategies ?? []).map((s) => (
                        <div key={s.id} className="endpoint-box">
                          <span className="endpoint-label">{s.name}</span>
                          <span className="endpoint-value mono" style={{ fontSize: 11.5 }}>{s.dsl}</span>
                          <div className="endpoint-actions">
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => setDslInput(s.dsl)}
                            >
                              В редактор
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-primary"
                              onClick={() => void handleApplyDsl(s.dsl)}
                            >
                              Применить
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm"
                              onClick={() => void handleDeleteSavedStrategy(s.id)}
                            >
                              Удалить
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div style={{ borderTop: "1px solid var(--stroke)", marginTop: 14, paddingTop: 12 }}>
                  <div className="card-header">
                    <div>
                      <h3 className="card-title" style={{ fontSize: 14 }}>Каталог встроенных стратегий</h3>
                      <p className="card-sub">
                        Готовые Windows-совместимые шаблоны + пресеты Vela. Жёлтый значок — есть
                        флаги, которые на Windows работают иначе.
                      </p>
                    </div>
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={batchBusy !== false || catalog.length === 0}
                      onClick={() => void handleBatchTest("builtin")}
                    >
                      {batchBusy === "builtin" ? "Тестируем…" : "Батч-тест встроенных"}
                    </button>
                  </div>
                  <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                    {catalog.map((t) => (
                      <div key={t.id} className="endpoint-box">
                        <div className="mode-head">
                          <span className="endpoint-label">{t.name}</span>
                          <span className={`badge ${t.windows_warnings.length > 0 ? "warn" : "ok"}`}>
                            {t.windows_warnings.length > 0 ? `Windows: ${t.windows_warnings.length} нюанс(ов)` : "Windows OK"}
                          </span>
                        </div>
                        <span className="card-sub">{t.description}</span>
                        <span className="endpoint-value mono" style={{ fontSize: 11.5 }}>{t.dsl}</span>
                        {t.windows_warnings.length > 0 && (
                          <span className="card-sub" style={{ color: "var(--warn, #d97706)" }}>
                            {t.windows_warnings.join(" · ")}
                          </span>
                        )}
                        <div className="endpoint-actions">
                          <button type="button" className="btn btn-sm" onClick={() => setDslInput(t.dsl)}>
                            В редактор
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-primary"
                            onClick={() => void handleApplyDsl(t.dsl)}
                          >
                            Применить
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>

                <div style={{ borderTop: "1px solid var(--stroke)", marginTop: 14, paddingTop: 12 }}>
                  <div className="card-header">
                    <div>
                      <h3 className="card-title" style={{ fontSize: 14 }}>Онлайн-каталог (proxytest_strategies.list)</h3>
                      <p className="card-sub">
                        Загружает публичный список ByeByeDPI (jsDelivr → GitHub) или свой HTTPS-URL.
                        Каждая стратегия проверяется парсером vela-dpi; лимит 256 КБ / 200 стратегий.
                      </p>
                    </div>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={
                          batchBusy !== false ||
                          remoteBusy ||
                          !remoteCatalog ||
                          remoteCatalog.entries.length === 0
                        }
                        onClick={() => void handleBatchTest("remote")}
                      >
                        {batchBusy === "remote" ? "Тестируем…" : "Батч-тест онлайн-каталога"}
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={remoteBusy || batchBusy !== false}
                        onClick={() => void handleLoadRemoteCatalog()}
                      >
                        {remoteBusy ? "Загружаем…" : "Загрузить каталог"}
                      </button>
                    </div>
                  </div>
                  <div className="field">
                    <label htmlFor="remote-catalog-url">Свой HTTPS-URL (опционально)</label>
                    <input
                      id="remote-catalog-url"
                      className="input mono"
                      value={remoteUrl}
                      onChange={(e) => setRemoteUrl(e.target.value)}
                      placeholder="https://example.com/strategies.list"
                    />
                  </div>
                  {remoteError && (
                    <div className="banner err" style={{ marginTop: 8 }}>
                      <span className="mono">{remoteError}</span>
                    </div>
                  )}
                  {remoteCatalog && (
                    <>
                      <p className="card-sub" style={{ marginTop: 8 }}>
                        Загружено {remoteCatalog.entries.length} стратегий из{" "}
                        <span className="mono">{remoteCatalog.source_url}</span>
                      </p>
                      <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 6 }}>
                        {remoteCatalog.entries.map((t) => (
                          <div key={t.id} className="endpoint-box">
                            <div className="mode-head">
                              <span className="endpoint-label">{t.name}</span>
                              {t.windows_warnings.length > 0 && (
                                <span className="badge warn">
                                  Windows: {t.windows_warnings.length}
                                </span>
                              )}
                            </div>
                            <span className="endpoint-value mono" style={{ fontSize: 11.5 }}>{t.dsl}</span>
                            <div className="endpoint-actions">
                              <button type="button" className="btn btn-sm" onClick={() => setDslInput(t.dsl)}>
                                В редактор
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm btn-primary"
                                onClick={() => void handleApplyDsl(t.dsl)}
                              >
                                Применить
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </>
                  )}
                </div>

                {(batchError || batchReport) && (
                  <div style={{ borderTop: "1px solid var(--stroke)", marginTop: 14, paddingTop: 12 }}>
                    <div className="card-header">
                      <div>
                        <h3 className="card-title" style={{ fontSize: 14 }}>
                          Батч-тест: {batchSource === "remote" ? "онлайн-каталог" : "встроенные стратегии"}
                        </h3>
                        {batchReport && (
                          <p className="card-sub">
                            Проверено {batchReport.tested}, прошло {batchReport.ok_count}, время{" "}
                            {(batchReport.elapsed_ms / 1000).toFixed(1)} с. Рейтинг: OK → без
                            Windows-ограничений → доля пройденных доменов → RTT рукопожатия.
                          </p>
                        )}
                      </div>
                      {batchReport?.best_dsl && (
                        <div className="row-actions">
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => setDslInput(batchReport.best_dsl ?? "")}
                          >
                            Лучшую в редактор
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm btn-primary"
                            onClick={() => void handleApplyDsl(batchReport.best_dsl)}
                          >
                            Применить лучшую
                          </button>
                        </div>
                      )}
                    </div>
                    {batchError && (
                      <div className="banner err" style={{ marginTop: 6 }}>
                        <span className="mono">{batchError}</span>
                      </div>
                    )}
                    {batchReport?.best_dsl && (
                      <div className="banner ok" style={{ marginTop: 6 }}>
                        <span className="mono">{batchReport.best_dsl}</span>
                      </div>
                    )}
                    {batchReport && (
                      <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 8 }}>
                        {batchReport.results.slice(0, 10).map((r, i) => (
                          <div key={`${r.index}-${i}`} className="endpoint-box">
                            <div className="mode-head">
                              <span className="endpoint-label">
                                #{i + 1} · {r.rtt_ms} мс · {r.domains_passed}/{r.domains_total}
                                {r.windows_warnings.length > 0
                                  ? ` · Windows-нюансов: ${r.windows_warnings.length}`
                                  : ""}
                              </span>
                              <span className={`badge ${r.ok ? "ok" : "err"}`}>
                                {r.ok ? "OK" : "FAIL"}
                              </span>
                            </div>
                            <span className="endpoint-value mono" style={{ fontSize: 11.5 }}>
                              {r.dsl}
                            </span>
                            {!r.ok && r.error && <span className="card-sub">{r.error}</span>}
                            <div className="endpoint-actions">
                              <button
                                type="button"
                                className="btn btn-sm"
                                onClick={() => setDslInput(r.dsl)}
                              >
                                В редактор
                              </button>
                              <button
                                type="button"
                                className="btn btn-sm btn-primary"
                                onClick={() => void handleApplyDsl(r.dsl)}
                              >
                                Применить
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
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
                <div className="form-grid" style={{ marginTop: 10 }}>
                  <div className="field">
                    <label htmlFor="dns-provider">DoH-провайдер Smart-DNS</label>
                    <select
                      id="dns-provider"
                      className="input"
                      value={settings.dns_provider}
                      onChange={(e) => void updateSettings({ dns_provider: e.target.value })}
                    >
                      {DNS_PROVIDERS.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.label}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="dns-fallback">Резервный UDP DNS (IP)</label>
                    <input
                      id="dns-fallback"
                      className="input mono"
                      value={settings.dns_fallback_ip}
                      onChange={(e) => void updateSettings({ dns_fallback_ip: e.target.value })}
                      placeholder="1.1.1.1"
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="ai-dot-sni">AI Smart-DNS DoT SNI</label>
                    <input
                      id="ai-dot-sni"
                      className="input mono"
                      value={settings.ai_dot_sni}
                      onChange={(e) => void updateSettings({ ai_dot_sni: e.target.value })}
                      placeholder="auto (dns.magicdns.ru → d.webshiftvpn.ru → dns.bezmezhau.com → free.pereval.top)"
                    />
                  </div>
                  <div className="field">
                    <label htmlFor="custom-doh">Свой DoH URL (для провайдера «custom»)</label>
                    <input
                      id="custom-doh"
                      className="input mono"
                      value={settings.custom_doh_url}
                      onChange={(e) => void updateSettings({ custom_doh_url: e.target.value })}
                      placeholder="https://dns.example/dns-query"
                    />
                  </div>
                </div>
                <div className="toggle-row">
                  <div>
                    <strong>Подавлять AAAA/HTTPS (IPv6 sinkhole)</strong>
                    <div className="card-sub">
                      Убирает IPv6-ответы и отклоняет IPv6 внутри TUN, чтобы приложения сразу шли по IPv4
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.suppress_aaaa}
                    onChange={(e) => void updateSettings({ suppress_aaaa: e.target.checked })}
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
                    <strong>Раздавать mixed-прокси в локальную сеть (0.0.0.0, с паролем)</strong>
                    <div className="card-sub">
                      Только локальный режим: HTTP/SOCKS5 для телевизора и телефона. Smart-DNS, TG WS
                      и MASQUE остаются на 127.0.0.1. Без логина/пароля mixed-прокси не откроется.
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.lan_share}
                    onChange={(e) => void handleToggleLanShare(e.target.checked)}
                  />
                </div>
                {settings.lan_share && settings.transport_scope === "local" && (
                  <div className="form-grid" style={{ marginBottom: 8 }}>
                    <div className="field">
                      <label htmlFor="lan-user">Логин для LAN-прокси</label>
                      <input
                        id="lan-user"
                        className="input mono"
                        value={settings.lan_user}
                        onChange={(e) => void updateSettings({ lan_user: e.target.value })}
                        placeholder="milayo"
                      />
                    </div>
                    <div className="field">
                      <label htmlFor="lan-pass">Пароль для LAN-прокси</label>
                      <input
                        id="lan-pass"
                        className="input mono"
                        value={settings.lan_pass}
                        onChange={(e) => void updateSettings({ lan_pass: e.target.value })}
                        placeholder="Сгенерируйте пароль"
                      />
                    </div>
                    <div className="field" style={{ gridColumn: "1 / -1" }}>
                      <span className="card-sub mono">
                        Для клиентов: socks5://{settings.lan_user || "milayo"}:
                        {settings.lan_pass || "…"}@&lt;IP-этого-ПК&gt;:{settings.socks_port} (SOCKS4a
                        отключён при включённой аутентификации)
                      </span>
                    </div>
                  </div>
                )}
                <div className="toggle-row">
                  <div>
                    <strong>Автонастройка системного прокси Windows (без UAC)</strong>
                    <div className="card-sub">
                      Прописывает HTTP/HTTPS-прокси (CONNECT) в параметрах Windows для браузеров и возвращает обратно при остановке; при аварийном завершении восстанавливает watchdog-процесс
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
                <div className="toggle-row">
                  <div>
                    <strong>Запускать при входе в Windows (свёрнуто в трей)</strong>
                    <div className="card-sub">Запись в HKCU\...\Run с аргументом --minimized</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.autostart}
                    onChange={(e) => void updateSettings({ autostart: e.target.checked })}
                  />
                </div>
                <div className="toggle-row">
                  <div>
                    <strong>Автоматически подключаться при запуске</strong>
                    <div className="card-sub">
                      Сразу запускает движок с сохранёнными настройками (для TUN всё равно нужны права администратора)
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.auto_connect}
                    onChange={(e) => void updateSettings({ auto_connect: e.target.checked })}
                  />
                </div>
                <div className="toggle-row">
                  <div>
                    <strong>Глобальная горячая клавиша Ctrl+Alt+M</strong>
                    <div className="card-sub">Включает/выключает подключение из любого приложения</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={settings.hotkey_enabled}
                    onChange={(e) => void updateSettings({ hotkey_enabled: e.target.checked })}
                  />
                </div>

                <div className="form-grid" style={{ marginTop: 12 }}>
                  <div className="field">
                    <label htmlFor="socks-port">Порт локального прокси (HTTP + SOCKS5)</label>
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
                    <span className="card-sub">
                      Если провайдер блокирует SNI <code>consumer-masque.cloudflareclient.com</code>,
                      Mila YO автоматически переключится на <code>www.cloudflare.com</code> (тот же
                      endpoint и WARP-ключ). Поддерживаются HTTP/3 (рекомендуется) и HTTP/2-фолбэк.
                    </span>
                  </div>
                </div>

                <div className="toggle-row" style={{ marginTop: 8 }}>
                  <div>
                    <strong>Принудительно WARP MASQUE поверх HTTP/2 (TCP)</strong>
                    <div className="card-sub">
                      Если выключено: сначала HTTP/3 (QUIC), при блокировке UDP — автоматический
                      переход на HTTP/2. Работает и в локальном прокси, и в системном TUN
                      («Системный TUN» + режим «WARP MASQUE» = полный туннель всего ПК).
                    </div>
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
                    <label htmlFor="bypass-domains">Напрямую без DPI/WARP (домены через запятую; работает в локальном режиме и TUN DPI/гибрид)</label>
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
                  <div className="metric-tile">
                    <div className="metric-label">API-токен (Bearer)</div>
                    <div className="metric-val mono" style={{ fontSize: 11 }}>
                      {runtime.api_token_path || "—"}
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
                    <h2 className="card-title">Экспорт и импорт настроек (JSON)</h2>
                    <p className="card-sub">
                      Резервная копия всех параметров Mila YO (включая LAN-креды и выбранный режим).
                      Не передавайте резервную копию посторонним.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() =>
                      void handleCopy(JSON.stringify(settings, null, 2), "настройки JSON")
                    }
                  >
                    Скопировать настройки
                  </button>
                </div>
                <div className="field">
                  <label htmlFor="import-settings">Вставьте JSON для импорта</label>
                  <textarea
                    id="import-settings"
                    className="textarea"
                    value={importText}
                    onChange={(e) => setImportText(e.target.value)}
                    placeholder='{"theme":"daylight", ...}'
                  />
                </div>
                <div className="row-actions" style={{ marginTop: 8 }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={!importText.trim()}
                    onClick={() => void handleImportSettings()}
                  >
                    Импортировать настройки
                  </button>
                </div>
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

      <AboutDialog
        open={aboutOpen}
        version={APP_VERSION}
        onClose={closeAbout}
        onOpenExternal={(url) => void handleOpenExternal(url)}
      />

      {toast && (
        <div className="toast" role="status" aria-live="polite">
          {toast}
        </div>
      )}
    </div>
  );
}
