export type RoutingMode = "hybrid" | "dpi" | "warp" | "masque";
export type TransportScope = "local" | "tun";
export type ThemeMode = "daylight" | "obsidian";
export type NavTab = "dashboard" | "autopilot" | "network" | "diagnostics";

export interface DesktopSettings {
  theme: ThemeMode;
  transport_scope: TransportScope;
  routing_mode: RoutingMode;
  dpi_preset: string;
  autopilot_enabled: boolean;
  custom_dsl: string;
  socks_port: number;
  lan_share: boolean;
  dns_enabled: boolean;
  dns_port: number;
  ai_smart_dns: boolean;
  game_smart_dns: boolean;
  youtube_eu_doh: boolean;
  tg_enabled: boolean;
  tg_port: number;
  tg_secret: string;
  tg_default_domains: boolean;
  masque_port: number;
  masque_http2: boolean;
  masque_sni: string;
  awg_conf_path: string;
  warp_split_domains: string;
  bypass_domains: string;
  system_proxy: boolean;
  minimize_to_tray: boolean;
  lan_user: string;
  lan_pass: string;
  autostart: boolean;
  auto_connect: boolean;
  hotkey_enabled: boolean;
  dns_provider: string;
  custom_doh_url: string;
  ai_dot_sni: string;
  dns_fallback_ip: string;
  suppress_aaaa: boolean;
  saved_strategies: SavedStrategy[];
}

export interface SavedStrategy {
  id: string;
  name: string;
  dsl: string;
}

export interface StrategyTemplate {
  id: string;
  name: string;
  description: string;
  dsl: string;
  source: string;
  windows_warnings: string[];
}

export interface RemoteCatalog {
  source_url: string;
  fetched_at_unix: number;
  entries: StrategyTemplate[];
}

export interface BatchStrategyResult {
  index: number;
  dsl: string;
  ok: boolean;
  handshake_ms: number;
  total_ms: number;
  rtt_ms: number;
  domains_passed: number;
  domains_total: number;
  windows_warnings: string[];
  error: string;
  score: number;
}

export interface BatchTestReport {
  results: BatchStrategyResult[];
  tested: number;
  ok_count: number;
  best_dsl: string | null;
  best_index: number | null;
  elapsed_ms: number;
}

export interface DpiTelemetry {
  running: boolean;
  listenPort?: number;
  preset?: string;
  activeConns?: number;
  totalConns?: number;
  handshakeOk?: number;
  zeroEof?: number;
  tcpResets?: number;
  synTimeouts?: number;
  tlsBlackholes?: number;
  throttled16kb?: number;
  rxBytes?: number;
  txBytes?: number;
  groupWins?: number[];
}

export interface AutopilotTelemetry {
  state: string;
  diagnosis?: string;
  activeLabel?: string;
  scoreBps?: number;
  handshakeMs?: number;
  recommendWarp?: boolean;
  fromCache?: boolean;
  mutationsCount?: number;
  cachedTriplets?: number;
  synthesizedArgs?: string;
  tspuProfile?: string;
}

export interface DnsTelemetry {
  running: boolean;
  listen?: string;
  queriesTotal?: number;
  repliesOk?: number;
  repliesFailed?: number;
}

export interface TgProxyTelemetry {
  running: boolean;
  listen?: string;
  tgLink?: string;
  socks?: string | null;
  restarts?: number;
  error?: string | null;
}

export interface MasqueTelemetry {
  running: boolean;
  listen?: string;
  endpoint?: string;
  transport?: string;
  sni?: string;
  error?: string | null;
}

export interface TunTelemetry {
  running: boolean;
  adapter?: string;
  adapterIndex?: number;
  physicalIfIndex?: number;
  mode?: string;
  router?: {
    running?: boolean;
    activeTcpFlows?: number;
    dpiFlows?: number;
    telegramFlows?: number;
    droppedQuic?: number;
    tunRxPkts?: number;
    tunTxPkts?: number;
    dnsQueries?: number;
    dnsCacheHits?: number;
    dnsAiSplit?: number;
    warpMode?: string;
    awgConnected?: boolean;
    awgHandshakes?: number;
    warpSplitPkts?: number;
  };
}

export interface EngineStatusPayload {
  service: string;
  version: string;
  dpi: DpiTelemetry;
  autopilot: AutopilotTelemetry;
  dns: DnsTelemetry;
  tg_proxy: TgProxyTelemetry;
  masque: MasqueTelemetry;
  tun: TunTelemetry;
  warpscout: string | null;
}

export interface AppRuntimeState {
  phase: "stopped" | "starting" | "running" | "stopping" | "error";
  error: string | null;
  is_admin: boolean;
  wintun_path: string | null;
  warpscout_path: string | null;
  socks_addr: string | null;
  dns_addr: string | null;
  tg_link: string | null;
  tg_listen: string | null;
  masque_addr: string | null;
  tun_summary: string | null;
  system_proxy_addr: string | null;
  api_addr: string | null;
  conflicting_tuns: string[];
  log_file_path: string;
  api_token_path: string;
  status: EngineStatusPayload | null;
}

export interface ProbeChannelStatus {
  ok: boolean;
  rtt_ms: number;
  detail: string;
}

export interface NetworkProbeReport {
  dpi: ProbeChannelStatus;
  awg: ProbeChannelStatus;
  masque: ProbeChannelStatus;
  runet_ok: boolean | null;
  recommended_mode: RoutingMode | null;
  recommend_masque_http2: boolean;
  reason_code: string;
  reason_ru: string;
  elapsed_ms: number;
}

export interface PresetItem {
  key: string;
  code_name: string;
  dsl: string;
}

export interface DnsProbeResult {
  domain: string;
  category: string;
  ok: boolean;
  ips: string[];
  elapsed_ms: number;
}

export interface DoctorReport {
  version: string;
  wintun_dll: string | null;
  warpscout_exe: string | null;
  masque_config_exists: boolean;
  autopilot_store_exists: boolean;
  dns_probes: DnsProbeResult[];
}

export interface LogEntry {
  ts: string;
  level: string;
  message: string;
}

export interface AwgProbeResult {
  ok: boolean;
  endpoint: string | null;
  rtt_ms: number | null;
  error: string | null;
}
