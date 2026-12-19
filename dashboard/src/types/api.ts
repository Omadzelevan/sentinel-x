export type Role = "admin" | "operator" | "viewer";
export type DeviceKind = "esp32" | "agent" | "virtual";
export type DeviceStatus = "online" | "offline" | "disabled";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type RemoteKind = "screen" | "terminal" | "file";
export type RemoteState =
  | "pending_consent"
  | "active"
  | "stopped"
  | "denied"
  | "expired"
  | "failed";
export type ScanKind = "port" | "vuln" | "bruteforce" | "arp";
export type ScanStatus = "queued" | "running" | "completed" | "failed" | "rejected";

export interface TokenUser {
  id: number;
  username: string;
  email: string;
  role: Role;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  user: TokenUser;
}

export interface Agent {
  agent_id: string;
  hostname: string | null;
  os_name: string | null;
  os_version: string | null;
  architecture: string | null;
  agent_version: string | null;
  status: DeviceStatus;
  capabilities: string[];
  consent_required: boolean;
  last_seen_at: string | null;
  last_telemetry: Record<string, unknown> | null;
}

export interface Device {
  device_id: string;
  name: string;
  kind: DeviceKind;
  status: DeviceStatus;
  api_key_prefix: string;
  platform: string | null;
  firmware_version: string | null;
  ip_address: string | null;
  last_seen_at: string | null;
  created_at: string;
  attributes: Record<string, unknown>;
  agent: Agent | null;
}

export interface DeviceRegistration {
  device: Device;
  agent_id: string | null;
  api_key: string;
  ws_url: string;
  warning: string;
}

export interface RotatedKey {
  device_id: string;
  api_key: string;
  warning: string;
}

export interface MemoryStats {
  total: number;
  available: number;
  used: number;
  percent: number;
}

export interface DiskStats {
  device: string;
  mountpoint: string;
  fstype: string;
  total: number;
  used: number;
  percent: number;
}

export interface NetworkCounters {
  bytes_sent: number;
  bytes_recv: number;
  packets_sent: number;
  packets_recv: number;
  connections: number;
  sent_bps: number | null;
  recv_bps: number | null;
}

export interface OsInfo {
  system: string;
  release: string;
  version: string;
  machine: string;
  hostname: string;
  boot_time: number | null;
  uptime_seconds: number;
}

export interface SystemStats {
  cpu_percent: number;
  cpu_per_core: number[];
  cpu_freq_mhz: number | null;
  load_avg: number[] | null;
  memory: MemoryStats;
  swap: MemoryStats | null;
  disks: DiskStats[];
  network: NetworkCounters;
  os: OsInfo;
  process_count: number;
  battery: Record<string, unknown> | null;
  captured_at: string | null;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  username: string | null;
  status: string | null;
  cpu_percent: number;
  memory_percent: number;
  memory_rss: number;
  exe: string | null;
  create_time: number | null;
  critical: boolean;
}

export interface ProcessList {
  items: ProcessInfo[];
  total: number;
  captured_at: string | null;
}

export interface InterfaceInfo {
  name: string;
  ipv4: string[];
  ipv6: string[];
  mac: string | null;
  is_up: boolean;
  is_loopback: boolean;
  speed_mbps: number | null;
}

export interface ConnectionInfo {
  laddr: string;
  raddr: string | null;
  status: string;
  pid: number | null;
  process: string | null;
  family: string;
}

export interface ArpEntry {
  ip: string;
  mac: string;
  interface: string | null;
  vendor: string | null;
  state: string | null;
}

export interface NetworkInfo {
  hostname: string | null;
  interfaces: InterfaceInfo[];
  connections: ConnectionInfo[];
  arp: ArpEntry[];
  captured_at: string | null;
}

export interface TelemetryPoint {
  captured_at: string;
  cpu_percent: number | null;
  memory_percent: number | null;
  disk_percent: number | null;
  net_sent_bps: number | null;
  net_recv_bps: number | null;
  process_count: number | null;
}

export interface SecurityEvent {
  event_id: string;
  event_type: string;
  severity: Severity;
  source: string;
  title: string;
  description: string;
  device_id: string | null;
  agent_id: string | null;
  data: Record<string, unknown>;
  created_at: string;
  acknowledged_at: string | null;
  acknowledged_by: number | null;
}

export interface SecurityEventPage {
  items: SecurityEvent[];
  total: number;
  limit: number;
  offset: number;
  unacknowledged: number;
}

export interface RemoteSession {
  session_id: string;
  agent_id: string | null;
  kind: RemoteKind;
  state: RemoteState;
  options: Record<string, unknown>;
  started_at: string | null;
  consented_at: string | null;
  ended_at: string | null;
  ended_reason: string | null;
  created_at: string;
}

export interface ScanJob {
  scan_id: string;
  kind: ScanKind;
  status: ScanStatus;
  targets: string[];
  ports: number[];
  options: Record<string, unknown>;
  summary: Record<string, unknown>;
  requested_by: number | null;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  created_at: string;
}

export interface ScanResult {
  id: number;
  target: string;
  port: number | null;
  protocol: string;
  state: string;
  service: string | null;
  version: string | null;
  risk: string | null;
  detail: string | null;
  recommendation: string | null;
}

export interface ScanDetail {
  job: ScanJob;
  results: ScanResult[];
}

export interface SecuritySummary {
  unacknowledged: number;
  total_events: number;
  last_24h: number;
  by_severity: Record<string, number>;
  scans_total: number;
  scans_running: number;
  network_devices: number;
  last_event_at: string | null;
}

export interface NetworkDevice {
  id: number;
  ip_address: string;
  mac_address: string | null;
  hostname: string | null;
  vendor: string | null;
  device_type: string;
  subnet: string | null;
  is_authorized: boolean;
  first_seen_at: string;
  last_seen_at: string;
}

export interface Overview {
  devices_total: number;
  devices_online: number;
  devices_offline: number;
  esp32_online: number;
  agents_online: number;
  active_remote_sessions: number;
  unacknowledged_events: number;
  events_last_24h: number;
  network_devices: number;
  wifi_networks_detected: number;
  ble_devices_detected: number;
  dashboards_connected: number;
  recent_events: SecurityEvent[];
  latest_scan: ScanJob | null;
  server_time: string;
  lab_allowlist: string[];
  demo_mode: boolean;
}

export interface DashboardStats {
  devices: { online: number; offline: number; disabled: number; total: number };
  agents_online: number;
  active_remote_sessions: number;
  unacknowledged_events: number;
  last_scan: { scan_id: string; kind: ScanKind; status: ScanStatus; created_at: string } | null;
  server_time: string;
}

export interface Health {
  status: string;
  service: string;
  version: string;
  environment: string;
  database: string;
  connected_agents: number;
  dashboards: number;
  time: string;
}

export interface AuditLog {
  id: number;
  actor_id: number | null;
  actor_label: string | null;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  outcome: string;
  ip_address: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface AuditPage {
  items: AuditLog[];
  total: number;
  limit: number;
  offset: number;
}

export interface SettingsResponse {
  values: Record<string, unknown>;
  readonly: Record<string, unknown>;
}

export interface UserRow {
  id: number;
  username: string;
  email: string;
  role: Role;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface WsTicket {
  ticket: string;
  expires_in: number;
  url: string;
}

export interface WsEnvelope<T = unknown> {
  id: string;
  type: string;
  ts: string;
  data: T;
}

export interface WifiObservation {
  ssid: string;
  bssid: string;
  rssi: number | null;
  channel: number | null;
  auth: string;
  hidden: boolean;
}

export interface BleObservation {
  address: string;
  name: string | null;
  rssi: number | null;
  address_type: string;
  vendor: string | null;
  type: string;
}

export interface DeviceTelemetry {
  device_id: string;
  name: string;
  wifi?: WifiObservation[];
  ble?: BleObservation[];
  status?: {
    battery_percent?: number;
    battery_mv?: number;
    charging?: boolean;
    rssi?: number;
    ip?: string;
    connected_ssid?: string;
    uptime_s?: number;
    free_heap?: number;
  };
}

export interface FileListing {
  path: string;
  roots: string[];
  parent: string | null;
  entries: {
    name: string;
    path: string;
    type: "file" | "directory" | string;
    size: number | null;
    modified_at: string | null;
  }[];
  truncated: boolean;
}

export interface FileRead {
  path: string;
  encoding: "utf-8" | "base64";
  text: string | null;
  data_b64: string;
  bytes_returned: number;
  size: number;
  truncated: boolean;
}

export interface TerminalResult {
  command: string;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  truncated: boolean;
  timed_out: boolean;
  duration_ms: number;
}


export interface ThreatSummary {
  active_incidents: number;
  critical_incidents: number;
  total_risk_score: number;
  devices_at_risk: number;
  recent_events_24h: number;
  timestamp: string;
}

export interface ThreatIncidentSummary {
  incident_id: string;
  title: string;
  severity: string;
  risk_score: number;
  event_count: number;
  detected_at: string;
}

export interface DefenseAction {
  action: string;
  priority?: string;
  category?: string;
  estimated_effort?: string;
}

export interface ThreatIncidentDetail extends ThreatIncidentSummary {
  resolved_at: string | null;
  assigned_to: string | null;
  correlation_key?: string;
  defense_actions: DefenseAction[];
}

export interface DefenseRecommendation {
  action: string;
  priority: string;
  category: string;
  estimated_effort: string;
  event_type?: string;
}

export interface DeviceThreatAssessment {
  mac_address?: string;
  risk_score: number;
  level: string;
  factors: string[];
  recommended_actions: string[];
  confidence: number;
  threat_level?: string;
}

export interface ServiceStatus {
  service_name?: string;
  display_name?: string;
  status?: string;
  start_type?: string;
  [key: string]: unknown;
}

export interface ServiceActionResult {
  ok: boolean;
  agent_id: string;
  action: string;
  result: Record<string, unknown>;
}
