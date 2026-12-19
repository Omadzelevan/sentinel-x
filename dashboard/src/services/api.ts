import type {
  AuditPage,
  Device,
  DeviceRegistration,
  FileListing,
  FileRead,
  Health,
  NetworkInfo,
  NetworkDevice,
  Overview,
  ProcessList,
  RemoteSession,
  RotatedKey,
  ScanDetail,
  ScanJob,
  SecurityEvent,
  SecurityEventPage,
  SecuritySummary,
  ServiceActionResult,
  SettingsResponse,
  ThreatIncidentDetail,
  ThreatIncidentSummary,
  ThreatSummary,
  DeviceThreatAssessment,
  DefenseRecommendation,
  SystemStats,
  TelemetryPoint,
  TokenPair,
  TokenUser,
  UserRow,
  WsTicket,
} from "../types/api";

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined)?.replace(/\/+$/, "") ?? "";
const REFRESH_STORAGE_KEY = "sentinel.refresh_token";

let accessToken: string | null = null;
let refreshToken: string | null = readStoredRefresh();
let refreshInFlight: Promise<TokenPair | null> | null = null;
let onTokensChanged: ((pair: TokenPair) => void) | null = null;
let onAuthLost: (() => void) | null = null;

function readStoredRefresh(): string | null {
  try {
    return sessionStorage.getItem(REFRESH_STORAGE_KEY);
  } catch {
    return null;
  }
}

function writeStoredRefresh(token: string | null): void {
  try {
    if (token) sessionStorage.setItem(REFRESH_STORAGE_KEY, token);
    else sessionStorage.removeItem(REFRESH_STORAGE_KEY);
  } catch {
    // sessionStorage can be disabled by browser policy; the session then lasts
    // only for this page (the access token still lives in memory).
  }
}

export class ApiError extends Error {
  status: number;
  code: string;
  details: unknown;
  requestId: string | null;

  constructor(message: string, status: number, code: string, details: unknown = null, requestId: string | null = null) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
    this.requestId = requestId;
  }
}

export function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === "AbortError";
}

export function errorText(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return "Unexpected error";
}

export function apiUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  return `${API_BASE}${path}`;
}

export function setAuthHandlers(handlers: {
  onTokensChanged?: (pair: TokenPair) => void;
  onAuthLost?: () => void;
}): void {
  onTokensChanged = handlers.onTokensChanged ?? null;
  onAuthLost = handlers.onAuthLost ?? null;
}

export function applyTokenPair(pair: TokenPair): void {
  accessToken = pair.access_token;
  refreshToken = pair.refresh_token;
  writeStoredRefresh(refreshToken);
  onTokensChanged?.(pair);
}

export function clearAuthTokens(): void {
  accessToken = null;
  refreshToken = null;
  writeStoredRefresh(null);
}

export function hasRefreshToken(): boolean {
  return refreshToken !== null;
}

export function getRefreshToken(): string | null {
  return refreshToken;
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  auth?: boolean;
  retryOn401?: boolean;
  signal?: AbortSignal;
}

async function parseError(response: Response): Promise<ApiError> {
  let code = `http_${response.status}`;
  let message = response.statusText || `Request failed with status ${response.status}`;
  let details: unknown = null;
  let requestId: string | null = response.headers.get("X-Request-ID");
  try {
    const payload = (await response.json()) as {
      error?: { code?: string; message?: string; details?: unknown; request_id?: string | null };
    };
    if (payload && typeof payload === "object" && payload.error) {
      code = payload.error.code ?? code;
      message = payload.error.message ?? message;
      details = payload.error.details ?? null;
      requestId = payload.error.request_id ?? requestId;
    }
  } catch {
    // non-JSON error body (proxy error, HTML 502, ...)
  }
  return new ApiError(message, response.status, code, details, requestId);
}

export async function refreshAccessToken(): Promise<TokenPair | null> {
  if (!refreshToken) return null;
  if (refreshInFlight) return refreshInFlight;
  const token = refreshToken;
  refreshInFlight = (async () => {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 8000);
    try {
      const response = await fetch(apiUrl("/api/auth/refresh"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: token }),
        signal: controller.signal,
      });
      if (!response.ok) {
        clearAuthTokens();
        onAuthLost?.();
        return null;
      }
      const pair = (await response.json()) as TokenPair;
      applyTokenPair(pair);
      return pair;
    } catch {
      // Network failure: keep the refresh token so a later retry can succeed.
      return null;
    } finally {
      window.clearTimeout(timeout);
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

export async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, auth = true, retryOn401 = true, signal } = options;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (auth && accessToken) headers.Authorization = `Bearer ${accessToken}`;

  let response: Response;
  try {
    response = await fetch(apiUrl(path), {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
    });
  } catch (error) {
    if (isAbortError(error)) throw error;
    throw new ApiError(
      "Cannot reach the backend. Check that the server is running and the URL is correct.",
      0,
      "network_error",
    );
  }

  if (response.status === 401 && auth && retryOn401 && refreshToken) {
    const pair = await refreshAccessToken();
    if (pair) return request<T>(path, { ...options, retryOn401: false });
  }

  if (!response.ok) {
    throw await parseError(response);
  }
  if (response.status === 204) return undefined as T;
  const text = await response.text();
  if (!text) return undefined as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new ApiError("Backend returned a non-JSON response", response.status, "invalid_response");
  }
}

export function buildQuery(params: Record<string, string | number | boolean | null | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === null || value === undefined || value === "") continue;
    search.set(key, String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : "";
}

export const api = {
  auth: {
    login: (username: string, password: string) =>
      request<TokenPair>("/api/auth/login", {
        method: "POST",
        body: { username, password },
        auth: false,
      }),
    refresh: refreshAccessToken,
    logout: (refresh_token: string | null) =>
      request<{ ok: boolean }>("/api/auth/logout", {
        method: "POST",
        body: { refresh_token },
        retryOn401: false,
      }),
    me: () => request<TokenUser>("/api/auth/me"),
    changePassword: (current_password: string, new_password: string) =>
      request<TokenPair>("/api/auth/password", {
        method: "POST",
        body: { current_password, new_password },
        retryOn401: false,
      }),
    wsTicket: () => request<WsTicket>("/api/auth/ws-ticket", { method: "POST" }),
  },
  system: {
    health: () => request<Health>("/api/health", { auth: false }),
    overview: () => request<Overview>("/api/overview"),
  },
  devices: {
    list: () => request<Device[]>("/api/devices"),
    register: (payload: { name: string; kind: string; platform?: string | null }) =>
      request<DeviceRegistration>("/api/devices/register", { method: "POST", body: payload }),
    rename: (device_id: string, name: string) =>
      request<Device>(`/api/devices/${encodeURIComponent(device_id)}`, {
        method: "PATCH",
        body: { name },
      }),
    rotateKey: (device_id: string) =>
      request<RotatedKey>(`/api/devices/${encodeURIComponent(device_id)}/rotate-key`, {
        method: "POST",
      }),
    remove: (device_id: string) =>
      request<void>(`/api/devices/${encodeURIComponent(device_id)}`, { method: "DELETE" }),
    disable: (device_id: string) =>
      request<Device>(`/api/devices/${encodeURIComponent(device_id)}/disable`, { method: "POST" }),
    enable: (device_id: string) =>
      request<Device>(`/api/devices/${encodeURIComponent(device_id)}/enable`, { method: "POST" }),
    revokeSessions: (device_id: string) =>
      request<{ ok: boolean; device_id: string; disconnected: boolean }>(
        `/api/devices/${encodeURIComponent(device_id)}/revoke-sessions`,
        { method: "POST" },
      ),
    serviceAction: (agentId: string, action: string) =>
      request<ServiceActionResult>(
        `/api/agents/${encodeURIComponent(agentId)}/service/${encodeURIComponent(action)}`,
        { method: "POST" },
      ),
    updateConfig: (deviceId: string, config: Record<string, unknown>, force = false) =>
      request<{ ok: boolean; message: string; device_id: string }>(
        `/api/device/${encodeURIComponent(deviceId)}/config`,
        { method: "POST", body: { config, force } },
      ),
    ota: (deviceId: string, payload: { url: string; sha256: string; signature: string }) =>
      request<{ ok: boolean; message: string; device_id: string }>(
        `/api/device/${encodeURIComponent(deviceId)}/ota`,
        { method: "POST", body: payload },
      ),
  },
  monitor: {
    system: (agentId: string) =>
      request<SystemStats>(`/api/monitor/system${buildQuery({ agent_id: agentId, persist: true })}`),
    network: (agentId: string) =>
      request<NetworkInfo>(`/api/monitor/network${buildQuery({ agent_id: agentId })}`),
    processes: (agentId: string) =>
      request<ProcessList>(`/api/monitor/processes${buildQuery({ agent_id: agentId })}`),
    history: (agentId: string, minutes = 60, limit = 300) =>
      request<TelemetryPoint[]>(
        `/api/monitor/history${buildQuery({ agent_id: agentId, minutes, limit })}`,
      ),
    terminate: (pid: number, agentId: string, force: boolean) =>
      request<{ ok: boolean; pid: number; result: Record<string, unknown> }>(
        `/api/monitor/processes/${pid}/terminate`,
        { method: "POST", body: { confirm: true, force, agent_id: agentId } },
      ),
  },
  remote: {
    list: (active = false, limit = 50) =>
      request<RemoteSession[]>(`/api/remote/sessions${buildQuery({ active, limit })}`),
    create: (agent_id: string, kind: string, options: Record<string, unknown>) =>
      request<RemoteSession>("/api/remote/sessions", {
        method: "POST",
        body: { agent_id, kind, options },
      }),
    stop: (sessionId: string) =>
      request<RemoteSession>(`/api/remote/sessions/${encodeURIComponent(sessionId)}`, {
        method: "DELETE",
      }),
    terminal: (sessionId: string, command: string) =>
      request<{ session_id: string; result: Record<string, unknown> }>(
        `/api/remote/sessions/${encodeURIComponent(sessionId)}/terminal`,
        { method: "POST", body: { command } },
      ),
    listFiles: (sessionId: string, path: string) =>
      request<{ session_id: string; result: FileListing }>(
        `/api/remote/sessions/${encodeURIComponent(sessionId)}/files${buildQuery({ path })}`,
      ),
    readFile: (sessionId: string, path: string, max_bytes?: number) =>
      request<{ session_id: string; result: FileRead }>(
        `/api/remote/sessions/${encodeURIComponent(sessionId)}/files/read`,
        { method: "POST", body: { path, ...(max_bytes ? { max_bytes } : {}) } },
      ),
    writeFile: (sessionId: string, path: string, content_b64: string) =>
      request<{ session_id: string; result: Record<string, unknown> }>(
        `/api/remote/sessions/${encodeURIComponent(sessionId)}/files/write`,
        { method: "PUT", body: { path, content_b64 } },
      ),
  },
  security: {
    scan: (payload: {
      kind: string;
      targets: string[];
      ports?: number[] | null;
      port_range?: string | null;
      options?: Record<string, unknown>;
    }, agentId?: string) =>
      request<ScanDetail>(`/api/security/scan${buildQuery({ agent_id: agentId })}`, {
        method: "POST",
        body: payload,
      }),
    scans: (limit = 25) => request<ScanJob[]>(`/api/security/scans${buildQuery({ limit })}`),
    scanDetail: (scanId: string) =>
      request<ScanDetail>(`/api/security/scans/${encodeURIComponent(scanId)}`),
    events: (filters: {
      severity?: string;
      event_type?: string;
      source?: string;
      acknowledged?: boolean | null;
      limit?: number;
      offset?: number;
    }) =>
      request<SecurityEventPage>(`/api/security/events${buildQuery(filters)}`),
    ackEvent: (eventId: string) =>
      request<SecurityEvent>(`/api/security/events/${encodeURIComponent(eventId)}/ack`, {
        method: "POST",
      }),
    networkDevices: (limit = 200) =>
      request<NetworkDevice[]>(`/api/security/network-devices${buildQuery({ limit })}`),
    summary: () => request<SecuritySummary>("/api/security/summary"),
    threatSummary: () => request<ThreatSummary>("/api/security/threat/summary"),
    threatDevice: (macAddress: string) =>
      request<DeviceThreatAssessment>(`/api/security/threat/device/${encodeURIComponent(macAddress)}`),
    threatRecommendations: (macAddress: string) =>
      request<DefenseRecommendation[]>(
        `/api/security/threat/device/${encodeURIComponent(macAddress)}/recommendations`,
      ),
    activeIncidents: () => request<ThreatIncidentSummary[]>("/api/security/threat/incidents/active"),
    incidentDetail: (incidentId: string) =>
      request<ThreatIncidentDetail>(`/api/security/threat/incident/${encodeURIComponent(incidentId)}`),
    resolveIncident: (incidentId: string) =>
      request<{ incident_id: string; status: string; resolved_at: string }>(
        `/api/security/threat/resolve/${encodeURIComponent(incidentId)}`,
        { method: "POST" },
      ),
    discoverLan: () =>
      request<Record<string, unknown>[]>("/api/security/discovery/lan", { method: "POST" }),
  },
  admin: {
    audit: (filters: { action?: string; actor_id?: number | null; limit?: number; offset?: number }) =>
      request<AuditPage>(`/api/audit${buildQuery(filters)}`),
    settings: () => request<SettingsResponse>("/api/settings"),
    updateSetting: (key: string, value: unknown) =>
      request<{ key: string; value: unknown }>(`/api/settings/${encodeURIComponent(key)}`, {
        method: "PUT",
        body: { value },
      }),
    users: () => request<UserRow[]>("/api/users"),
  },
};
