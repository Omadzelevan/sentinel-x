import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  KeyRound,
  Pencil,
  Plus,
  Power,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  Settings2,
  ShieldCheck,
  ShieldOff,
  Square,
  Trash2,
} from "lucide-react";
import { api, errorText } from "../services/api";
import { formatDateTime, relativeTime, truncateId } from "../services/format";
import { useDevices } from "../hooks/useAgents";
import { useNow } from "../hooks/useResource";
import { useAuth } from "../auth/AuthContext";
import {
  Badge,
  CopyButton,
  DataAge,
  EmptyState,
  ErrorPanel,
  InlineNotice,
  LoadingBlock,
  Modal,
  PageGrid,
  Panel,
  statusTone,
} from "../components/ui";
import type { Device, DeviceKind, DeviceRegistration, RotatedKey, ServiceStatus } from "../types/api";

type SecretReveal =
  | { kind: "registered"; payload: DeviceRegistration }
  | { kind: "rotated"; payload: RotatedKey };

export function DevicesPage() {
  const { isAdmin, canOperate } = useAuth();
  const { devices, loading, error, lastUpdated, refreshing, reload } = useDevices();
  const now = useNow(5000);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [kindFilter, setKindFilter] = useState("");
  const [showRegister, setShowRegister] = useState(false);
  const [renameTarget, setRenameTarget] = useState<Device | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Device | null>(null);
  const [rotateTarget, setRotateTarget] = useState<Device | null>(null);
  const [secret, setSecret] = useState<SecretReveal | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [serviceTarget, setServiceTarget] = useState<Device | null>(null);
  const [configTarget, setConfigTarget] = useState<Device | null>(null);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return devices.filter((device) => {
      if (statusFilter && device.status !== statusFilter) return false;
      if (kindFilter && device.kind !== kindFilter) return false;
      if (!needle) return true;
      const haystack = [
        device.name,
        device.device_id,
        device.kind,
        device.platform,
        device.firmware_version,
        device.agent?.hostname,
        device.agent?.os_name,
        device.agent?.agent_version,
      ]
        .filter(Boolean)
        .join(" ")
        .toLowerCase();
      return haystack.includes(needle);
    });
  }, [devices, search, statusFilter, kindFilter]);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    setActionError(null);
    try {
      await action();
    } catch (caught) {
      setActionError(errorText(caught));
    } finally {
      setBusy(false);
    }
  };

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Device inventory</h2>
          <p className="mt-1 text-xs text-slate-400">
            Registered agents and handhelds. Presence is updated live; telemetry only comes from connected devices.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <DataAge lastUpdated={lastUpdated} refreshing={refreshing} />
          <button type="button" className="btn btn-secondary" onClick={reload} disabled={loading}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
          {isAdmin && (
            <button type="button" className="btn btn-primary" onClick={() => setShowRegister(true)}>
              <Plus className="h-3.5 w-3.5" /> Register device
            </button>
          )}
        </div>
      </div>

      {actionError && (
        <InlineNotice tone="rose" title="Action failed">
          {actionError}
        </InlineNotice>
      )}
      {error && devices.length > 0 && (
        <InlineNotice tone="amber" title="Refresh failed">
          {error.message}. Showing the last successful device list.
        </InlineNotice>
      )}

      <Panel bodyClassName="p-0">
        <div className="flex flex-wrap items-center gap-2 border-b border-white/[0.06] px-4 py-3">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              className="input pl-9"
              placeholder="Search name, id, hostname, OS…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>
          <select className="select max-w-[150px]" value={kindFilter} onChange={(event) => setKindFilter(event.target.value)}>
            <option value="">All kinds</option>
            <option value="agent">Agent</option>
            <option value="esp32">ESP32</option>
            <option value="virtual">Virtual</option>
          </select>
          <select className="select max-w-[150px]" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
            <option value="">All statuses</option>
            <option value="online">Online</option>
            <option value="offline">Offline</option>
            <option value="disabled">Disabled</option>
          </select>
        </div>

        {loading && devices.length === 0 ? (
          <LoadingBlock label="Loading devices…" />
        ) : error && devices.length === 0 ? (
          <div className="p-4">
            <ErrorPanel error={error} onRetry={reload} title="Device list unavailable" />
          </div>
        ) : filtered.length === 0 ? (
          <EmptyState
            title={devices.length === 0 ? "No devices registered" : "No devices match the filters"}
            description={
              devices.length === 0
                ? isAdmin
                  ? "Register an agent to receive telemetry, or an ESP32/virtual device to exercise the handheld protocol."
                  : "An administrator must register a device before it can connect."
                : "Adjust the search or filters to see other devices."
            }
            icon={<Server className="h-5 w-5" />}
            action={
              isAdmin && devices.length === 0 ? (
                <button type="button" className="btn btn-primary" onClick={() => setShowRegister(true)}>
                  <Plus className="h-3.5 w-3.5" /> Register the first device
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Kind / status</th>
                  <th>Host details</th>
                  <th>Last seen</th>
                  <th>Key prefix</th>
                  {(isAdmin || canOperate) && <th className="text-right">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {filtered.map((device) => (
                  <tr key={device.device_id}>
                    <td>
                      <p className="font-medium text-slate-100">{device.name}</p>
                      <p className="mono mt-0.5 text-slate-500">{truncateId(device.device_id, 12)}</p>
                      {device.platform && <p className="mt-0.5 text-[11px] text-slate-500">{device.platform}</p>}
                    </td>
                    <td>
                      <div className="flex flex-col items-start gap-1">
                        <Badge tone="slate">{device.kind}</Badge>
                        <Badge tone={statusTone(device.status)}>{device.status}</Badge>
                      </div>
                    </td>
                    <td className="max-w-[22rem]">
                      {device.agent ? (
                        <div className="space-y-0.5 text-[11px] text-slate-400">
                          <p className="text-slate-200">{device.agent.hostname ?? "Hostname unknown"}</p>
                          <p>
                            {device.agent.os_name ?? "OS unknown"} {device.agent.os_version ? `· ${device.agent.os_version}` : ""}
                          </p>
                          <p>
                            agent {device.agent.agent_version ?? "?"} · consent{" "}
                            {device.agent.consent_required ? "required" : "not required"}
                          </p>
                          <p className="text-slate-500">
                            {device.agent.capabilities.length} capabilities · ip {device.ip_address ?? "unknown"}
                          </p>
                        </div>
                      ) : (
                        <div className="space-y-0.5 text-[11px] text-slate-400">
                          <p>firmware {device.firmware_version ?? "—"}</p>
                          <p>ip {device.ip_address ?? "unknown"}</p>
                          <p className="text-slate-500">
                            {Object.keys(device.attributes ?? {}).length > 0
                              ? Object.entries(device.attributes)
                                  .slice(0, 3)
                                  .map(([key, value]) => `${key}=${String(value)}`)
                                  .join(" · ")
                              : "no attributes yet"}
                          </p>
                        </div>
                      )}
                    </td>
                    <td className="whitespace-nowrap">
                      <p className="text-slate-300">{relativeTime(device.last_seen_at, now)}</p>
                      <p className="text-[10px] text-slate-500">{formatDateTime(device.last_seen_at)}</p>
                    </td>
                    <td className="mono text-slate-400">{device.api_key_prefix}</td>
                    {(isAdmin || canOperate) && (
                      <td>
                        <div className="flex flex-wrap justify-end gap-1">
                          {device.agent && (
                            <button
                              type="button"
                              className="btn btn-ghost !px-2 !py-1"
                              onClick={() => setServiceTarget(device)}
                              title="Windows Service control (start / stop / restart / disable / enable)"
                            >
                              <Power className="h-3.5 w-3.5" />
                            </button>
                          )}
                          <button
                            type="button"
                            className="btn btn-ghost !px-2 !py-1"
                            onClick={() => setConfigTarget(device)}
                            title="Send remote configuration update"
                          >
                            <Settings2 className="h-3.5 w-3.5" />
                          </button>
                          {isAdmin && (
                            <>
                              <button type="button" className="btn btn-ghost !px-2 !py-1" onClick={() => setRenameTarget(device)} title="Rename">
                                <Pencil className="h-3.5 w-3.5" />
                              </button>
                              <button type="button" className="btn btn-ghost !px-2 !py-1" onClick={() => setRotateTarget(device)} title="Rotate key (revokes current socket)">
                                <KeyRound className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                className="btn btn-ghost !px-2 !py-1"
                                title={device.status === "disabled" ? "Enable device" : "Disable device and close its socket"}
                                onClick={() => {
                                  if (!window.confirm(
                                    device.status === "disabled"
                                      ? `Enable ${device.name}?`
                                      : `Disable ${device.name}? Its live connection and active remote sessions will be closed.`,
                                  )) return;
                                  void run(async () => {
                                    if (device.status === "disabled") await api.devices.enable(device.device_id);
                                    else await api.devices.disable(device.device_id);
                                    reload();
                                  });
                                }}
                              >
                                {device.status === "disabled" ? (
                                  <ShieldCheck className="h-3.5 w-3.5" />
                                ) : (
                                  <ShieldOff className="h-3.5 w-3.5" />
                                )}
                              </button>
                              <button type="button" className="btn btn-ghost !px-2 !py-1 text-rose-300 hover:text-rose-200" onClick={() => setDeleteTarget(device)} title="Delete device">
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <ServiceControlDialog
        device={serviceTarget}
        onClose={() => setServiceTarget(null)}
        onChanged={reload}
      />

      <ConfigUpdateDialog device={configTarget} onClose={() => setConfigTarget(null)} />

      <RegisterDialog
        open={showRegister}
        onClose={() => setShowRegister(false)}
        onRegistered={(payload) => {
          setShowRegister(false);
          setSecret({ kind: "registered", payload });
          reload();
        }}
      />

      <RenameDialog
        device={renameTarget}
        busy={busy}
        onClose={() => setRenameTarget(null)}
        onSubmit={(name) =>
          void run(async () => {
            if (!renameTarget) return;
            await api.devices.rename(renameTarget.device_id, name);
            setRenameTarget(null);
            reload();
          })
        }
      />

      <Modal
        open={rotateTarget !== null}
        title="Rotate device key"
        onClose={() => setRotateTarget(null)}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setRotateTarget(null)}>
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() =>
                rotateTarget &&
                void run(async () => {
                  const payload = await api.devices.rotateKey(rotateTarget.device_id);
                  setRotateTarget(null);
                  setSecret({ kind: "rotated", payload });
                  reload();
                })
              }
            >
              <KeyRound className="h-3.5 w-3.5" /> {busy ? "Rotating…" : "Rotate key"}
            </button>
          </>
        }
      >
        <p className="text-sm text-slate-300">
          Rotating the key for <span className="font-semibold text-white">{rotateTarget?.name}</span> immediately closes its
          live socket. The old key stops working and the device must be reconfigured with the new key.
        </p>
        <div className="mt-3">
          <InlineNotice tone="amber" title="This interrupts the connection">
            Only rotate a key you can update on the host right now.
          </InlineNotice>
        </div>
      </Modal>

      <Modal
        open={deleteTarget !== null}
        title="Delete device"
        onClose={() => setDeleteTarget(null)}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setDeleteTarget(null)}>
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-danger"
              disabled={busy}
              onClick={() =>
                deleteTarget &&
                void run(async () => {
                  await api.devices.remove(deleteTarget.device_id);
                  setDeleteTarget(null);
                  reload();
                })
              }
            >
              <Trash2 className="h-3.5 w-3.5" /> {busy ? "Deleting…" : "Delete permanently"}
            </button>
          </>
        }
      >
        <p className="text-sm text-slate-300">
          Deleting <span className="font-semibold text-white">{deleteTarget?.name}</span> closes its socket, stops its remote
          sessions and removes its agent binding, telemetry and sessions from the database. This cannot be undone.
        </p>
      </Modal>

      <Modal
        open={secret !== null}
        title={secret?.kind === "registered" ? "Device registered" : "New device key"}
        onClose={() => setSecret(null)}
        wide
        footer={
          <button type="button" className="btn btn-primary" onClick={() => setSecret(null)}>
            I have stored the key
          </button>
        }
      >
        {secret && (
          <div className="space-y-4">
            <InlineNotice tone="rose" title="The key is shown once">
              {secret.payload.warning}
            </InlineNotice>
            <div>
              <p className="label">API key</p>
              <div className="flex flex-wrap items-center gap-2">
                <code className="mono flex-1 break-all rounded-lg border border-white/10 bg-black/40 px-3 py-2 text-cyan-200">
                  {secret.payload.api_key}
                </code>
                <CopyButton value={secret.payload.api_key} />
              </div>
            </div>
            {"device" in secret.payload ? (
              <>
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <p className="label">Device ID</p>
                    <p className="mono break-all text-slate-300">{secret.payload.device.device_id}</p>
                  </div>
                  <div>
                    <p className="label">Agent ID</p>
                    <p className="mono break-all text-slate-300">{secret.payload.agent_id ?? "—"}</p>
                  </div>
                </div>
                <div>
                  <p className="label">WebSocket URL</p>
                  <p className="mono break-all text-slate-300">{secret.payload.ws_url}</p>
                </div>
                <p className="text-xs text-slate-400">
                  Agent setup: <code className="mono">python -m sentinel_agent init --server-url … --api-key …</code>. No
                  autostart or hidden installation is created.
                </p>
              </>
            ) : (
              <div>
                <p className="label">Device ID</p>
                <p className="mono break-all text-slate-300">{secret.payload.device_id}</p>
              </div>
            )}
          </div>
        )}
      </Modal>
    </PageGrid>
  );
}

function ServiceControlDialog({
  device,
  onClose,
  onChanged,
}: {
  device: Device | null;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [status, setStatus] = useState<ServiceStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const agentId = device?.agent?.agent_id ?? null;

  const loadStatus = useCallback(async () => {
    if (!agentId) return;
    setLoading(true);
    setError(null);
    try {
      const response = await api.devices.serviceAction(agentId, "status");
      setStatus(response.result as ServiceStatus);
    } catch (caught) {
      setStatus(null);
      setError(errorText(caught));
    } finally {
      setLoading(false);
    }
  }, [agentId]);

  useEffect(() => {
    if (!device) return;
    setMessage(null);
    setError(null);
    void loadStatus();
  }, [device, loadStatus]);

  const runAction = async (action: string) => {
    if (!agentId) return;
    setBusyAction(action);
    setError(null);
    setMessage(null);
    try {
      const response = await api.devices.serviceAction(agentId, action);
      const result = response.result as Record<string, unknown>;
      const text =
        typeof result.message === "string"
          ? result.message
          : typeof result.status === "string"
            ? `Service status: ${result.status}`
            : `${action} acknowledged`;
      setMessage(text);
      onChanged();
      if (action === "stop" || action === "restart") {
        window.setTimeout(() => void loadStatus(), 2500);
      } else {
        void loadStatus();
      }
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusyAction(null);
    }
  };

  const statusValue = typeof status?.status === "string" ? status.status : null;
  const startType = typeof status?.start_type === "string" ? status["start_type"] : null;
  const statusToneValue =
    statusValue === "running" ? "emerald" : statusValue === "stopped" ? "slate" : statusValue ? "amber" : "slate";

  return (
    <Modal
      open={device !== null}
      title={`Windows Service — ${device?.name ?? ""}`}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Close
          </button>
          <button type="button" className="btn btn-secondary" onClick={() => void loadStatus()} disabled={loading}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh status
          </button>
        </>
      }
    >
      <div className="space-y-4">
        <p className="text-xs text-slate-400">
          These controls call the authenticated agent over its outbound WebSocket and manage the legitimate
          <span className="font-semibold text-slate-200"> Sentinel-X Agent</span> Windows Service through <span className="mono">sc.exe</span>.
          Stopping or restarting schedules the action immediately after the reply is delivered.
        </p>
        <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Badge tone={statusToneValue}>{loading && !status ? "checking…" : statusValue ?? "unknown"}</Badge>
            {startType && <Badge tone="slate">start: {startType}</Badge>}
            {typeof status?.display_name === "string" && (
              <span className="text-[11px] text-slate-400">{status.display_name}</span>
            )}
          </div>
          {typeof status?.service_name === "string" && (
            <p className="mono mt-2 text-[11px] text-slate-500">{status.service_name}</p>
          )}
        </div>
        {error && (
          <InlineNotice tone="rose" title="Service request failed">
            {error}
          </InlineNotice>
        )}
        {message && (
          <InlineNotice tone="emerald" title="Service request completed">
            {message}
          </InlineNotice>
        )}
        <div className="grid gap-2 sm:grid-cols-2">
          <button
            type="button"
            className="btn btn-primary"
            disabled={busyAction !== null}
            onClick={() => void runAction("start")}
          >
            <Power className="h-3.5 w-3.5" /> {busyAction === "start" ? "Starting…" : "Start service"}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busyAction !== null}
            onClick={() => void runAction("stop")}
          >
            <Square className="h-3.5 w-3.5" /> {busyAction === "stop" ? "Stopping…" : "Stop service"}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busyAction !== null}
            onClick={() => void runAction("restart")}
          >
            <RotateCcw className="h-3.5 w-3.5" /> {busyAction === "restart" ? "Restarting…" : "Restart service"}
          </button>
          <button
            type="button"
            className="btn btn-secondary"
            disabled={busyAction !== null}
            onClick={() => void runAction(startType === "disabled" ? "enable" : "disable")}
          >
            {startType === "disabled" ? (
              <>
                <ShieldCheck className="h-3.5 w-3.5" /> {busyAction === "enable" ? "Enabling…" : "Enable auto-start"}
              </>
            ) : (
              <>
                <ShieldOff className="h-3.5 w-3.5" /> {busyAction === "disable" ? "Disabling…" : "Disable auto-start"}
              </>
            )}
          </button>
        </div>
      </div>
    </Modal>
  );
}

function ConfigUpdateDialog({
  device,
  onClose,
}: {
  device: Device | null;
  onClose: () => void;
}) {
  const [text, setText] = useState("");
  const [force, setForce] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!device) return;
    setError(null);
    setMessage(null);
    setForce(false);
    if (device.kind === "esp32" || device.kind === "virtual") {
      setText('{\n  "telemetry_interval_s": 30,\n  "wifi_scan_interval_s": 60\n}');
    } else {
      setText('{\n  "telemetry_interval_seconds": 30\n}');
    }
  }, [device]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!device) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      setError("Configuration must be valid JSON.");
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || Object.keys(parsed).length === 0) {
      setError("Configuration must be a non-empty JSON object.");
      return;
    }
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const response = await api.devices.updateConfig(
        device.device_id,
        parsed as Record<string, unknown>,
        force,
      );
      setMessage(response.message || "Configuration update sent to device");
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={device !== null}
      title={`Remote configuration — ${device?.name ?? ""}`}
      onClose={onClose}
      wide
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Close
          </button>
          <button type="submit" form="remote-config-form" className="btn btn-primary" disabled={busy}>
            <Settings2 className="h-3.5 w-3.5" /> {busy ? "Sending…" : "Send configuration"}
          </button>
        </>
      }
    >
      <form id="remote-config-form" className="space-y-3" onSubmit={submit}>
        <p className="text-xs text-slate-400">
          The update is pushed over the device&apos;s authenticated WebSocket and acknowledged by the device.
          {device?.kind === "agent"
            ? " Allowed agent keys: telemetry_interval_seconds, arp_interval_seconds, heartbeat_seconds, consent_mode, screen_fps, screen_quality, screen_monitor, log_level."
            : " Allowed sensor keys: telemetry_interval_s, wifi_scan_interval_s, ble_scan_interval_s, ble_scan_window_s, ble_enabled, wifi_ssid, wifi_password."}
        </p>
        <textarea
          className="input mono min-h-[160px]"
          value={text}
          onChange={(event) => setText(event.target.value)}
          spellCheck={false}
          aria-label="Configuration JSON"
        />
        <label className="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" checked={force} onChange={(event) => setForce(event.target.checked)} />
          Force update (apply even if the device considers the change disruptive)
        </label>
        {error && (
          <InlineNotice tone="rose" title="Configuration failed">
            {error}
          </InlineNotice>
        )}
        {message && (
          <InlineNotice tone="emerald" title="Configuration sent">
            {message}
          </InlineNotice>
        )}
      </form>
    </Modal>
  );
}

function RegisterDialog({
  open,
  onClose,
  onRegistered,
}: {
  open: boolean;
  onClose: () => void;
  onRegistered: (payload: DeviceRegistration) => void;
}) {
  const [name, setName] = useState("");
  const [kind, setKind] = useState<DeviceKind>("agent");
  const [platform, setPlatform] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const payload = await api.devices.register({
        name: name.trim(),
        kind,
        platform: platform.trim() || null,
      });
      setName("");
      setPlatform("");
      setKind("agent");
      onRegistered(payload);
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={open} title="Register device" onClose={onClose}>
      <form onSubmit={submit} className="space-y-4">
        {error && (
          <InlineNotice tone="rose" title="Registration failed">
            {error}
          </InlineNotice>
        )}
        <div>
          <label className="label" htmlFor="device-name">
            Device name
          </label>
          <input
            id="device-name"
            className="input"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="LAB-PC"
            minLength={2}
            maxLength={64}
            required
          />
        </div>
        <div>
          <label className="label" htmlFor="device-kind">
            Kind
          </label>
          <select id="device-kind" className="select" value={kind} onChange={(event) => setKind(event.target.value as DeviceKind)}>
            <option value="agent">Windows agent</option>
            <option value="esp32">ESP32-S3 handheld</option>
            <option value="virtual">Virtual device (protocol testing)</option>
          </select>
          <p className="mt-1 text-[11px] text-slate-500">
            A virtual device can exercise the handheld protocol. It receives a device key; agent-capable virtual devices can
            also answer monitoring RPCs.
          </p>
        </div>
        <div>
          <label className="label" htmlFor="device-platform">
            Platform note (optional)
          </label>
          <input
            id="device-platform"
            className="input"
            value={platform}
            onChange={(event) => setPlatform(event.target.value)}
            placeholder="Windows 11 · office lab"
            maxLength={80}
          />
        </div>
        <div className="flex justify-end gap-2 border-t border-white/[0.06] pt-3">
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            <Plus className="h-3.5 w-3.5" /> {busy ? "Registering…" : "Register"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

function RenameDialog({
  device,
  busy,
  onClose,
  onSubmit,
}: {
  device: Device | null;
  busy: boolean;
  onClose: () => void;
  onSubmit: (name: string) => void;
}) {
  const [name, setName] = useState("");
  const [readyFor, setReadyFor] = useState<string | null>(null);

  if (device && readyFor !== device.device_id) {
    setReadyFor(device.device_id);
    setName(device.name);
  }

  return (
    <Modal
      open={device !== null}
      title="Rename device"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" form="rename-form" className="btn btn-primary" disabled={busy || name.trim().length < 2}>
            Save name
          </button>
        </>
      }
    >
      <form
        id="rename-form"
        onSubmit={(event) => {
          event.preventDefault();
          onSubmit(name.trim());
        }}
      >
        <label className="label" htmlFor="rename-device">
          Name
        </label>
        <input
          id="rename-device"
          className="input"
          minLength={2}
          maxLength={64}
          value={name}
          onChange={(event) => setName(event.target.value)}
          autoFocus
        />
        <p className="mt-1 text-[11px] text-slate-500">Whitespace is collapsed; the device ID and key are unchanged.</p>
      </form>
    </Modal>
  );
}
