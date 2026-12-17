import { useMemo, useState, type FormEvent } from "react";
import {
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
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
import type { Device, DeviceKind, DeviceRegistration, RotatedKey } from "../types/api";

type SecretReveal =
  | { kind: "registered"; payload: DeviceRegistration }
  | { kind: "rotated"; payload: RotatedKey };

export function DevicesPage() {
  const { isAdmin } = useAuth();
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
                  {isAdmin && <th className="text-right">Actions</th>}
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
                    {isAdmin && (
                      <td>
                        <div className="flex flex-wrap justify-end gap-1">
                          <button type="button" className="btn btn-ghost !px-2 !py-1" onClick={() => setRenameTarget(device)} title="Rename">
                            <Pencil className="h-3.5 w-3.5" />
                          </button>
                          <button type="button" className="btn btn-ghost !px-2 !py-1" onClick={() => setRotateTarget(device)} title="Rotate key">
                            <KeyRound className="h-3.5 w-3.5" />
                          </button>
                          <button type="button" className="btn btn-ghost !px-2 !py-1 text-rose-300 hover:text-rose-200" onClick={() => setDeleteTarget(device)} title="Delete device">
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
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
