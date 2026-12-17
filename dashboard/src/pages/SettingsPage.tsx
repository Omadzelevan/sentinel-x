import { useEffect, useState, type FormEvent } from "react";
import { Save, KeyRound } from "lucide-react";
import { api, errorText } from "../services/api";
import { useAuth } from "../auth/AuthContext";
import { useResource } from "../hooks/useResource";
import { useLiveReload } from "../hooks/useLiveReload";
import { applyPreference } from "../settings/clientSettings";
import {
  Badge,
  DataAge,
  ErrorPanel,
  InlineNotice,
  LoadingBlock,
  PageGrid,
  Panel,
  statusTone,
} from "../components/ui";
import { formatDateTime } from "../services/format";
import type { UserRow } from "../types/api";

type SettingInputKind = "number" | "ports" | "agent" | "boolean" | "text";

interface SettingMeta {
  kind: SettingInputKind;
  label: string;
  description: string;
  min?: number;
  max?: number;
  step?: number;
  placeholder?: string;
}

// Mirrors the backend validation rules in app/services/settings_store.py.
const SETTING_META: Record<string, SettingMeta> = {
  "dashboard.refresh_ms": {
    kind: "number",
    label: "Dashboard refresh interval",
    min: 1000,
    max: 60000,
    step: 500,
    description: "Polling cadence for dashboard views, in milliseconds (1000–60000).",
  },
  "dashboard.default_agent": {
    kind: "agent",
    label: "Default agent",
    placeholder: "agent_id, or empty for automatic",
    description:
      "Preferred agent preselected on monitoring, scan and remote session pages. Leave empty to use the first online agent.",
  },
  "security.scan_default_ports": {
    kind: "ports",
    label: "Default scan ports",
    placeholder: "22, 80, 443, 445, 3389, 5900, 8080",
    description:
      "Comma-separated TCP ports used when a scan request omits ports. Ports 1–65535, up to 1024 entries.",
  },
  "telemetry.retention_days": {
    kind: "number",
    label: "Telemetry retention (days)",
    min: 1,
    max: 365,
    description: "Telemetry samples older than this are purged by the retention worker (1–365 days).",
  },
  "events.retention_days": {
    kind: "number",
    label: "Security event retention (days)",
    min: 1,
    max: 3650,
    description:
      "Security events older than this are purged by the retention worker (1–3650 days). Audit logs are never purged.",
  },
  "agent.screen_fps": {
    kind: "number",
    label: "Screen stream frame rate",
    min: 1,
    max: 15,
    step: 1,
    description: "Default screen-capture frame rate for remote screen sessions (1–15 fps).",
  },
  "agent.screen_quality": {
    kind: "number",
    label: "Screen stream JPEG quality",
    min: 20,
    max: 90,
    step: 5,
    description: "Default JPEG quality for remote screen sessions (20–90).",
  },
};

const FALLBACK_META: SettingMeta = {
  kind: "text",
  label: "Global setting",
  description: "",
};

function draftFromValue(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "boolean") return value ? "true" : "false";
  return String(value);
}

function draftsFromValues(values: Record<string, unknown>): Record<string, string> {
  const drafts: Record<string, string> = {};
  for (const [key, value] of Object.entries(values)) drafts[key] = draftFromValue(value);
  return drafts;
}

/** Convert a text draft into the typed JSON value the backend expects. */
function parseDraft(key: string, raw: string): unknown {
  const meta = SETTING_META[key] ?? FALLBACK_META;
  const text = raw.trim();
  if (meta.kind === "number") {
    if (!/^-?\d+$/.test(text)) throw new Error(`${meta.label} must be a whole number.`);
    const value = Number(text);
    if (meta.min !== undefined && value < meta.min) {
      throw new Error(`${meta.label} must be at least ${meta.min}.`);
    }
    if (meta.max !== undefined && value > meta.max) {
      throw new Error(`${meta.label} must be at most ${meta.max}.`);
    }
    return value;
  }
  if (meta.kind === "ports") {
    if (!text) throw new Error(`${meta.label} must contain at least one port.`);
    const parts = text.split(/[\s,]+/).filter(Boolean);
    const ports: number[] = [];
    for (const part of parts) {
      if (!/^\d+$/.test(part)) {
        throw new Error(`Invalid port '${part}': use whole numbers separated by commas.`);
      }
      const port = Number(part);
      if (port < 1 || port > 65535) throw new Error(`Port ${port} is outside 1–65535.`);
      if (!ports.includes(port)) ports.push(port);
    }
    if (ports.length > 1024) throw new Error("At most 1024 default ports are allowed.");
    return ports.sort((a, b) => a - b);
  }
  if (meta.kind === "agent") {
    if (!text) return null;
    if (text.length > 64) throw new Error(`${meta.label} must be at most 64 characters.`);
    return text;
  }
  if (meta.kind === "boolean") return text === "true";
  // Future/unknown keys: accept JSON literals, otherwise pass the text through.
  if (text === "true") return true;
  if (text === "false") return false;
  if (text === "null") return null;
  if (/^-?\d+(\.\d+)?$/.test(text)) return Number(text);
  if (text.startsWith("[") || text.startsWith("{")) {
    try {
      return JSON.parse(text);
    } catch {
      throw new Error(`${meta.label} must be valid JSON.`);
    }
  }
  return raw;
}

export function SettingsPage() {
  const { user, isAdmin, changePassword } = useAuth();
  const settings = useResource(() => api.admin.settings(), [], { enabled: isAdmin });
  const users = useResource(() => api.admin.users(), [], { enabled: isAdmin });
  useLiveReload(["settings.updated"], settings.reload, 300);

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [passwordSuccess, setPasswordSuccess] = useState<string | null>(null);
  const [changingPassword, setChangingPassword] = useState(false);

  const [drafts, setDrafts] = useState<Record<string, string>>({});
  const [savingKey, setSavingKey] = useState<string | null>(null);
  const [settingError, setSettingError] = useState<string | null>(null);
  const [settingSuccess, setSettingSuccess] = useState<string | null>(null);

  useEffect(() => {
    if (settings.data) setDrafts(draftsFromValues(settings.data.values));
  }, [settings.data]);

  const handlePasswordChange = async (event: FormEvent) => {
    event.preventDefault();
    if (newPassword !== confirmPassword) {
      setPasswordError("New passwords do not match.");
      return;
    }
    setPasswordError(null);
    setPasswordSuccess(null);
    setChangingPassword(true);
    try {
      await changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      setPasswordSuccess("Password updated successfully. Session tokens were refreshed.");
    } catch (caught) {
      setPasswordError(errorText(caught));
    } finally {
      setChangingPassword(false);
    }
  };

  const saveSetting = async (key: string) => {
    setSettingError(null);
    setSettingSuccess(null);
    let value: unknown;
    try {
      value = parseDraft(key, drafts[key] ?? "");
    } catch (caught) {
      setSettingError(caught instanceof Error ? caught.message : "Invalid value.");
      return;
    }
    setSavingKey(key);
    try {
      const updated = await api.admin.updateSetting(key, value);
      setDrafts((current) => ({ ...current, [updated.key]: draftFromValue(updated.value) }));
      applyPreference(updated.key, updated.value);
      setSettingSuccess(`${SETTING_META[key]?.label ?? key} saved.`);
      settings.reload();
    } catch (caught) {
      setSettingError(errorText(caught));
    } finally {
      setSavingKey(null);
    }
  };

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Settings &amp; user management</h2>
          <p className="mt-1 text-xs text-slate-400">
            Manage your credentials, view server environment read-only constraints, and inspect lab settings (admin only).
          </p>
        </div>
        <DataAge lastUpdated={settings.lastUpdated} />
      </div>

      <div className="grid gap-5 xl:grid-cols-2">
        <Panel title="Change password" subtitle={`Signed in as ${user?.username} (${user?.role})`}>
          <form onSubmit={handlePasswordChange} className="space-y-4">
            {passwordError && (
              <InlineNotice tone="rose" title="Password change failed">
                {passwordError}
              </InlineNotice>
            )}
            {passwordSuccess && (
              <InlineNotice tone="emerald" title="Password updated">
                {passwordSuccess}
              </InlineNotice>
            )}
            <div>
              <label className="label" htmlFor="current-password">
                Current password
              </label>
              <input
                id="current-password"
                type="password"
                className="input"
                value={currentPassword}
                onChange={(event) => setCurrentPassword(event.target.value)}
                required
              />
            </div>
            <div>
              <label className="label" htmlFor="new-password">
                New password
              </label>
              <input
                id="new-password"
                type="password"
                className="input"
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
                required
                minLength={8}
              />
            </div>
            <div>
              <label className="label" htmlFor="confirm-password">
                Confirm new password
              </label>
              <input
                id="confirm-password"
                type="password"
                className="input"
                value={confirmPassword}
                onChange={(event) => setConfirmPassword(event.target.value)}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={changingPassword}>
              <KeyRound className="h-3.5 w-3.5" /> {changingPassword ? "Updating…" : "Update password"}
            </button>
          </form>
        </Panel>

        <Panel title="Environment &amp; read-only limits" subtitle="Server enforced constraints">
          {settings.data ? (
            <dl className="space-y-2.5 text-xs">
              {Object.entries(settings.data.readonly).map(([key, value]) => (
                <div key={key} className="flex items-center justify-between gap-2 border-b border-white/[0.04] pb-2">
                  <dt className="mono text-slate-400">{key}</dt>
                  <dd className="mono text-right text-slate-200">
                    {Array.isArray(value) ? value.join(", ") : String(value)}
                  </dd>
                </div>
              ))}
            </dl>
          ) : settings.error ? (
            <ErrorPanel error={settings.error} title="Read-only limits unavailable" />
          ) : (
            <LoadingBlock label="Loading server constraints…" />
          )}
        </Panel>
      </div>

      {isAdmin ? (
        <>
          <Panel title="Server settings" subtitle="Editable global configuration">
            {settingError && (
              <div className="mb-3">
                <InlineNotice tone="rose" title="Save failed">
                  {settingError}
                </InlineNotice>
              </div>
            )}
            {settingSuccess && (
              <div className="mb-3">
                <InlineNotice tone="emerald" title="Setting saved">
                  {settingSuccess}
                </InlineNotice>
              </div>
            )}
            {settings.data ? (
              <div className="space-y-3">
                {Object.entries(settings.data.values).map(([key, serverValue]) => {
                  const meta = SETTING_META[key] ?? FALLBACK_META;
                  const draft = drafts[key] ?? draftFromValue(serverValue);
                  const controlId = `setting-${key.replace(/[^a-z0-9]+/gi, "-")}`;
                  return (
                    <div key={key} className="flex flex-wrap items-end justify-between gap-3 rounded-lg bg-white/[0.02] p-3">
                      <div className="min-w-0 flex-1">
                        <label className="mono text-xs font-medium text-slate-200" htmlFor={controlId}>
                          {meta.label}
                        </label>
                        <p className="mono mt-0.5 text-[10px] text-slate-500">{key}</p>
                        {meta.description && <p className="mt-1 text-[11px] text-slate-400">{meta.description}</p>}
                      </div>
                      <div className="flex items-center gap-2">
                        {meta.kind === "boolean" ? (
                          <select
                            id={controlId}
                            className="select max-w-[8rem] text-xs"
                            value={draft}
                            onChange={(event) =>
                              setDrafts((current) => ({ ...current, [key]: event.target.value }))
                            }
                          >
                            <option value="true">true</option>
                            <option value="false">false</option>
                          </select>
                        ) : meta.kind === "number" ? (
                          <input
                            id={controlId}
                            type="number"
                            className="input w-32 font-mono text-xs"
                            min={meta.min}
                            max={meta.max}
                            step={meta.step ?? 1}
                            value={draft}
                            onChange={(event) =>
                              setDrafts((current) => ({ ...current, [key]: event.target.value }))
                            }
                          />
                        ) : (
                          <input
                            id={controlId}
                            type="text"
                            className="input max-w-xs font-mono text-xs"
                            placeholder={meta.placeholder}
                            value={draft}
                            onChange={(event) =>
                              setDrafts((current) => ({ ...current, [key]: event.target.value }))
                            }
                          />
                        )}
                        <button
                          type="button"
                          className="btn btn-secondary"
                          disabled={savingKey === key}
                          onClick={() => void saveSetting(key)}
                        >
                          <Save className="h-3.5 w-3.5" /> {savingKey === key ? "Saving…" : "Save"}
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            ) : settings.error ? (
              <ErrorPanel error={settings.error} onRetry={settings.reload} title="Settings unavailable" />
            ) : (
              <LoadingBlock label="Loading settings…" />
            )}
          </Panel>

          <Panel title="Users" subtitle="Registered operators and viewers" bodyClassName="p-0">
            {users.loading && !users.data ? (
              <LoadingBlock label="Loading users…" />
            ) : users.error && !users.data ? (
              <div className="p-4">
                <ErrorPanel error={users.error} title="Users unavailable" />
              </div>
            ) : (users.data ?? []).length === 0 ? (
              <div className="p-4 text-xs text-slate-400">No users found.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="table">
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Username</th>
                      <th>Email</th>
                      <th>Role</th>
                      <th>Status</th>
                      <th>Last login</th>
                      <th>Created</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(users.data ?? []).map((u: UserRow) => (
                      <tr key={u.id}>
                        <td className="mono text-slate-400">#{u.id}</td>
                        <td className="font-medium text-slate-100">{u.username}</td>
                        <td className="text-slate-400">{u.email}</td>
                        <td>
                          <Badge tone={u.role === "admin" ? "violet" : u.role === "operator" ? "cyan" : "slate"}>
                            {u.role}
                          </Badge>
                        </td>
                        <td>
                          <Badge tone={statusTone(u.is_active ? "online" : "offline")}>
                            {u.is_active ? "active" : "disabled"}
                          </Badge>
                        </td>
                        <td className="text-slate-400">{u.last_login_at ? formatDateTime(u.last_login_at) : "Never"}</td>
                        <td className="text-slate-400">{formatDateTime(u.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </>
      ) : (
        <InlineNotice tone="cyan" title="Viewer role">
          Server settings and user accounts are restricted to the administrator role.
        </InlineNotice>
      )}
    </PageGrid>
  );
}
