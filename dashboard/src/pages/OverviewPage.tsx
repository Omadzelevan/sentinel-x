import { Link } from "react-router-dom";
import {
  Activity,
  Database,
  LayoutDashboard,
  MonitorSmartphone,
  Radar,
  Router,
  Server,
  ShieldAlert,
  Wifi,
} from "lucide-react";
import { api } from "../services/api";
import { formatDateTime, relativeTime, truncateId } from "../services/format";
import { useNow, useResource } from "../hooks/useResource";
import { useLiveReload } from "../hooks/useLiveReload";
import {
  Badge,
  DataAge,
  EmptyState,
  ErrorPanel,
  InlineNotice,
  LoadingBlock,
  PageGrid,
  Panel,
  StatCard,
  statusTone,
} from "../components/ui";

function findingCount(scan: { summary: Record<string, unknown> } | null): string {
  if (!scan) return "—";
  const value = scan.summary?.findings;
  return typeof value === "number" ? String(value) : "—";
}

export function OverviewPage() {
  const now = useNow(5000);
  const overview = useResource(() => api.system.overview(), [], { intervalMs: 10000 });
  const health = useResource(() => api.system.health(), [], { intervalMs: 30000 });
  useLiveReload(
    ["presence", "security.event", "security.event.ack", "remote.session", "scan.update", "network.devices", "agent.updated", "device.updated"],
    overview.reload,
  );

  if (!overview.data && overview.loading) return <LoadingBlock label="Loading SOC overview…" />;
  if (!overview.data) {
    return <ErrorPanel error={overview.error} onRetry={overview.reload} title="Overview unavailable" />;
  }

  const data = overview.data;
  const recent = data.recent_events ?? [];

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Security overview</h2>
          <p className="mt-1 text-xs text-slate-400">
            Live posture from the backend and the last connected agents. Server time {formatDateTime(data.server_time)}.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <DataAge lastUpdated={overview.lastUpdated} refreshing={overview.refreshing} />
          <Link to="/events" className="btn btn-secondary">
            Open event queue
          </Link>
        </div>
      </div>

      {overview.error && (
        <InlineNotice tone="amber" title="Snapshot refresh failed">
          {overview.error.message}. Showing the last successful snapshot; no values are synthesised.
        </InlineNotice>
      )}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Devices online"
          value={`${data.devices_online} / ${data.devices_total}`}
          hint={`${data.devices_offline} offline`}
          icon={<Server className="h-4 w-4" />}
          tone="emerald"
        />
        <StatCard
          label="Agents online"
          value={data.agents_online}
          hint="Windows endpoints connected"
          icon={<Activity className="h-4 w-4" />}
          tone="cyan"
        />
        <StatCard
          label="Handhelds online"
          value={data.esp32_online}
          hint="ESP32 / virtual devices"
          icon={<Wifi className="h-4 w-4" />}
          tone="violet"
        />
        <StatCard
          label="Remote sessions"
          value={data.active_remote_sessions}
          hint="Active or awaiting consent"
          icon={<MonitorSmartphone className="h-4 w-4" />}
          tone={data.active_remote_sessions > 0 ? "amber" : "slate"}
        />
        <StatCard
          label="Unacknowledged events"
          value={data.unacknowledged_events}
          hint="Requires operator review"
          icon={<ShieldAlert className="h-4 w-4" />}
          tone={data.unacknowledged_events > 0 ? "rose" : "emerald"}
        />
        <StatCard
          label="Events / 24 h"
          value={data.events_last_24h}
          hint="Stored security events"
          icon={<LayoutDashboard className="h-4 w-4" />}
          tone="sky"
        />
        <StatCard
          label="Network inventory"
          value={data.network_devices}
          hint="Hosts observed via LAN discovery / ARP"
          icon={<Router className="h-4 w-4" />}
          tone="cyan"
        />
        <StatCard
          label="Wi-Fi networks observed"
          value={data.wifi_networks_detected ?? 0}
          hint="Latest passive ESP32 scan"
          icon={<Wifi className="h-4 w-4" />}
          tone="sky"
        />
        <StatCard
          label="BLE advertisements observed"
          value={data.ble_devices_detected ?? 0}
          hint="Latest passive ESP32 scan"
          icon={<Activity className="h-4 w-4" />}
          tone="violet"
        />
        <StatCard
          label="SOC dashboards"
          value={data.dashboards_connected}
          hint="Live WebSocket consumers"
          icon={<Database className="h-4 w-4" />}
          tone="slate"
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Panel
          className="xl:col-span-2"
          title="Recent security events"
          subtitle="Newest first, from the persisted event stream"
          actions={
            <Link to="/events" className="btn btn-ghost">
              View all
            </Link>
          }
          bodyClassName="p-0"
        >
          {recent.length === 0 ? (
            <EmptyState
              title="No security events yet"
              description="Agents and handhelds report connection changes, refused commands, file writes and scan outcomes here. Nothing is generated locally by the dashboard."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Event</th>
                    <th>Source</th>
                    <th>When</th>
                  </tr>
                </thead>
                <tbody>
                  {recent.map((event) => (
                    <tr key={event.event_id}>
                      <td>
                        <Badge tone={statusTone(event.severity)}>{event.severity}</Badge>
                      </td>
                      <td className="max-w-[26rem]">
                        <p className="font-medium text-slate-100">{event.title}</p>
                        <p className="mt-0.5 line-clamp-2 text-[11px] text-slate-500">
                          {event.description || event.event_type}
                        </p>
                      </td>
                      <td className="text-slate-400">{event.source}</td>
                      <td className="whitespace-nowrap text-slate-400" title={formatDateTime(event.created_at)}>
                        {relativeTime(event.created_at, now)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <div className="space-y-5">
          <Panel
            title="Latest scan"
            subtitle="Authorised lab scope only"
            actions={
              <Link to="/scans" className="btn btn-ghost">
                <Radar className="h-3.5 w-3.5" /> Scans
              </Link>
            }
          >
            {data.latest_scan ? (
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      {data.latest_scan.kind} scan
                    </p>
                    <p className="mono mt-1 text-slate-500">{truncateId(data.latest_scan.scan_id, 12)}</p>
                  </div>
                  <Badge tone={statusTone(data.latest_scan.status)}>{data.latest_scan.status}</Badge>
                </div>
                <dl className="grid grid-cols-2 gap-2 text-xs">
                  <div className="rounded-lg bg-white/[0.03] p-2">
                    <dt className="text-[10px] uppercase tracking-wider text-slate-500">Targets</dt>
                    <dd className="mt-0.5 truncate text-slate-200">{data.latest_scan.targets.join(", ")}</dd>
                  </div>
                  <div className="rounded-lg bg-white/[0.03] p-2">
                    <dt className="text-[10px] uppercase tracking-wider text-slate-500">Findings</dt>
                    <dd className="mt-0.5 text-slate-200">{findingCount(data.latest_scan)}</dd>
                  </div>
                </dl>
                {data.latest_scan.error && (
                  <InlineNotice tone="rose" title="Scan error">
                    {data.latest_scan.error}
                  </InlineNotice>
                )}
                <p className="text-[11px] text-slate-500">Started {relativeTime(data.latest_scan.created_at, now)}</p>
              </div>
            ) : (
              <EmptyState title="No scans recorded" description="Start a lab-scoped scan from the Scans section." icon={<Radar className="h-5 w-5" />} />
            )}
          </Panel>

          <Panel title="Backend health" subtitle="Public readiness probe">
            {health.data ? (
              <dl className="space-y-2 text-xs">
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">Status</dt>
                  <dd>
                    <Badge tone={statusTone(health.data.status === "ok" ? "online" : "failed")}>{health.data.status}</Badge>
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">Database</dt>
                  <dd className="text-slate-200">{health.data.database}</dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">Version</dt>
                  <dd className="text-slate-200">
                    {health.data.version} · {health.data.environment}
                  </dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">Connected agents</dt>
                  <dd className="text-slate-200">{health.data.connected_agents}</dd>
                </div>
                <div className="flex items-center justify-between">
                  <dt className="text-slate-500">Dashboards</dt>
                  <dd className="text-slate-200">{health.data.dashboards}</dd>
                </div>
              </dl>
            ) : health.error ? (
              <InlineNotice tone="amber" title="Health probe failed">
                {health.error.message}
              </InlineNotice>
            ) : (
              <LoadingBlock label="Probing backend…" />
            )}
          </Panel>

          <Panel title="Lab allowlist" subtitle="Server-enforced scan scope">
            <div className="flex flex-wrap gap-1.5">
              {data.lab_allowlist.length === 0 ? (
                <span className="text-xs text-slate-400">No allowlist entries configured.</span>
              ) : (
                data.lab_allowlist.map((entry) => (
                  <span key={entry} className="mono rounded border border-white/10 bg-white/[0.03] px-2 py-1 text-slate-300">
                    {entry}
                  </span>
                ))
              )}
            </div>
            <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
              Targets outside these networks are refused by the backend before any agent call. Hostnames are rejected by design.
            </p>
          </Panel>
        </div>
      </div>
    </PageGrid>
  );
}
