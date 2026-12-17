import { useMemo } from "react";
import {
  Activity,
  BatteryCharging,
  Cpu,
  HardDrive,
  MemoryStick,
  Network as NetworkIcon,
  Timer,
  Waves,
} from "lucide-react";
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { api, ApiError } from "../services/api";
import {
  formatBps,
  formatBytes,
  formatDateTime,
  formatPercent,
  formatTime,
  formatUptime,
} from "../services/format";
import { useAgents } from "../hooks/useAgents";
import { useAgentSelection, AgentPicker } from "../components/AgentPicker";
import { useResource } from "../hooks/useResource";
import { useLiveReload } from "../hooks/useLiveReload";
import {
  Badge,
  DataAge,
  DisconnectedPanel,
  EmptyState,
  ErrorPanel,
  InlineNotice,
  LoadingBlock,
  PageGrid,
  Panel,
  StatCard,
} from "../components/ui";

function usageTone(percent: number): string {
  if (percent >= 90) return "bg-rose-400";
  if (percent >= 75) return "bg-amber-400";
  return "bg-cyan-400";
}

function Meter({ percent }: { percent: number }) {
  const clamped = Math.max(0, Math.min(100, percent));
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.06]">
      <div className={`h-full rounded-full ${usageTone(clamped)}`} style={{ width: `${clamped}%` }} />
    </div>
  );
}

export function MonitoringPage() {
  const { agents, onlineAgents, loading: agentsLoading, error: agentsError, reload: reloadAgents } = useAgents();
  const [selectedId, setSelectedId] = useAgentSelection(agents, true);
  const selectedDevice = agents.find((device) => device.agent?.agent_id === selectedId) ?? null;

  const enabled = Boolean(selectedId);
  const metrics = useResource(() => api.monitor.system(selectedId as string), [selectedId], {
    intervalMs: 5000,
    enabled,
  });
  const history = useResource(
    () => api.monitor.history(selectedId as string, 60, 300),
    [selectedId],
    { intervalMs: 15000, enabled },
  );

  useLiveReload(["agent.telemetry"], history.reload, 1500);
  useLiveReload(["presence"], () => {
    if (selectedId && !onlineAgents.some((device) => device.agent?.agent_id === selectedId)) {
      metrics.reload();
      history.reload();
    }
  }, 600);

  const chartData = useMemo(
    () =>
      (history.data ?? []).map((point) => ({
        time: formatTime(point.captured_at),
        cpu: point.cpu_percent ?? null,
        memory: point.memory_percent ?? null,
        disk: point.disk_percent ?? null,
      })),
    [history.data],
  );

  const stats = metrics.data;
  const offlineError =
    metrics.error instanceof ApiError && metrics.error.code === "agent_offline" ? metrics.error : null;

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Endpoint monitoring</h2>
          <p className="mt-1 text-xs text-slate-400">
            Live psutil metrics streamed from the selected agent. Nothing is simulated when the agent is offline.
          </p>
        </div>
        <DataAge lastUpdated={metrics.lastUpdated} refreshing={metrics.refreshing} />
      </div>

      <Panel title="Agent selection" subtitle="Samples are persisted every 5 seconds for the history chart">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <AgentPicker agents={agents} value={selectedId} onChange={setSelectedId} />
          {selectedEventLabel(selectedDevice)}
        </div>
      </Panel>

      {agentsLoading && agents.length === 0 ? (
        <LoadingBlock label="Loading agents…" />
      ) : agentsError && agents.length === 0 ? (
        <ErrorPanel error={agentsError} onRetry={reloadAgents} title="Agent list unavailable" />
      ) : onlineAgents.length === 0 ? (
        <DisconnectedPanel
          title="No agent is connected"
          description="Monitoring requires a running SENTINEL X Windows agent registered to this backend. Start the agent on the lab workstation; this page will switch on automatically when presence updates arrive."
        />
      ) : !selectedId ? (
        <LoadingBlock label="Selecting an agent…" />
      ) : metrics.loading && !stats ? (
        <LoadingBlock label="Collecting system snapshot from the agent…" />
      ) : offlineError && !stats ? (
        <DisconnectedPanel
          title="Agent disconnected"
          description="The selected agent is not answering monitoring RPCs. No cached or synthetic numbers are shown."
          action={
            <button type="button" className="btn btn-secondary" onClick={metrics.reload}>
              Retry now
            </button>
          }
        />
      ) : metrics.error && !stats ? (
        <ErrorPanel error={metrics.error} onRetry={metrics.reload} title="System statistics unavailable" />
      ) : stats ? (
        <>
          {metrics.error && (
            <InlineNotice tone="amber" title="Snapshot refresh failed">
              {metrics.error.message}. The values below are the last snapshot captured at{" "}
              {formatDateTime(stats.captured_at ?? new Date(metrics.lastUpdated ?? Date.now()).toISOString())}.
            </InlineNotice>
          )}

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              label="CPU"
              value={formatPercent(stats.cpu_percent)}
              hint={
                stats.cpu_freq_mhz
                  ? `${stats.cpu_per_core.length} cores · ${stats.cpu_freq_mhz.toFixed(0)} MHz`
                  : `${stats.cpu_per_core.length} logical cores`
              }
              icon={<Cpu className="h-4 w-4" />}
              tone={stats.cpu_percent >= 85 ? "rose" : "cyan"}
            />
            <StatCard
              label="Memory"
              value={formatPercent(stats.memory.percent)}
              hint={`${formatBytes(stats.memory.used)} of ${formatBytes(stats.memory.total)}`}
              icon={<MemoryStick className="h-4 w-4" />}
              tone={stats.memory.percent >= 85 ? "amber" : "emerald"}
            />
            <StatCard
              label="Processes"
              value={stats.process_count}
              hint={stats.os.hostname || "unknown host"}
              icon={<Activity className="h-4 w-4" />}
              tone="violet"
            />
            <StatCard
              label="Uptime"
              value={formatUptime(stats.os.uptime_seconds)}
              hint={`Booted ${formatDateTime(stats.os.boot_time ? new Date(stats.os.boot_time * 1000).toISOString() : null)}`}
              icon={<Timer className="h-4 w-4" />}
              tone="slate"
            />
            <StatCard
              label="Network sent"
              value={formatBps(stats.network.sent_bps)}
              hint={`${formatBytes(stats.network.bytes_sent)} total · ${stats.network.packets_sent} packets`}
              icon={<NetworkIcon className="h-4 w-4" />}
              tone="sky"
            />
            <StatCard
              label="Network received"
              value={formatBps(stats.network.recv_bps)}
              hint={`${formatBytes(stats.network.bytes_recv)} total · ${stats.network.packets_recv} packets`}
              icon={<Waves className="h-4 w-4" />}
              tone="cyan"
            />
            <StatCard
              label="Connections"
              value={stats.network.connections ?? "—"}
              hint="Tracked network endpoints"
              icon={<NetworkIcon className="h-4 w-4" />}
              tone="slate"
            />
            <StatCard
              label="Swap"
              value={stats.swap ? formatPercent(stats.swap.percent) : "—"}
              hint={stats.swap ? `${formatBytes(stats.swap.used)} of ${formatBytes(stats.swap.total)}` : "No swap reported"}
              icon={<HardDrive className="h-4 w-4" />}
              tone="slate"
            />
          </div>

          <div className="grid gap-5 xl:grid-cols-3">
            <Panel
              className="xl:col-span-2"
              title="Telemetry history"
              subtitle="Persisted samples from the last 60 minutes"
              actions={
                <span className="text-[11px] text-slate-500">
                  {history.data ? `${history.data.length} samples` : history.loading ? "Loading…" : "—"}
                </span>
              }
            >
              {history.error && !history.data && (
                <ErrorPanel error={history.error} onRetry={history.reload} title="History unavailable" />
              )}
              {history.data && chartData.length === 0 && (
                <EmptyState
                  title="No telemetry history yet"
                  description="The agent persists a sample every telemetry interval. Wait a few seconds or check that the agent is connected."
                />
              )}
              {chartData.length > 0 && (
                <div className="h-[280px] w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={chartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                      <CartesianGrid stroke="rgba(148,163,184,0.08)" strokeDasharray="3 3" />
                      <XAxis dataKey="time" tick={{ fill: "#64748b", fontSize: 10 }} minTickGap={40} />
                      <YAxis domain={[0, 100]} tick={{ fill: "#64748b", fontSize: 10 }} unit="%" />
                      <Tooltip
                        contentStyle={{
                          background: "#0b1220",
                          border: "1px solid rgba(148,163,184,0.2)",
                          borderRadius: 10,
                          fontSize: 12,
                        }}
                        labelStyle={{ color: "#cbd5e1" }}
                      />
                      <Legend wrapperStyle={{ fontSize: 11, color: "#94a3b8" }} />
                      <Line type="monotone" dataKey="cpu" name="CPU %" stroke="#22d3ee" strokeWidth={2} dot={false} connectNulls />
                      <Line type="monotone" dataKey="memory" name="Memory %" stroke="#34d399" strokeWidth={2} dot={false} connectNulls />
                      <Line type="monotone" dataKey="disk" name="Disk %" stroke="#fbbf24" strokeWidth={1.5} dot={false} connectNulls />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              )}
            </Panel>

            <Panel title="Per-core CPU" subtitle="Latest sample, percent busy">
              {stats.cpu_per_core.length === 0 ? (
                <p className="text-xs text-slate-400">The agent did not report per-core utilisation.</p>
              ) : (
                <div className="space-y-2.5">
                  {stats.cpu_per_core.map((value, index) => (
                    <div key={index} className="grid grid-cols-[3.5rem_1fr_3.5rem] items-center gap-2 text-[11px]">
                      <span className="mono text-slate-500">core {index}</span>
                      <Meter percent={value} />
                      <span className="mono text-right text-slate-300">{formatPercent(value, 0)}</span>
                    </div>
                  ))}
                </div>
              )}
              {stats.load_avg && (
                <p className="mt-4 text-[11px] text-slate-500">
                  Load average: {stats.load_avg.map((value) => value.toFixed(2)).join(" · ")}
                </p>
              )}
              {stats.battery && (
                <div className="mt-4 rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
                  <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    <BatteryCharging className="h-3.5 w-3.5" /> Battery
                  </p>
                  <dl className="mt-2 space-y-1 text-[11px]">
                    {Object.entries(stats.battery).map(([key, value]) => (
                      <div key={key} className="flex justify-between gap-2">
                        <dt className="text-slate-500">{key.replace(/_/g, " ")}</dt>
                        <dd className="text-slate-200">{String(value)}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              )}
            </Panel>
          </div>

          <div className="grid gap-5 xl:grid-cols-2">
            <Panel title="Disks" subtitle="Mounted filesystems reported by the agent" bodyClassName="p-0">
              {stats.disks.length === 0 ? (
                <EmptyState title="No disk statistics" description="The agent returned an empty disk list for this host." />
              ) : (
                <div className="overflow-x-auto">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Mount</th>
                        <th>Type</th>
                        <th>Used / total</th>
                        <th>Utilisation</th>
                      </tr>
                    </thead>
                    <tbody>
                      {stats.disks.map((disk) => (
                        <tr key={`${disk.device}-${disk.mountpoint}`}>
                          <td>
                            <p className="font-medium text-slate-200">{disk.mountpoint}</p>
                            <p className="mono text-slate-500">{disk.device}</p>
                          </td>
                          <td>{disk.fstype || "—"}</td>
                          <td className="whitespace-nowrap">
                            {formatBytes(disk.used)} / {formatBytes(disk.total)}
                          </td>
                          <td className="min-w-[9rem]">
                            <div className="flex items-center gap-2">
                              <Meter percent={disk.percent} />
                              <span className="mono w-12 text-right text-slate-300">{formatPercent(disk.percent, 0)}</span>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            <Panel title="Operating system" subtitle={`Snapshot captured ${formatDateTime(stats.captured_at)}`}>
              <dl className="grid gap-x-6 gap-y-3 text-xs sm:grid-cols-2">
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-slate-500">Hostname</dt>
                  <dd className="mt-0.5 text-slate-200">{stats.os.hostname || "—"}</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-slate-500">System</dt>
                  <dd className="mt-0.5 text-slate-200">
                    {stats.os.system} {stats.os.release}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-slate-500">Version</dt>
                  <dd className="mt-0.5 break-words text-slate-200">{stats.os.version || "—"}</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-slate-500">Architecture</dt>
                  <dd className="mt-0.5 text-slate-200">{stats.os.machine || "—"}</dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-slate-500">Boot time</dt>
                  <dd className="mt-0.5 text-slate-200">
                    {stats.os.boot_time ? formatDateTime(new Date(stats.os.boot_time * 1000).toISOString()) : "—"}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] uppercase tracking-wider text-slate-500">Uptime</dt>
                  <dd className="mt-0.5 text-slate-200">{formatUptime(stats.os.uptime_seconds)}</dd>
                </div>
              </dl>
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <Badge tone="cyan">Live RPC · system.stats</Badge>
                {metrics.lastUpdated && <Badge tone="slate">fetched {formatTime(new Date(metrics.lastUpdated).toISOString())}</Badge>}
              </div>
            </Panel>
          </div>
        </>
      ) : (
        <EmptyState title="No snapshot available" description="The agent did not return system statistics." />
      )}
    </PageGrid>
  );
}

function selectedEventLabel(device: ReturnType<typeof useAgents>["agents"][number] | null) {
  if (!device?.agent) return null;
  return (
    <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
      <Badge tone={device.status === "online" ? "emerald" : "slate"}>{device.status}</Badge>
      <span>agent {device.agent.agent_version ?? "?"}</span>
      <span>·</span>
      <span>
        {device.agent.os_name ?? "OS ?"} {device.agent.os_version ?? ""}
      </span>
    </div>
  );
}
