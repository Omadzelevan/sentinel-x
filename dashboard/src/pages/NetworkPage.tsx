import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { ArrowRightLeft, Network as NetworkIcon, RefreshCw, Router, Search } from "lucide-react";
import { api, ApiError } from "../services/api";
import { formatDateTime, humanise } from "../services/format";
import { useAgents } from "../hooks/useAgents";
import { AgentPicker, useAgentSelection } from "../components/AgentPicker";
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
  statusTone,
} from "../components/ui";

export function NetworkPage() {
  const { agents, onlineAgents, loading: agentsLoading, error: agentsError, reload: reloadAgents } = useAgents();
  const [selectedId, setSelectedId] = useAgentSelection(agents, true);
  const enabled = Boolean(selectedId);
  const network = useResource(() => api.monitor.network(selectedId as string), [selectedId], {
    intervalMs: 10000,
    enabled,
  });
  const [connectionSearch, setConnectionSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  useLiveReload(["presence"], network.reload, 600);

  const offlineError =
    network.error instanceof ApiError && network.error.code === "agent_offline" ? network.error : null;

  const statuses = useMemo(
    () => Array.from(new Set((network.data?.connections ?? []).map((conn) => conn.status))).sort(),
    [network.data],
  );

  const connections = useMemo(() => {
    const needle = connectionSearch.trim().toLowerCase();
    return (network.data?.connections ?? []).filter((conn) => {
      if (statusFilter && conn.status !== statusFilter) return false;
      if (!needle) return true;
      return [conn.laddr, conn.raddr, conn.process, String(conn.pid ?? "")]
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
  }, [network.data, connectionSearch, statusFilter]);

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Network telemetry</h2>
          <p className="mt-1 text-xs text-slate-400">
            Interfaces, active endpoints and the ARP cache as reported by the agent. Passive inventory only.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <DataAge lastUpdated={network.lastUpdated} refreshing={network.refreshing} />
          <button type="button" className="btn btn-secondary" onClick={network.reload} disabled={!selectedId}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      <Panel title="Agent selection">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <AgentPicker agents={agents} value={selectedId} onChange={setSelectedId} />
          <Link to="/inventory" className="btn btn-ghost">
            <Router className="h-3.5 w-3.5" /> Persisted LAN inventory
          </Link>
        </div>
      </Panel>

      {network.data && (
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
          <Badge tone="cyan">{network.data.hostname ?? "unknown host"}</Badge>
          <span>{network.data.interfaces.length} interfaces</span>
          <span>·</span>
          <span>{network.data.connections.length} connections</span>
          <span>·</span>
          <span>{network.data.arp.length} ARP entries</span>
          <span>· captured {formatDateTime(network.data.captured_at)}</span>
        </div>
      )}

      {agentsLoading && agents.length === 0 ? (
        <LoadingBlock label="Loading agents…" />
      ) : agentsError && agents.length === 0 ? (
        <ErrorPanel error={agentsError} onRetry={reloadAgents} title="Agent list unavailable" />
      ) : onlineAgents.length === 0 ? (
        <DisconnectedPanel
          title="No agent is connected"
          description="Network telemetry is pulled live from an agent. It cannot be reconstructed without the host, so no placeholder hosts or interfaces are shown."
        />
      ) : network.loading && !network.data ? (
        <LoadingBlock label="Reading network inventory from the agent…" />
      ) : offlineError && !network.data ? (
        <DisconnectedPanel
          title="Agent disconnected"
          description="Network information is unavailable while the agent is offline."
          action={
            <button type="button" className="btn btn-secondary" onClick={network.reload}>
              Retry now
            </button>
          }
        />
      ) : network.error && !network.data ? (
        <ErrorPanel error={network.error} onRetry={network.reload} title="Network information unavailable" />
      ) : network.data ? (
        <>
          {network.error && (
            <InlineNotice tone="amber" title="Refresh failed — showing last successful snapshot">
              {network.error.message}
            </InlineNotice>
          )}

          <Panel title="Interfaces" subtitle="Adapters reported by psutil" bodyClassName="p-0">
            {(network.data.interfaces ?? []).length === 0 ? (
              <EmptyState title="No interfaces reported" icon={<NetworkIcon className="h-5 w-5" />} />
            ) : (
              <div className="grid gap-3 p-4 sm:grid-cols-2 xl:grid-cols-3">
                {network.data.interfaces.map((iface) => (
                  <div key={iface.name} className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
                    <div className="flex items-center justify-between gap-2">
                      <p className="truncate text-sm font-medium text-slate-100">{iface.name}</p>
                      <div className="flex gap-1">
                        <Badge tone={iface.is_up ? "emerald" : "slate"}>{iface.is_up ? "up" : "down"}</Badge>
                        {iface.is_loopback && <Badge tone="slate">loopback</Badge>}
                      </div>
                    </div>
                    <dl className="mt-2 space-y-1 text-[11px]">
                      <div className="flex justify-between gap-2">
                        <dt className="text-slate-500">IPv4</dt>
                        <dd className="mono truncate text-right text-slate-300">{iface.ipv4.join(", ") || "—"}</dd>
                      </div>
                      <div className="flex justify-between gap-2">
                        <dt className="text-slate-500">IPv6</dt>
                        <dd className="mono truncate text-right text-slate-300">{iface.ipv6.join(", ") || "—"}</dd>
                      </div>
                      <div className="flex justify-between gap-2">
                        <dt className="text-slate-500">MAC</dt>
                        <dd className="mono text-slate-300">{iface.mac ?? "—"}</dd>
                      </div>
                      <div className="flex justify-between gap-2">
                        <dt className="text-slate-500">Speed</dt>
                        <dd className="text-slate-300">{iface.speed_mbps ? `${iface.speed_mbps} Mbps` : "—"}</dd>
                      </div>
                    </dl>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          <div className="grid gap-5 xl:grid-cols-2">
            <Panel
              title="Connections"
              subtitle="Current TCP/UDP endpoints"
              bodyClassName="p-0"
              actions={<Badge tone="cyan">{connections.length} shown</Badge>}
            >
              <div className="flex flex-wrap gap-2 border-b border-white/[0.06] px-4 py-3">
                <div className="relative min-w-[180px] flex-1">
                  <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
                  <input
                    className="input pl-9"
                    placeholder="Filter address, process or PID…"
                    value={connectionSearch}
                    onChange={(event) => setConnectionSearch(event.target.value)}
                  />
                </div>
                <select className="select max-w-[160px]" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
                  <option value="">All states</option>
                  {statuses.map((status) => (
                    <option key={status} value={status}>
                      {status}
                    </option>
                  ))}
                </select>
              </div>
              {connections.length === 0 ? (
                <EmptyState title="No matching connections" icon={<ArrowRightLeft className="h-5 w-5" />} />
              ) : (
                <div className="max-h-[26rem] overflow-auto">
                  <table className="table">
                    <thead className="sticky top-0 z-10 bg-ink-900">
                      <tr>
                        <th>Local</th>
                        <th>Remote</th>
                        <th>State</th>
                        <th>Process</th>
                      </tr>
                    </thead>
                    <tbody>
                      {connections.map((conn, index) => (
                        <tr key={`${conn.laddr}-${conn.raddr}-${conn.pid}-${index}`}>
                          <td className="mono whitespace-nowrap text-slate-300">{conn.laddr}</td>
                          <td className="mono whitespace-nowrap text-slate-400">{conn.raddr ?? "—"}</td>
                          <td>
                            <Badge tone={statusTone(conn.status === "ESTABLISHED" ? "online" : "offline")}>{conn.status}</Badge>
                          </td>
                          <td className="max-w-[12rem]">
                            <p className="truncate text-slate-200">{conn.process ?? "—"}</p>
                            <p className="mono text-slate-500">{conn.pid ?? "—"} · {conn.family}</p>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>

            <Panel
              title="ARP cache"
              subtitle="Observed neighbours on the host"
              bodyClassName="p-0"
              actions={<Badge tone="slate">{network.data.arp.length} entries</Badge>}
            >
              {network.data.arp.length === 0 ? (
                <EmptyState title="ARP cache is empty" description="The agent reported no neighbours. This is normal on an isolated or freshly connected host." />
              ) : (
                <div className="max-h-[26rem] overflow-auto">
                  <table className="table">
                    <thead className="sticky top-0 z-10 bg-ink-900">
                      <tr>
                        <th>IP</th>
                        <th>MAC</th>
                        <th>Interface</th>
                        <th>State</th>
                      </tr>
                    </thead>
                    <tbody>
                      {network.data.arp.map((entry) => (
                        <tr key={`${entry.ip}-${entry.mac}`}>
                          <td className="mono text-slate-200">{entry.ip}</td>
                          <td className="mono text-slate-400">{entry.mac}</td>
                          <td className="text-slate-400">{entry.interface ?? "—"}</td>
                          <td>
                            <Badge tone="slate">{humanise(entry.state ?? "unknown")}</Badge>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          </div>
        </>
      ) : null}
    </PageGrid>
  );
}
