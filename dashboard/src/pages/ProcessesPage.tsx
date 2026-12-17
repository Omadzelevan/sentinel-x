import { useMemo, useState } from "react";
import { ArrowDown, ArrowUp, ListTree, Lock, Search, ShieldAlert, XCircle } from "lucide-react";
import { api, ApiError, errorText } from "../services/api";
import { formatBytes, formatDateTime, formatPercent } from "../services/format";
import { useAgents } from "../hooks/useAgents";
import { AgentPicker, useAgentSelection } from "../components/AgentPicker";
import { useResource } from "../hooks/useResource";
import { useAuth } from "../auth/AuthContext";
import {
  Badge,
  DataAge,
  DisconnectedPanel,
  EmptyState,
  ErrorPanel,
  InlineNotice,
  LoadingBlock,
  Modal,
  PageGrid,
  Panel,
  statusTone,
} from "../components/ui";
import type { ProcessInfo } from "../types/api";

type SortKey = "cpu_percent" | "memory_percent" | "memory_rss" | "pid" | "name";

export function ProcessesPage() {
  const { canOperate } = useAuth();
  const { agents, onlineAgents, loading: agentsLoading, error: agentsError, reload: reloadAgents } = useAgents();
  const [selectedId, setSelectedId] = useAgentSelection(agents, true);
  const enabled = Boolean(selectedId);
  const processes = useResource(() => api.monitor.processes(selectedId as string), [selectedId], {
    intervalMs: 8000,
    enabled,
  });
  const [search, setSearch] = useState("");
  const [sortKey, setSortKey] = useState<SortKey>("cpu_percent");
  const [sortAsc, setSortAsc] = useState(false);
  const [target, setTarget] = useState<ProcessInfo | null>(null);
  const [force, setForce] = useState(false);
  const [busy, setBusy] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const offlineError =
    processes.error instanceof ApiError && processes.error.code === "agent_offline" ? processes.error : null;

  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const items = (processes.data?.items ?? []).filter((proc) => {
      if (!needle) return true;
      return (
        proc.name.toLowerCase().includes(needle) ||
        String(proc.pid).includes(needle) ||
        (proc.username ?? "").toLowerCase().includes(needle)
      );
    });
    const sorted = [...items].sort((a, b) => {
      const left = a[sortKey];
      const right = b[sortKey];
      let comparison: number;
      if (typeof left === "string" || typeof right === "string") {
        comparison = String(left ?? "").localeCompare(String(right ?? ""));
      } else {
        comparison = Number(left ?? 0) - Number(right ?? 0);
      }
      return sortAsc ? comparison : -comparison;
    });
    return sorted;
  }, [processes.data, search, sortKey, sortAsc]);

  const toggleSort = (key: SortKey) => {
    if (key === sortKey) setSortAsc((value) => !value);
    else {
      setSortKey(key);
      setSortAsc(key === "pid" || key === "name");
    }
  };

  const SortHeader = ({ label, column }: { label: string; column: SortKey }) => (
    <button
      type="button"
      className="inline-flex items-center gap-1 uppercase tracking-wider hover:text-slate-200"
      onClick={() => toggleSort(column)}
    >
      {label}
      {sortKey === column ? sortAsc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" /> : null}
    </button>
  );

  const confirmTerminate = async () => {
    if (!target || !selectedId) return;
    setBusy(true);
    setModalError(null);
    try {
      await api.monitor.terminate(target.pid, selectedId, force);
      setSuccess(`Termination of PID ${target.pid} (${target.name}) was accepted by the agent.`);
      setTarget(null);
      setForce(false);
      processes.reload();
    } catch (caught) {
      setModalError(errorText(caught));
    } finally {
      setBusy(false);
    }
  };

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Process monitor</h2>
          <p className="mt-1 text-xs text-slate-400">
            Running processes reported by the agent. Termination is refused for protected system processes on both ends.
          </p>
        </div>
        <DataAge lastUpdated={processes.lastUpdated} refreshing={processes.refreshing} />
      </div>

      <Panel title="Agent selection">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <AgentPicker agents={agents} value={selectedId} onChange={setSelectedId} />
          {processes.data && (
            <span className="text-[11px] text-slate-500">
              {processes.data.total} processes · captured {formatDateTime(processes.data.captured_at)}
            </span>
          )}
        </div>
      </Panel>

      {success && (
        <InlineNotice tone="emerald" title="Process termination">
          {success}
        </InlineNotice>
      )}

      {agentsLoading && agents.length === 0 ? (
        <LoadingBlock label="Loading agents…" />
      ) : agentsError && agents.length === 0 ? (
        <ErrorPanel error={agentsError} onRetry={reloadAgents} title="Agent list unavailable" />
      ) : onlineAgents.length === 0 ? (
        <DisconnectedPanel
          title="No agent is connected"
          description="The process list is fetched live from an agent via RPC. Start the Windows agent on the lab workstation to populate this view."
        />
      ) : processes.loading && !processes.data ? (
        <LoadingBlock label="Reading process list from the agent…" />
      ) : offlineError && !processes.data ? (
        <DisconnectedPanel
          title="Agent disconnected"
          description="The process list could not be retrieved because the agent is offline. No stale or invented list is displayed."
          action={
            <button type="button" className="btn btn-secondary" onClick={processes.reload}>
              Retry now
            </button>
          }
        />
      ) : processes.error && !processes.data ? (
        <ErrorPanel error={processes.error} onRetry={processes.reload} title="Process list unavailable" />
      ) : processes.data ? (
        <Panel bodyClassName="p-0">
          {processes.error && (
            <div className="p-4 pb-0">
              <InlineNotice tone="amber" title="Refresh failed — showing last successful snapshot">
                {processes.error.message}
              </InlineNotice>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-2 border-b border-white/[0.06] px-4 py-3">
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                className="input pl-9"
                placeholder="Filter by name, PID or user…"
                value={search}
                onChange={(event) => setSearch(event.target.value)}
              />
            </div>
            <span className="text-[11px] text-slate-500">
              Showing {rows.length} of {processes.data.items.length}
            </span>
          </div>
          {rows.length === 0 ? (
            <EmptyState title="No processes match" description="Adjust the filter text." icon={<ListTree className="h-5 w-5" />} />
          ) : (
            <div className="max-h-[34rem] overflow-auto">
              <table className="table">
                <thead className="sticky top-0 z-10 bg-ink-900">
                  <tr>
                    <th>
                      <SortHeader label="PID" column="pid" />
                    </th>
                    <th>
                      <SortHeader label="Name" column="name" />
                    </th>
                    <th>User</th>
                    <th>
                      <SortHeader label="CPU" column="cpu_percent" />
                    </th>
                    <th>
                      <SortHeader label="Memory" column="memory_percent" />
                    </th>
                    <th>
                      <SortHeader label="RSS" column="memory_rss" />
                    </th>
                    <th>Status</th>
                    {canOperate && <th className="text-right">Action</th>}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((proc) => {
                    const protectedProcess = proc.critical || proc.pid <= 4;
                    return (
                      <tr key={proc.pid}>
                        <td className="mono text-slate-400">{proc.pid}</td>
                        <td>
                          <div className="flex items-center gap-1.5">
                            <span className="font-medium text-slate-100">{proc.name}</span>
                            {protectedProcess && (
                              <Badge tone="rose">
                                <Lock className="h-2.5 w-2.5" /> protected
                              </Badge>
                            )}
                          </div>
                          {proc.exe && <p className="mono mt-0.5 max-w-[22rem] truncate text-slate-500" title={proc.exe}>{proc.exe}</p>}
                        </td>
                        <td className="text-slate-400">{proc.username ?? "—"}</td>
                        <td className="mono text-cyan-200">{formatPercent(proc.cpu_percent)}</td>
                        <td className="mono text-emerald-200">{formatPercent(proc.memory_percent)}</td>
                        <td className="mono text-slate-300">{formatBytes(proc.memory_rss)}</td>
                        <td>
                          <Badge tone={statusTone(proc.status ?? "")}>{proc.status ?? "unknown"}</Badge>
                        </td>
                        {canOperate && (
                          <td className="text-right">
                            {protectedProcess ? (
                              <span className="inline-flex items-center gap-1 text-[10px] text-slate-500">
                                <ShieldAlert className="h-3 w-3" /> blocked
                              </span>
                            ) : (
                              <button
                                type="button"
                                className="btn btn-danger !px-2 !py-1"
                                onClick={() => {
                                  setTarget(proc);
                                  setForce(false);
                                  setModalError(null);
                                }}
                              >
                                <XCircle className="h-3.5 w-3.5" /> Terminate
                              </button>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Panel>
      ) : null}

      {!canOperate && (
        <InlineNotice tone="cyan" title="Read-only role">
          Process termination requires the operator or admin role.
        </InlineNotice>
      )}

      <Modal
        open={target !== null}
        title="Terminate process"
        onClose={() => {
          if (!busy) setTarget(null);
        }}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setTarget(null)} disabled={busy}>
              Cancel
            </button>
            <button type="button" className="btn btn-danger" onClick={() => void confirmTerminate()} disabled={busy}>
              <XCircle className="h-3.5 w-3.5" /> {busy ? "Requesting…" : "Confirm termination"}
            </button>
          </>
        }
      >
        {target && (
          <div className="space-y-3">
            {modalError && (
              <InlineNotice tone="rose" title="Termination refused">
                {modalError}
              </InlineNotice>
            )}
            <p className="text-sm text-slate-300">
              Request termination of <span className="font-semibold text-white">{target.name}</span> (PID{" "}
              <span className="mono">{target.pid}</span>) on the selected agent?
            </p>
            <dl className="grid grid-cols-2 gap-2 text-xs">
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">User</dt>
                <dd className="mt-0.5 text-slate-200">{target.username ?? "—"}</dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Memory</dt>
                <dd className="mt-0.5 text-slate-200">
                  {formatPercent(target.memory_percent)} · {formatBytes(target.memory_rss)}
                </dd>
              </div>
            </dl>
            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input type="checkbox" checked={force} onChange={(event) => setForce(event.target.checked)} />
              Force kill (skip graceful termination)
            </label>
            <p className="text-[11px] leading-relaxed text-slate-500">
              The backend performs an audit entry and emits a security event. The agent also refuses critical Windows
              processes by name, regardless of this request.
            </p>
          </div>
        )}
      </Modal>
    </PageGrid>
  );
}
