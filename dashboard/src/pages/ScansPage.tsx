import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { Play, Radar, RefreshCw, ShieldAlert } from "lucide-react";
import { api, errorText } from "../services/api";
import { formatDateTime, humanise, relativeTime } from "../services/format";
import { useAgents } from "../hooks/useAgents";
import { AgentPicker, useAgentSelection } from "../components/AgentPicker";
import { useResource } from "../hooks/useResource";
import { useLiveReload } from "../hooks/useLiveReload";
import { useAuth } from "../auth/AuthContext";
import {
  Badge,
  DataAge,
  EmptyState,
  ErrorPanel,
  InlineNotice,
  LoadingBlock,
  PageGrid,
  Panel,
  statusTone,
} from "../components/ui";
import type { ScanDetail, ScanKind } from "../types/api";

// Only kinds the agent actually implements are offered. Credential auditing
// (bruteforce) is intentionally absent: the agent has no such capability.
const SCAN_KINDS: { value: ScanKind; label: string; hint: string }[] = [
  { value: "port", label: "Port scan", hint: "TCP connect sweep of allowlisted lab hosts" },
  { value: "vuln", label: "Vulnerability checks", hint: "Service banners and known-weak configuration checks" },
  { value: "arp", label: "ARP snapshot", hint: "Refresh the LAN neighbour inventory from the agent" },
];

export function ScansPage() {
  const { canOperate } = useAuth();
  const { agents, onlineAgents } = useAgents();
  const [selectedAgentId, setSelectedAgentId] = useAgentSelection(agents, true);
  const scans = useResource(() => api.security.scans(50), [], { intervalMs: 10000 });
  const summary = useResource(() => api.security.summary(), [], { intervalMs: 15000 });

  const [kind, setKind] = useState<ScanKind>("port");
  const [targets, setTargets] = useState("");
  const [portSpec, setPortSpec] = useState("");
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [selectedScanId, setSelectedScanId] = useState<string | null>(null);
  const detail = useResource(
    () => api.security.scanDetail(selectedScanId as string),
    [selectedScanId],
    { enabled: Boolean(selectedScanId) },
  );

  useLiveReload(["scan.update", "security.event"], scans.reload, 600);
  useLiveReload(["scan.update"], () => {
    if (selectedScanId) detail.reload();
  }, 800);

  useEffect(() => {
    if (!selectedScanId && scans.data && scans.data.length > 0) {
      setSelectedScanId(scans.data[0].scan_id);
    }
  }, [scans.data, selectedScanId]);

  const activeKind = SCAN_KINDS.find((entry) => entry.value === kind) ?? SCAN_KINDS[0];

  const startScan = async (event: FormEvent) => {
    event.preventDefault();
    if (starting) return;
    setStarting(true);
    setStartError(null);
    try {
      const targetList = targets
        .split(/[\s,]+/)
        .map((value) => value.trim())
        .filter(Boolean);
      const body: {
        kind: string;
        targets: string[];
        port_range?: string | null;
      } = { kind, targets: targetList };
      if (kind !== "arp" && portSpec.trim()) body.port_range = portSpec.trim();
      const created = await api.security.scan(body, selectedAgentId ?? undefined);
      setSelectedScanId(created.job.scan_id);
      scans.reload();
      summary.reload();
    } catch (caught) {
      setStartError(errorText(caught));
    } finally {
      setStarting(false);
    }
  };

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Scans &amp; assessments</h2>
          <p className="mt-1 text-xs text-slate-400">
            Lab-scoped scans run on the selected agent. Targets are checked against the server allowlist before any
            request reaches the host, and every scan is recorded in the audit log.
          </p>
        </div>
        <DataAge lastUpdated={scans.lastUpdated} refreshing={scans.refreshing} />
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Panel
          className="xl:col-span-2"
          title="New scan"
          subtitle={activeKind.hint}
        >
          <form onSubmit={startScan} className="space-y-4">
            {startError && (
              <InlineNotice tone="rose" title="Scan request refused">
                {startError}
              </InlineNotice>
            )}
            {scans.error && scans.data && scans.data.length > 0 && (
              <InlineNotice tone="amber" title="Scan history refresh failed">
                {scans.error.message}
              </InlineNotice>
            )}
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label className="label" htmlFor="scan-kind">
                  Scan type
                </label>
                <select
                  id="scan-kind"
                  className="select"
                  value={kind}
                  onChange={(event) => setKind(event.target.value as ScanKind)}
                >
                  {SCAN_KINDS.map((entry) => (
                    <option key={entry.value} value={entry.value}>
                      {entry.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="label" htmlFor="scan-agent">
                  Executing agent
                </label>
                {onlineAgents.length === 0 ? (
                  <p className="rounded-lg border border-dashed border-white/10 px-3 py-2 text-xs text-slate-400">
                    No online agent available.
                  </p>
                ) : (
                  <AgentPicker agents={agents} value={selectedAgentId} onChange={setSelectedAgentId} id="scan-agent" />
                )}
              </div>
            </div>
            <div>
              <label className="label" htmlFor="scan-targets">
                Targets
              </label>
              <input
                id="scan-targets"
                className="input font-mono"
                placeholder="e.g. 192.168.56.10, 192.168.56.0/30"
                value={targets}
                onChange={(event) => setTargets(event.target.value)}
                disabled={!canOperate}
                required
              />
              <p className="mt-1 text-[11px] text-slate-500">
                IP addresses or CIDR ranges inside the lab allowlist. Hostnames are rejected by design. Up to 16
                entries.
              </p>
            </div>
            {kind !== "arp" && (
              <div>
                <label className="label" htmlFor="scan-ports">
                  Ports <span className="normal-case text-slate-500">(optional — server default ports when empty)</span>
                </label>
                <input
                  id="scan-ports"
                  className="input max-w-sm font-mono"
                  placeholder="22,80,443 or 1-1024 or 8000-8100"
                  value={portSpec}
                  onChange={(event) => setPortSpec(event.target.value)}
                  disabled={!canOperate}
                />
                <p className="mt-1 text-[11px] text-slate-500">
                  Defaults to the server's configured scan port list. A scan is capped at 2048 host:port probes.
                </p>
              </div>
            )}
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="submit"
                className="btn btn-primary"
                disabled={starting || !canOperate || !selectedAgentId || targets.trim().length === 0}
              >
                {starting ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                {starting ? "Running scan…" : "Start scan"}
              </button>
              <span className="text-[11px] text-slate-500">
                Scans can take up to the agent RPC timeout. A cooldown applies between requests.
              </span>
            </div>
            {!canOperate && (
              <InlineNotice tone="cyan" title="Read-only role">
                Starting scans requires the operator or admin role.
              </InlineNotice>
            )}
          </form>
        </Panel>

        <Panel title="Assessment summary" subtitle="Persisted scan aggregates">
          {summary.data ? (
            <dl className="space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <dt className="text-slate-500">Scans recorded</dt>
                <dd className="text-slate-100">{summary.data.scans_total}</dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-slate-500">Running now</dt>
                <dd>
                  <Badge tone={summary.data.scans_running > 0 ? "amber" : "slate"}>{summary.data.scans_running}</Badge>
                </dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-slate-500">Network inventory</dt>
                <dd className="text-slate-100">{summary.data.network_devices}</dd>
              </div>
              <div className="flex items-center justify-between">
                <dt className="text-slate-500">Unacknowledged events</dt>
                <dd>
                  <Badge tone={summary.data.unacknowledged > 0 ? "rose" : "emerald"}>{summary.data.unacknowledged}</Badge>
                </dd>
              </div>
              <div className="border-t border-white/[0.06] pt-2">
                <dt className="mb-1.5 text-[10px] uppercase tracking-wider text-slate-500">Events by severity</dt>
                <dd className="flex flex-wrap gap-1.5">
                  {Object.entries(summary.data.by_severity).length === 0 ? (
                    <span className="text-slate-500">No events stored yet.</span>
                  ) : (
                    Object.entries(summary.data.by_severity).map(([severity, count]) => (
                      <Badge key={severity} tone={statusTone(severity)}>
                        {severity} {count}
                      </Badge>
                    ))
                  )}
                </dd>
              </div>
              <div className="flex items-center justify-between pt-1 text-[11px] text-slate-500">
                <dt>Last event</dt>
                <dd>{summary.data.last_event_at ? formatDateTime(summary.data.last_event_at) : "—"}</dd>
              </div>
            </dl>
          ) : summary.error ? (
            <InlineNotice tone="amber" title="Summary unavailable">
              {summary.error.message}
            </InlineNotice>
          ) : (
            <LoadingBlock label="Loading summary…" />
          )}
        </Panel>
      </div>

      <Panel title="Scan history" subtitle="Newest first" bodyClassName="p-0">
        {scans.loading && !scans.data ? (
          <LoadingBlock label="Loading scans…" />
        ) : scans.error && !scans.data ? (
          <div className="p-4">
            <ErrorPanel error={scans.error} onRetry={scans.reload} title="Scan history unavailable" />
          </div>
        ) : (scans.data ?? []).length === 0 ? (
          <EmptyState
            title="No scans have been run"
            description="Start a lab-scoped scan above. Results appear here once the agent responds."
            icon={<Radar className="h-5 w-5" />}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Kind</th>
                  <th>Status</th>
                  <th>Targets</th>
                  <th>Ports</th>
                  <th>Created</th>
                  <th className="text-right">Inspect</th>
                </tr>
              </thead>
              <tbody>
                {(scans.data ?? []).map((scan) => (
                  <tr key={scan.scan_id} className={scan.scan_id === selectedScanId ? "bg-cyan-500/[0.04]" : ""}>
                    <td className="mono text-slate-300">{scan.scan_id}</td>
                    <td>
                      <Badge tone="slate">{scan.kind}</Badge>
                    </td>
                    <td>
                      <div className="flex flex-col items-start gap-1">
                        <Badge tone={statusTone(scan.status)}>{scan.status}</Badge>
                        {scan.error && (
                          <span className="max-w-[16rem] text-[10px] text-rose-300/80" title={scan.error}>
                            {scan.error}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="max-w-[16rem] truncate font-mono text-slate-400" title={scan.targets.join(", ")}>
                      {scan.targets.join(", ")}
                    </td>
                    <td className="text-slate-400">{scan.ports.length > 0 ? `${scan.ports.length} ports` : "default"}</td>
                    <td className="whitespace-nowrap text-slate-400">{formatDateTime(scan.created_at)}</td>
                    <td className="text-right">
                      <button
                        type="button"
                        className="btn btn-secondary !px-2 !py-1"
                        onClick={() => setSelectedScanId(scan.scan_id)}
                      >
                        View results
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      {selectedScanId && (
        <ScanDetailPanel
          scanId={selectedScanId}
          detail={detail.data}
          loading={detail.loading}
          error={detail.error}
          onRetry={detail.reload}
        />
      )}
    </PageGrid>
  );
}

function ScanDetailPanel({
  scanId,
  detail,
  loading,
  error,
  onRetry,
}: {
  scanId: string;
  detail: ScanDetail | null;
  loading: boolean;
  error: ReturnType<typeof useResource<ScanDetail>>["error"];
  onRetry: () => void;
}) {
  return (
    <Panel
      title={`Scan results · ${scanId}`}
      subtitle={detail ? `${detail.job.targets.join(", ")} · ${detail.results.length} findings` : "Select a scan"}
      actions={
        <Link to="/inventory" className="btn btn-ghost">
          <ShieldAlert className="h-3.5 w-3.5" /> Network inventory
        </Link>
      }
      bodyClassName="p-0"
    >
      {loading && !detail ? (
        <LoadingBlock label="Loading scan results…" />
      ) : error && !detail ? (
        <div className="p-4">
          <ErrorPanel error={error} onRetry={onRetry} title="Scan results unavailable" />
        </div>
      ) : detail ? (
        <div className="space-y-0">
          {detail.job.error && (
            <div className="p-4 pb-0">
              <InlineNotice tone="rose" title="The agent refused or failed this scan">
                {detail.job.error}
              </InlineNotice>
            </div>
          )}
          {detail.job.status === "running" && (
            <div className="p-4 pb-0">
              <InlineNotice tone="amber" title="Scan still running">
                Results will refresh automatically when the scan finishes.
              </InlineNotice>
            </div>
          )}
          {detail.results.length === 0 ? (
            <EmptyState
              title={detail.job.status === "completed" ? "No findings" : "No results yet"}
              description={
                detail.job.status === "failed"
                  ? "The scan did not complete, so no findings were persisted."
                  : detail.job.status === "running"
                    ? "Waiting for the agent to return results."
                    : "The agent completed the scan without reporting findings in this scope."
              }
              icon={<Radar className="h-5 w-5" />}
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="table">
                <thead>
                  <tr>
                    <th>Risk</th>
                    <th>Target</th>
                    <th>Port</th>
                    <th>Service</th>
                    <th>Detail</th>
                    <th>Recommendation</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.results.map((result) => (
                    <tr key={result.id}>
                      <td>
                        <Badge tone={statusTone(result.risk ?? "info")}>{result.risk ?? "info"}</Badge>
                      </td>
                      <td className="mono text-slate-200">{result.target}</td>
                      <td className="mono text-slate-400">
                        {result.port !== null ? `${result.port}/${result.protocol}` : result.protocol}
                      </td>
                      <td>
                        <p className="text-slate-200">{result.service ?? "—"}</p>
                        {result.version && <p className="text-[10px] text-slate-500">{result.version}</p>}
                      </td>
                      <td className="max-w-[22rem] break-words text-slate-300">{result.detail ?? "—"}</td>
                      <td className="max-w-[20rem] break-words text-slate-400">{result.recommendation ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="flex flex-wrap items-center gap-3 border-t border-white/[0.06] px-4 py-2.5 text-[11px] text-slate-500">
            <span>Kind: {humanise(detail.job.kind)}</span>
            <span>· Started {detail.job.started_at ? relativeTime(detail.job.started_at) : "—"}</span>
            <span>· Finished {detail.job.finished_at ? formatDateTime(detail.job.finished_at) : "—"}</span>
          </div>
        </div>
      ) : null}
    </Panel>
  );
}
