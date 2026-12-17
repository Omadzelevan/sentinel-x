import { useEffect, useMemo, useState } from "react";
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Filter,
  RefreshCw,
  Search,
  ShieldAlert,
} from "lucide-react";
import { api, errorText } from "../services/api";
import { formatDateTime, relativeTime, severityRank } from "../services/format";
import { useResource, useNow } from "../hooks/useResource";
import { useLiveReload } from "../hooks/useLiveReload";
import { useAuth } from "../auth/AuthContext";
import {
  Badge,
  DataAge,
  EmptyState,
  ErrorPanel,
  InlineNotice,
  LoadingBlock,
  Modal,
  MonoBlock,
  PageGrid,
  Panel,
  statusTone,
} from "../components/ui";
import type { SecurityEvent } from "../types/api";

const PAGE_SIZE = 50;
const SEVERITIES = ["critical", "high", "medium", "low", "info"];

export function EventsPage() {
  const { canOperate } = useAuth();
  const [severity, setSeverity] = useState("");
  const [source, setSource] = useState("");
  const [ackState, setAckState] = useState<"all" | "open" | "ack">("all");
  const [eventType, setEventType] = useState("");
  const [search, setSearch] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<SecurityEvent | null>(null);
  const [ackBusy, setAckBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);
  const now = useNow(5000);

  const filters = useMemo(
    () => ({
      severity: severity || undefined,
      source: source || undefined,
      event_type: eventType.trim() || undefined,
      acknowledged: ackState === "all" ? null : ackState === "ack",
      limit: PAGE_SIZE,
      offset,
    }),
    [severity, source, eventType, ackState, offset],
  );

  const events = useResource(() => api.security.events(filters), [filters]);
  useLiveReload(["security.event", "security.event.ack"], events.reload, 500);

  useEffect(() => {
    setOffset(0);
  }, [severity, source, eventType, ackState]);

  const knownTypes = useMemo(
    () => Array.from(new Set((events.data?.items ?? []).map((event) => event.event_type))).sort(),
    [events.data],
  );

  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const items = events.data?.items ?? [];
    if (!needle) return items;
    return items.filter((event) =>
      [event.title, event.description, event.event_type, event.source, event.device_id, event.agent_id]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(needle),
    );
  }, [events.data, search]);

  const page = Math.floor(offset / PAGE_SIZE) + 1;
  const total = events.data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const acknowledge = async (event: SecurityEvent) => {
    setAckBusy(true);
    setActionError(null);
    try {
      const updated = await api.security.ackEvent(event.event_id);
      setSelected(updated);
      events.reload();
    } catch (caught) {
      setActionError(errorText(caught));
    } finally {
      setAckBusy(false);
    }
  };

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Security events</h2>
          <p className="mt-1 text-xs text-slate-400">
            Persisted events from agents, handhelds and the scanner. Acknowledgement is recorded with the operator
            identity and audit trail.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <DataAge lastUpdated={events.lastUpdated} refreshing={events.refreshing} />
          <button type="button" className="btn btn-secondary" onClick={events.reload}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      {actionError && (
        <InlineNotice tone="rose" title="Acknowledgement failed">
          {actionError}
        </InlineNotice>
      )}

      <Panel bodyClassName="p-0">
        <div className="flex flex-wrap items-end gap-2 border-b border-white/[0.06] px-4 py-3">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              className="input pl-9"
              placeholder="Filter this page by title, source, id…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>
          <select className="select max-w-[8.5rem]" value={severity} onChange={(event) => setSeverity(event.target.value)}>
            <option value="">All severities</option>
            {SEVERITIES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
          <select className="select max-w-[8rem]" value={source} onChange={(event) => setSource(event.target.value)}>
            <option value="">All sources</option>
            <option value="agent">Agent</option>
            <option value="device">Device</option>
            <option value="scanner">Scanner</option>
            <option value="backend">Backend</option>
            <option value="auth">Auth</option>
          </select>
          <select
            className="select max-w-[8rem]"
            value={ackState}
            onChange={(event) => setAckState(event.target.value as "all" | "open" | "ack")}
          >
            <option value="all">All states</option>
            <option value="open">Unacknowledged</option>
            <option value="ack">Acknowledged</option>
          </select>
          <input
            className="select max-w-[12rem] font-mono"
            placeholder="event_type (exact)"
            list="event-types"
            value={eventType}
            onChange={(event) => setEventType(event.target.value)}
          />
          <datalist id="event-types">
            {knownTypes.map((value) => (
              <option key={value} value={value} />
            ))}
          </datalist>
          <div className="flex items-center gap-1.5 text-[11px] text-slate-500">
            <Filter className="h-3.5 w-3.5" />
            {events.data ? `${events.data.unacknowledged} unacknowledged overall` : "—"}
          </div>
        </div>

        {events.loading && !events.data ? (
          <LoadingBlock label="Loading security events…" />
        ) : events.error && !events.data ? (
          <div className="p-4">
            <ErrorPanel error={events.error} onRetry={events.reload} title="Event stream unavailable" />
          </div>
        ) : !events.data || events.data.items.length === 0 ? (
          <EmptyState
            title="No events match"
            description="Events are written by connected agents, handhelds and scans. Nothing is generated by the dashboard."
            icon={<ShieldAlert className="h-5 w-5" />}
          />
        ) : (
          <>
            {events.error && (
              <div className="p-4 pb-0">
                <InlineNotice tone="amber" title="Refresh failed — showing the last loaded page">
                  {events.error.message}
                </InlineNotice>
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Event</th>
                    <th>Source</th>
                    <th>When</th>
                    <th>Status</th>
                    <th className="text-right">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((event) => (
                    <tr key={event.event_id}>
                      <td>
                        <Badge tone={statusTone(event.severity)}>{event.severity}</Badge>
                      </td>
                      <td className="max-w-[30rem]">
                        <button
                          type="button"
                          className="text-left font-medium text-slate-100 hover:text-cyan-200"
                          onClick={() => setSelected(event)}
                        >
                          {event.title}
                        </button>
                        <p className="mt-0.5 line-clamp-2 text-[11px] text-slate-500">
                          {event.description || event.event_type}
                        </p>
                        <p className="mono mt-0.5 text-[10px] text-slate-600">{event.event_type}</p>
                      </td>
                      <td className="text-slate-400">
                        <Badge tone="slate">{event.source}</Badge>
                        {(event.device_id || event.agent_id) && (
                          <p className="mono mt-1 max-w-[10rem] truncate text-[10px] text-slate-600">
                            {event.device_id ?? event.agent_id}
                          </p>
                        )}
                      </td>
                      <td className="whitespace-nowrap text-slate-400" title={formatDateTime(event.created_at)}>
                        {relativeTime(event.created_at, now)}
                      </td>
                      <td>
                        {event.acknowledged_at ? (
                          <Badge tone="emerald">acknowledged</Badge>
                        ) : (
                          <Badge tone={severityRank(event.severity) >= 3 ? "rose" : "amber"}>open</Badge>
                        )}
                      </td>
                      <td className="text-right">
                        <div className="flex flex-wrap justify-end gap-1">
                          <button
                            type="button"
                            className="btn btn-secondary !px-2 !py-1"
                            onClick={() => setSelected(event)}
                          >
                            Details
                          </button>
                          {canOperate && !event.acknowledged_at && (
                            <button
                              type="button"
                              className="btn btn-primary !px-2 !py-1"
                              disabled={ackBusy}
                              onClick={() => void acknowledge(event)}
                            >
                              <Check className="h-3.5 w-3.5" /> Acknowledge
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {visible.length === 0 && (
              <div className="px-4 py-6 text-center text-xs text-slate-500">
                No events on this page match “{search}”. The filters and page are unchanged.
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] px-4 py-2.5 text-[11px] text-slate-500">
              <span>
                Page {page} of {pageCount} · {total} event{total === 1 ? "" : "s"} total
              </span>
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  className="btn btn-secondary !px-2 !py-1"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                >
                  <ChevronLeft className="h-3.5 w-3.5" /> Previous
                </button>
                <button
                  type="button"
                  className="btn btn-secondary !px-2 !py-1"
                  disabled={offset + PAGE_SIZE >= total}
                  onClick={() => setOffset(offset + PAGE_SIZE)}
                >
                  Next <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          </>
        )}
      </Panel>

      <Modal
        open={selected !== null}
        title="Event details"
        onClose={() => setSelected(null)}
        wide
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setSelected(null)}>
              Close
            </button>
            {canOperate && selected && !selected.acknowledged_at && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={ackBusy}
                onClick={() => selected && void acknowledge(selected)}
              >
                <Check className="h-3.5 w-3.5" /> {ackBusy ? "Acknowledging…" : "Acknowledge"}
              </button>
            )}
          </>
        }
      >
        {selected && (
          <div className="space-y-4 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={statusTone(selected.severity)}>{selected.severity}</Badge>
              <Badge tone="slate">{selected.source}</Badge>
              <span className="mono text-[11px] text-slate-500">{selected.event_type}</span>
            </div>
            <div>
              <h3 className="text-base font-semibold text-white">{selected.title}</h3>
              <p className="mt-1 whitespace-pre-wrap break-words text-xs leading-relaxed text-slate-300">
                {selected.description || "No description was supplied."}
              </p>
            </div>
            <dl className="grid gap-2 text-xs sm:grid-cols-2">
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Event ID</dt>
                <dd className="mono mt-0.5 break-all text-slate-300">{selected.event_id}</dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Created</dt>
                <dd className="mt-0.5 text-slate-300">{formatDateTime(selected.created_at)}</dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Device</dt>
                <dd className="mono mt-0.5 break-all text-slate-300">{selected.device_id ?? "—"}</dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Agent</dt>
                <dd className="mono mt-0.5 break-all text-slate-300">{selected.agent_id ?? "—"}</dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Acknowledged</dt>
                <dd className="mt-0.5 text-slate-300">
                  {selected.acknowledged_at ? formatDateTime(selected.acknowledged_at) : "Not acknowledged"}
                  {selected.acknowledged_by !== null && (
                    <span className="text-slate-500"> · user #{selected.acknowledged_by}</span>
                  )}
                </dd>
              </div>
            </dl>
            <div>
              <p className="label">Structured data</p>
              <MonoBlock>{JSON.stringify(selected.data ?? {}, null, 2)}</MonoBlock>
            </div>
          </div>
        )}
      </Modal>
    </PageGrid>
  );
}
