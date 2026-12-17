import { useEffect, useMemo, useState } from "react";
import { ChevronLeft, ChevronRight, RefreshCw, ScrollText, Search, ShieldAlert } from "lucide-react";
import { api } from "../services/api";
import { formatDateTime, relativeTime } from "../services/format";
import { useNow, useResource } from "../hooks/useResource";
import { useLiveReload } from "../hooks/useLiveReload";
import { useAuth } from "../auth/AuthContext";
import {
  Badge,
  DataAge,
  EmptyState,
  ErrorPanel,
  LoadingBlock,
  Modal,
  MonoBlock,
  PageGrid,
  Panel,
  statusTone,
} from "../components/ui";
import type { AuditLog } from "../types/api";

const PAGE_SIZE = 50;

export function AuditPage() {
  const { isAdmin } = useAuth();
  const [action, setAction] = useState("");
  const [actorId, setActorId] = useState("");
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<AuditLog | null>(null);
  const [search, setSearch] = useState("");
  const now = useNow(10000);

  const parsedActor = useMemo(() => {
    const trimmed = actorId.trim();
    if (!trimmed) return null;
    const value = Number(trimmed);
    return Number.isInteger(value) && value > 0 ? value : Number.NaN;
  }, [actorId]);

  const actorValid = parsedActor === null || Number.isInteger(parsedActor);

  const resource = useResource(
    () =>
      api.admin.audit({
        action: action.trim() || undefined,
        actor_id: parsedActor !== null && Number.isInteger(parsedActor) ? parsedActor : undefined,
        limit: PAGE_SIZE,
        offset,
      }),
    [action, parsedActor, offset],
    { enabled: isAdmin && actorValid },
  );

  useLiveReload(["security.event"], resource.reload, 1500);

  useEffect(() => {
    setOffset(0);
  }, [action, parsedActor]);

  const items = resource.data?.items ?? [];
  const knownActions = useMemo(() => Array.from(new Set(items.map((row) => row.action))).sort(), [items]);

  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return items;
    return items.filter((row) =>
      [row.action, row.actor_label, row.resource_type, row.resource_id, row.ip_address, row.outcome]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(needle),
    );
  }, [items, search]);

  if (!isAdmin) {
    return (
      <Panel title="Audit log">
        <div className="flex flex-col items-center justify-center gap-2 py-10 text-center">
          <ShieldAlert className="h-6 w-6 text-amber-300" />
          <p className="text-sm font-semibold text-slate-100">Administrator access required</p>
          <p className="max-w-md text-xs text-slate-400">
            The audit log contains authentication, device management and privileged operation records. It is restricted
            to the admin role.
          </p>
        </div>
      </Panel>
    );
  }

  const total = resource.data?.total ?? 0;
  const page = Math.floor(offset / PAGE_SIZE) + 1;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Audit log</h2>
          <p className="mt-1 text-xs text-slate-400">
            Append-only record of authentication, device lifecycle, remote session operations, scans and settings
            changes.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <DataAge lastUpdated={resource.lastUpdated} refreshing={resource.refreshing} />
          <button type="button" className="btn btn-secondary" onClick={resource.reload}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      <Panel bodyClassName="p-0">
        <div className="flex flex-wrap items-end gap-2 border-b border-white/[0.06] px-4 py-3">
          <div className="relative min-w-[200px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              className="input pl-9"
              placeholder="Filter this page by actor, resource, IP…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>
          <input
            className="select max-w-[15rem] font-mono"
            placeholder="action (exact, e.g. auth.login)"
            list="audit-actions"
            value={action}
            onChange={(event) => setAction(event.target.value)}
          />
          <datalist id="audit-actions">
            {knownActions.map((value) => (
              <option key={value} value={value} />
            ))}
          </datalist>
          <input
            className="select max-w-[8rem]"
            placeholder="actor ID"
            inputMode="numeric"
            value={actorId}
            onChange={(event) => setActorId(event.target.value.replace(/[^0-9]/g, ""))}
          />
        </div>

        {!actorValid ? (
          <div className="p-4 text-xs text-amber-200">Actor ID must be a positive integer.</div>
        ) : resource.loading && !resource.data ? (
          <LoadingBlock label="Loading audit log…" />
        ) : resource.error && !resource.data ? (
          <div className="p-4">
            <ErrorPanel error={resource.error} onRetry={resource.reload} title="Audit log unavailable" />
          </div>
        ) : items.length === 0 ? (
          <EmptyState
            title="No audit entries match"
            description="Audit entries are written whenever users authenticate or perform privileged operations."
            icon={<ScrollText className="h-5 w-5" />}
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="table">
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>Outcome</th>
                    <th>IP</th>
                    <th className="text-right">Details</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((row) => (
                    <tr key={row.id}>
                      <td className="whitespace-nowrap text-slate-400" title={formatDateTime(row.created_at)}>
                        {relativeTime(row.created_at, now)}
                        <p className="text-[10px] text-slate-600">{formatDateTime(row.created_at)}</p>
                      </td>
                      <td className="text-slate-300">
                        {row.actor_label ?? (row.actor_id !== null ? `user #${row.actor_id}` : "system")}
                        {row.actor_label && row.actor_id !== null && (
                          <p className="text-[10px] text-slate-600">user #{row.actor_id}</p>
                        )}
                      </td>
                      <td className="mono text-cyan-200">{row.action}</td>
                      <td className="max-w-[16rem]">
                        <p className="text-slate-300">{row.resource_type ?? "—"}</p>
                        {row.resource_id && (
                          <p className="mono truncate text-[10px] text-slate-500" title={row.resource_id}>
                            {row.resource_id}
                          </p>
                        )}
                      </td>
                      <td>
                        <Badge tone={statusTone(row.outcome)}>{row.outcome}</Badge>
                      </td>
                      <td className="mono text-slate-400">{row.ip_address ?? "—"}</td>
                      <td className="text-right">
                        <button
                          type="button"
                          className="btn btn-secondary !px-2 !py-1"
                          onClick={() => setSelected(row)}
                        >
                          Inspect
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {visible.length === 0 && (
              <div className="px-4 py-6 text-center text-xs text-slate-500">No entries on this page match “{search}”.</div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] px-4 py-2.5 text-[11px] text-slate-500">
              <span>
                Page {page} of {pageCount} · {total} entr{total === 1 ? "y" : "ies"} total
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

      <Modal open={selected !== null} title="Audit entry" onClose={() => setSelected(null)} wide>
        {selected && (
          <div className="space-y-4 text-xs">
            <dl className="grid gap-2 sm:grid-cols-2">
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Entry ID</dt>
                <dd className="mono mt-0.5 text-slate-200">#{selected.id}</dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Timestamp</dt>
                <dd className="mt-0.5 text-slate-200">{formatDateTime(selected.created_at)}</dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Actor</dt>
                <dd className="mt-0.5 text-slate-200">
                  {selected.actor_label ?? "system"}
                  {selected.actor_id !== null ? ` · user #${selected.actor_id}` : ""}
                </dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Action</dt>
                <dd className="mono mt-0.5 text-cyan-200">{selected.action}</dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Resource</dt>
                <dd className="mt-0.5 break-all text-slate-200">
                  {selected.resource_type ?? "—"}
                  {selected.resource_id ? ` · ${selected.resource_id}` : ""}
                </dd>
              </div>
              <div className="rounded-lg bg-white/[0.03] p-2">
                <dt className="text-[10px] uppercase tracking-wider text-slate-500">Outcome / IP</dt>
                <dd className="mt-0.5 text-slate-200">
                  <Badge tone={statusTone(selected.outcome)}>{selected.outcome}</Badge>{" "}
                  <span className="mono">{selected.ip_address ?? "—"}</span>
                </dd>
              </div>
            </dl>
            <div>
              <p className="label">Details</p>
              <MonoBlock>{JSON.stringify(selected.details ?? {}, null, 2)}</MonoBlock>
            </div>
          </div>
        )}
      </Modal>
    </PageGrid>
  );
}
