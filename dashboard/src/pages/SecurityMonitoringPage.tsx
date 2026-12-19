import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  CheckCircle2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Siren,
} from "lucide-react";
import { api, errorText } from "../services/api";
import { formatDateTime, relativeTime } from "../services/format";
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
  PageGrid,
  Panel,
  StatCard,
} from "../components/ui";
import type {
  DefenseRecommendation,
  DeviceThreatAssessment,
  ThreatIncidentDetail,
  ThreatIncidentSummary,
} from "../types/api";

function severityTone(severity: string): "rose" | "amber" | "sky" | "slate" | "emerald" {
  const value = severity.toLowerCase();
  if (value === "critical" || value === "high") return "rose";
  if (value === "medium" || value === "suspicious") return "amber";
  if (value === "low" || value === "elevated") return "sky";
  if (value === "info") return "emerald";
  return "slate";
}

export function SecurityMonitoringPage() {
  const { canOperate } = useAuth();
  const now = useNow(5000);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ThreatIncidentDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [mac, setMac] = useState("");
  const [assessing, setAssessing] = useState(false);
  const [assessmentError, setAssessmentError] = useState<string | null>(null);
  const [assessment, setAssessment] = useState<{
    mac: string;
    result: DeviceThreatAssessment;
    recommendations: DefenseRecommendation[];
  } | null>(null);

  const threat = useResource(
    async () => {
      const [summary, incidents] = await Promise.all([
        api.security.threatSummary(),
        api.security.activeIncidents(),
      ]);
      return { summary, incidents };
    },
    [],
    { intervalMs: 15000 },
  );
  useLiveReload(["security.event", "device.telemetry"], threat.reload, 800);

  const openIncident = async (incidentId: string) => {
    setSelectedId(incidentId);
    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    try {
      setDetail(await api.security.incidentDetail(incidentId));
    } catch (caught) {
      setDetailError(errorText(caught));
    } finally {
      setDetailLoading(false);
    }
  };

  const resolveIncident = async (incidentId: string) => {
    setBusyId(incidentId);
    setActionError(null);
    try {
      await api.security.resolveIncident(incidentId);
      setSelectedId(null);
      setDetail(null);
      threat.reload();
    } catch (caught) {
      setActionError(errorText(caught));
    } finally {
      setBusyId(null);
    }
  };

  const runAssessment = async (event: FormEvent) => {
    event.preventDefault();
    const target = mac.trim();
    if (!target) return;
    setAssessing(true);
    setAssessmentError(null);
    try {
      const [result, recommendations] = await Promise.all([
        api.security.threatDevice(target),
        api.security.threatRecommendations(target),
      ]);
      setAssessment({ mac: target, result, recommendations });
    } catch (caught) {
      setAssessment(null);
      setAssessmentError(errorText(caught));
    } finally {
      setAssessing(false);
    }
  };

  if (threat.loading && !threat.data) return <LoadingBlock label="Loading threat posture…" />;
  if (threat.error && !threat.data) {
    return <ErrorPanel error={threat.error} onRetry={threat.reload} title="Threat data unavailable" />;
  }
  if (!threat.data) return null;

  const { summary, incidents } = threat.data;
  const selectedSummary = incidents.find((item) => item.incident_id === selectedId) ?? null;

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Threat detection &amp; defense center</h2>
          <p className="mt-1 text-xs text-slate-400">
            Incidents and recommendations are derived from persisted security events and passive ESP32 observations.
            Nothing is simulated; an empty queue means no qualifying events have been recorded.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <DataAge lastUpdated={threat.lastUpdated} refreshing={threat.refreshing} />
          <button type="button" className="btn btn-secondary" onClick={threat.reload} disabled={threat.refreshing}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      {threat.error && (
        <InlineNotice tone="amber" title="Refresh failed">
          {threat.error.message}. Showing the last successful snapshot.
        </InlineNotice>
      )}
      {actionError && (
        <InlineNotice tone="rose" title="Action failed">
          {actionError}
        </InlineNotice>
      )}

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-5">
        <StatCard
          label="Active incidents"
          value={summary.active_incidents}
          hint="Open correlated incidents"
          icon={<Siren className="h-4 w-4" />}
          tone={summary.active_incidents > 0 ? "amber" : "emerald"}
        />
        <StatCard
          label="Critical incidents"
          value={summary.critical_incidents}
          hint="Risk score ≥ 80"
          icon={<ShieldAlert className="h-4 w-4" />}
          tone={summary.critical_incidents > 0 ? "rose" : "emerald"}
        />
        <StatCard
          label="Devices at risk"
          value={summary.devices_at_risk}
          hint="Referenced by active incidents"
          icon={<AlertTriangle className="h-4 w-4" />}
          tone={summary.devices_at_risk > 0 ? "amber" : "slate"}
        />
        <StatCard
          label="Events / 24 h"
          value={summary.recent_events_24h}
          hint="Persisted security events"
          icon={<ShieldCheck className="h-4 w-4" />}
          tone="sky"
        />
        <StatCard
          label="Total risk score"
          value={summary.total_risk_score}
          hint="Sum across active incidents"
          icon={<CheckCircle2 className="h-4 w-4" />}
          tone={summary.total_risk_score > 0 ? "amber" : "emerald"}
        />
      </div>

      <div className="grid gap-5 xl:grid-cols-3">
        <Panel
          className="xl:col-span-2"
          title="Active incidents"
          subtitle="Automatic correlation of high-severity events and passive Wi-Fi/BLE indicators"
          actions={<span className="text-[11px] text-slate-500">Updated {relativeTime(summary.timestamp, now)}</span>}
          bodyClassName="p-0"
        >
          {incidents.length === 0 ? (
            <div className="p-4">
              <EmptyState
                title="No active incidents"
                description="No high-severity event or wireless risk indicator currently has an open incident. New events appear here automatically."
                icon={<ShieldCheck className="h-5 w-5" />}
                action={
                  <Link to="/events" className="btn btn-secondary">
                    Review security events
                  </Link>
                }
              />
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="table">
                <thead>
                  <tr>
                    <th>Incident</th>
                    <th>Severity</th>
                    <th>Risk</th>
                    <th>Events</th>
                    <th>Detected</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {incidents.map((incident: ThreatIncidentSummary) => (
                    <tr key={incident.incident_id}>
                      <td>
                        <p className="font-medium text-slate-100">{incident.title}</p>
                        <p className="mono mt-0.5 text-slate-500">{incident.incident_id}</p>
                      </td>
                      <td>
                        <Badge tone={severityTone(incident.severity)}>{incident.severity}</Badge>
                      </td>
                      <td className="font-semibold text-slate-200">{incident.risk_score}</td>
                      <td className="text-slate-300">{incident.event_count}</td>
                      <td className="whitespace-nowrap text-slate-300">
                        <p>{relativeTime(incident.detected_at, now)}</p>
                        <p className="text-[10px] text-slate-500">{formatDateTime(incident.detected_at)}</p>
                      </td>
                      <td className="text-right">
                        <button
                          type="button"
                          className="btn btn-secondary !py-1"
                          onClick={() => void openIncident(incident.incident_id)}
                        >
                          Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Panel>

        <Panel
          title="Defense recommendations"
          subtitle="Actions attached to the selected or highest-risk incident"
        >
          {detail ? (
            <div className="space-y-3">
              <div>
                <p className="text-sm font-semibold text-white">{detail.title}</p>
                <div className="mt-1 flex flex-wrap items-center gap-2">
                  <Badge tone={severityTone(detail.severity)}>{detail.severity}</Badge>
                  <Badge tone="slate">risk {detail.risk_score}</Badge>
                  <Badge tone={detail.assigned_to ? "cyan" : "slate"}>
                    {detail.assigned_to ? `assigned: ${detail.assigned_to}` : "unassigned"}
                  </Badge>
                </div>
                {detail.correlation_key && (
                  <p className="mono mt-2 break-all text-[11px] text-slate-500">{detail.correlation_key}</p>
                )}
              </div>
              {detail.defense_actions.length === 0 ? (
                <p className="text-xs text-slate-400">No defense actions were generated for this incident.</p>
              ) : (
                <ul className="space-y-2">
                  {detail.defense_actions.map((action, index) => (
                    <li key={`${action.action}-${index}`} className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5">
                      <div className="flex items-start justify-between gap-2">
                        <p className="text-xs text-slate-200">{action.action}</p>
                        {action.priority && (
                          <Badge tone={severityTone(action.priority)}>{action.priority}</Badge>
                        )}
                      </div>
                      {(action.category || action.estimated_effort) && (
                        <p className="mt-1 text-[10px] uppercase tracking-wide text-slate-500">
                          {[action.category, action.estimated_effort ? `effort: ${action.estimated_effort}` : null]
                            .filter(Boolean)
                            .join(" · ")}
                        </p>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {canOperate && (
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busyId === detail.incident_id}
                  onClick={() => void resolveIncident(detail.incident_id)}
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  {busyId === detail.incident_id ? "Resolving…" : "Mark incident resolved"}
                </button>
              )}
            </div>
          ) : selectedId && detailLoading ? (
            <LoadingBlock label="Loading incident…" />
          ) : selectedId && detailError ? (
            <InlineNotice tone="rose" title="Could not load incident">
              {detailError}
            </InlineNotice>
          ) : incidents.length > 0 ? (
            <div className="space-y-2">
              {incidents.slice(0, 5).map((incident) => (
                <button
                  key={incident.incident_id}
                  type="button"
                  className="flex w-full items-center justify-between gap-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 text-left text-xs hover:bg-white/[0.05]"
                  onClick={() => void openIncident(incident.incident_id)}
                >
                  <span className="truncate text-slate-200">{incident.title}</span>
                  <Badge tone={severityTone(incident.severity)}>{incident.severity}</Badge>
                </button>
              ))}
              <p className="text-[11px] text-slate-500">
                Select an incident to see its recommended defensive actions.
              </p>
            </div>
          ) : (
            <p className="text-xs text-slate-400">
              Recommendations appear when an incident is opened. Passive monitoring continues in the background.
            </p>
          )}
        </Panel>
      </div>

      <Panel
        title="Device threat assessment"
        subtitle="Compute risk for a MAC address from persisted events and list concrete defense recommendations"
      >
        <form className="flex flex-wrap items-end gap-2" onSubmit={runAssessment}>
          <div className="min-w-[240px] flex-1">
            <label className="label" htmlFor="threat-mac">
              MAC address
            </label>
            <input
              id="threat-mac"
              className="input mono"
              placeholder="aa:bb:cc:dd:ee:ff"
              value={mac}
              onChange={(event) => setMac(event.target.value)}
              autoComplete="off"
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={assessing || !mac.trim()}>
            <Search className="h-3.5 w-3.5" /> {assessing ? "Assessing…" : "Assess device"}
          </button>
        </form>

        {assessmentError && (
          <div className="mt-3">
            <InlineNotice tone="rose" title="Assessment failed">
              {assessmentError}
            </InlineNotice>
          </div>
        )}

        {assessment && (
          <div className="mt-4 grid gap-4 lg:grid-cols-2">
            <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="mono text-xs text-slate-300">{assessment.mac}</p>
                <div className="flex items-center gap-2">
                  <Badge tone={severityTone(assessment.result.level)}>{assessment.result.level}</Badge>
                  <Badge tone="slate">risk {assessment.result.risk_score}/100</Badge>
                </div>
              </div>
              <p className="mt-2 text-[11px] text-slate-400">
                Confidence {Math.round((assessment.result.confidence ?? 0) * 100)}%
                {assessment.result.factors.length > 0
                  ? ` · factors: ${assessment.result.factors.join(", ")}`
                  : " · no contributing event types recorded"}
              </p>
              {assessment.result.recommended_actions.length > 0 && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {assessment.result.recommended_actions.map((action) => (
                    <Badge key={action} tone="cyan">
                      {action}
                    </Badge>
                  ))}
                </div>
              )}
            </div>
            <div>
              <p className="label">Recommended defensive actions</p>
              {assessment.recommendations.length === 0 ? (
                <p className="text-xs text-slate-400">No recommendations were returned for this device.</p>
              ) : (
                <ul className="space-y-1.5">
                  {assessment.recommendations.map((rec, index) => (
                    <li
                      key={`${rec.action}-${index}`}
                      className="flex items-start justify-between gap-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2"
                    >
                      <div>
                        <p className="text-xs text-slate-200">{rec.action}</p>
                        <p className="mt-0.5 text-[10px] uppercase tracking-wide text-slate-500">
                          {rec.category}
                          {rec.event_type ? ` · ${rec.event_type}` : ""}
                        </p>
                      </div>
                      <Badge tone={severityTone(rec.priority)}>{rec.priority}</Badge>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </Panel>

      <Modal
        open={selectedId !== null}
        title="Incident details"
        onClose={() => {
          setSelectedId(null);
          setDetail(null);
        }}
        wide
        footer={
          <>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                setSelectedId(null);
                setDetail(null);
              }}
            >
              Close
            </button>
            {canOperate && selectedId && (
              <button
                type="button"
                className="btn btn-primary"
                disabled={busyId === selectedId}
                onClick={() => void resolveIncident(selectedId)}
              >
                <CheckCircle2 className="h-3.5 w-3.5" />{" "}
                {busyId === selectedId ? "Resolving…" : "Resolve incident"}
              </button>
            )}
          </>
        }
      >
        {detailLoading ? (
          <LoadingBlock label="Loading incident…" />
        ) : detailError ? (
          <InlineNotice tone="rose" title="Could not load incident">
            {detailError}
          </InlineNotice>
        ) : detail ? (
          <div className="space-y-4">
            <div>
              <p className="text-base font-semibold text-white">{detail.title}</p>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <Badge tone={severityTone(detail.severity)}>{detail.severity}</Badge>
                <Badge tone="slate">risk {detail.risk_score}</Badge>
                <Badge tone="slate">{detail.event_count} event(s)</Badge>
                <Badge tone={detail.assigned_to ? "cyan" : "slate"}>
                  {detail.assigned_to ?? "unassigned"}
                </Badge>
              </div>
              <p className="mt-2 text-[11px] text-slate-500">
                Detected {formatDateTime(detail.detected_at)}
                {detail.correlation_key ? ` · correlation ${detail.correlation_key}` : ""}
              </p>
            </div>
            <div>
              <p className="label">Defense actions</p>
              {detail.defense_actions.length === 0 ? (
                <p className="text-xs text-slate-400">No defense actions attached.</p>
              ) : (
                <ul className="space-y-2">
                  {detail.defense_actions.map((action, index) => (
                    <li key={`${action.action}-${index}`} className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
                      <div className="flex items-start justify-between gap-2">
                        <p className="text-xs text-slate-200">{action.action}</p>
                        {action.priority && <Badge tone={severityTone(action.priority)}>{action.priority}</Badge>}
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            {selectedSummary && (
              <p className="text-[11px] text-slate-500">
                Incident {selectedSummary.incident_id} · detected {relativeTime(selectedSummary.detected_at, now)}
              </p>
            )}
          </div>
        ) : null}
      </Modal>
    </PageGrid>
  );
}
