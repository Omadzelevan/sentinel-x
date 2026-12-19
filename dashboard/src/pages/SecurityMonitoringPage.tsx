import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../services/api";
import { DataAge, EmptyState, InlineNotice, Panel, PageGrid } from "../components/ui";
import { formatDateTime } from "../services/format";

export function SecurityMonitoringPage() {
  const [threatData, setThreatData] = useState<any>(undefined);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Fetch threat summary
  useEffect(() => {
    async function fetchThreatSummary() {
      try {
        const result = await api.security.threatSummary();
        setThreatData(result);
        setLoading(false);
      } catch (e: any) {
        setError(e.message || "Failed to fetch threat summary");
        setLoading(false);
      }
    }

    fetchThreatSummary();

    // Refresh every 30 seconds
    const interval = setInterval(fetchThreatSummary, 30000);
    return () => clearInterval(interval);
  }, []);

  if (loading) {
    return (
      <div className="min-h-[400px] flex items-center justify-center">
        <DataAge lastUpdated={0} refreshing={true} />
      </div>
    );
  }

  if (error) {
    return (
      <div className="min-h-[400px] flex flex-col items-center justify-center">
        <InlineNotice tone="amber" title="Error loading threat data">
          {error}
        </InlineNotice>
        <button
          onClick={() => {
            async function retry() {
              const result = await api.security.threatSummary();
              setThreatData(result);
              setError(null);
              setLoading(false);
            }
            retry();
          }}
        >
          Retry
        </button>
      </div>
    );
  }

  if (!threatData) {
    return (
      <EmptyState
        title="No threat data available"
        description="Threat monitoring data will appear once agents are connected."
      />
    );
  }

  const {
    active_incidents,
    critical_incidents,
    total_risk_score,
    devices_at_risk,
    timestamp,
  } = threatData;

  // Determine critical count
  const criticalCount = critical_incidents || 0;

  return (
    <PageGrid>
      <div className="flex flex-col sm:flex-row gap-4">
        <Panel title="Active Security Incidents" className="flex-1">
          <div className="grid grid-cols-2 gap-2 text-center">
            <div>
              <div className="text-3xl font-bold text-red-500">{active_incidents}</div>
              <div className="text-sm text-slate-400">Active Incidents</div>
            </div>
            <div>
              <div className="text-3xl font-bold text-orange-500">{criticalCount}</div>
              <div className="text-sm text-slate-400">Critical</div>
            </div>
          </div>

          <Panel title="Risk Summary" className="mt-4">
            <div className="grid grid-cols-3 gap-2">
              <div>
                <div className="text-2xl font-bold text-green-500">{devices_at_risk || 0}</div>
                <div className="text-xs text-slate-400">Devices at Risk</div>
              </div>
              <div>
                <div className="text-2xl font-bold text-blue-500">{total_risk_score || 0}</div>
                <div className="text-xs text-slate-400">Total Risk Score</div>
              </div>
              <div>
                <div className="text-2xl font-bold text-purple-500">
                  {timestamp ? formatDateTime(timestamp) : "—"}
                </div>
                <div className="text-xs text-slate-400">Last Update</div>
              </div>
            </div>
          </Panel>
        </Panel>

        <Panel title="Threat Overview" className="flex-1">
          <div className="h-64 relative">
            {/* Simple bar chart representation */}
            <div className="absolute inset-0 overflow-hidden">
              {active_incidents > 0 && (
                <div className="h-full bg-red-500/20" aria-valuenow={active_incidents} aria-label="Active incidents" role="progressbar">
                  <div className="h-full bg-red-500" style={{ width: Math.min((active_incidents / 10) * 100, 100) + "%" }} />
                </div>
              )}
            </div>

            <div className="absolute bottom-2 left-2 right-2 flex justify-between text-xs text-slate-300">
              <span>Active: {active_incidents}</span>
              <span>Critical: {criticalCount}</span>
            </div>
          </div>

          <div className="mt-4 text-sm text-slate-400">
            {active_incidents === 0 ? "No active security incidents" : "Active threats detected - review incident details"}
          </div>
        </Panel>
      </div>

      {/* Devices at Risk Section */}
      {devices_at_risk && devices_at_risk > 0 && (
        <Panel title="Devices at Risk" className="mt-4">
          <div className="h-64">
            {/* Placeholder for device risk list */}
            <div className="h-full flex items-center justify-center text-slate-400">
              Device risk details will appear here
            </div>
          </div>

          <div className="mt-2 text-right">
            <Link to="/inventory" className="text-blue-500 hover underline">
              View device inventory for risk assessment
            </Link>
          </div>
        </Panel>
      )}

      {/* Recommendations Section */}
      {!devices_at_risk || devices_at_risk === 0 && (
        <Panel title="Security Recommendations" className="mt-4">
          <div className="h-40">
            <div className="h-full flex items-center justify-center text-slate-400">
              No specific recommendations at this time
            </div>
          </div>
          <div className="mt-2 text-sm text-slate-400">
            Run a threat assessment on specific devices for recommendations
          </div>
        </Panel>
      )}
    </PageGrid>
  );
}