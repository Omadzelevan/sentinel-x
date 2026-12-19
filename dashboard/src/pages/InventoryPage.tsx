import { useMemo, useState, useEffect } from "react";
import { Link } from "react-router-dom";
import { Network, RefreshCw, Router, Search, ShieldCheck, ShieldQuestion } from "lucide-react";
import { api } from "../services/api";
import { formatDateTime, humanise, relativeTime } from "../services/format";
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
} from "../components/ui";

export function InventoryPage() {
  const devices = useResource(() => api.security.networkDevices(500), [], { intervalMs: 20000 });
  const [search, setSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState("");
  const [authFilter, setAuthFilter] = useState<"all" | "authorized" | "unknown">("all");
  const now = useNow(10000);

  useLiveReload(["network.devices", "arp.update"], devices.reload, 800);

  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return (devices.data ?? []).filter((device) => {
      if (typeFilter && device.device_type !== typeFilter) return false;
      if (authFilter === "authorized" && !device.is_authorized) return false;
      if (authFilter === "unknown" && device.is_authorized) return false;
      if (!needle) return true;
      return [device.ip_address, device.mac_address, device.hostname, device.vendor, device.subnet, device.device_type]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(needle);
    });
  }, [devices.data, search, typeFilter, authFilter]);

  const types = useMemo(
    () => Array.from(new Set((devices.data ?? []).map((device) => device.device_type))).sort(),
    [devices.data],
  );

  const stats = useMemo(() => {
    const all = devices.data ?? [];
    const authorized = all.filter((device) => device.is_authorized).length;
    const vendors = new Set(all.map((device) => device.vendor).filter(Boolean));
    return { total: all.length, authorized, unknown: all.length - authorized, vendors: vendors.size };
  }, [devices.data]);

  // Threat assessment state - use mutable refs updated in effect
  const threatRef = { critical: 0, elevated: 0, total_at_risk: 0 };

  useEffect(() => {
    let cancelled = false;

    async function fetchThreatAssessments() {
      if (!devices.data?.length) {
        if (!cancelled) {
          threatRef.critical = 0;
          threatRef.elevated = 0;
          threatRef.total_at_risk = 0;
        }
        return;
      }

      try {
        let atRisk = 0;
        let critical = 0;
        let elevated = 0;

        // Assess threat for each device
        for (const device of devices.data) {
          const mac = device.mac_address?.replace(/-/g, ":");
          if (!mac) continue;

          try {
            const result: any = await api.security.threatDevice(mac);
            if (result && result.risk_score !== undefined) {
              const score = result.risk_score;
              atRisk++;
              if (score >= 80) critical++;
              else if (score >= 50) elevated++;
            }
          } catch (e) {
            // Skip device if threat check fails
          }
        }

        if (!cancelled) {
          threatRef.critical = critical;
          threatRef.elevated = elevated;
          threatRef.total_at_risk = atRisk;
        }
      } catch (e) {
        if (!cancelled) {
          threatRef.critical = 0;
          threatRef.elevated = 0;
          threatRef.total_at_risk = 0;
        }
      }
    }

    fetchThreatAssessments();

    // Refresh every minute
    const interval = setInterval(fetchThreatAssessments, 60000);
    return () => {
      cancelled = true;
      clearInterval(interval);
    };
  }, [devices.data?.length]);

  const statsWithThreat = {
    total: stats.total,
    authorized: stats.authorized,
    unknown: stats.unknown,
    vendors: stats.vendors,
    critical: threatRef.critical,
    elevated: threatRef.elevated,
    total_at_risk: threatRef.total_at_risk,
  };

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Network inventory</h2>
          <p className="mt-1 text-xs text-slate-400">
            Hosts observed by agents from ARP snapshots. Passive discovery only — the backend never sends probes to these
            addresses itself.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <DataAge lastUpdated={devices.lastUpdated} refreshing={devices.refreshing} />
          <button type="button" className="btn btn-secondary" onClick={devices.reload}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Observed hosts" value={statsWithThreat.total} hint="Unique ARP entries" icon={<Network className="h-4 w-4" />} />
        <StatCard
          label="Authorized"
          value={statsWithThreat.authorized}
          hint="Marked as known lab assets"
          tone="emerald"
          icon={<ShieldCheck className="h-4 w-4" />}
        />
        <StatCard
          label="Unclassified"
          value={statsWithThreat.unknown}
          hint="Review before treating as trusted"
          tone={statsWithThreat.unknown > 0 ? "amber" : "slate"}
          icon={<ShieldQuestion className="h-4 w-4" />}
        />
        <StatCard
          label="Vendors seen"
          value={statsWithThreat.vendors}
          hint="From local OUI data"
          tone="violet"
          icon={<Router className="h-4 w-4" />}
        />
        <StatCard
          label="At risk"
          value={statsWithThreat.total_at_risk}
          hint="Devices with security concerns"
          tone={statsWithThreat.critical > 0 ? "red" : statsWithThreat.elevated > 0 ? "amber" : "slate"}
          icon={<ShieldCheck className="h-4 w-4" />}
        />
        <StatCard
          label="Critical"
          value={statsWithThreat.critical}
          hint="High risk devices"
          tone="red"
          icon={<Badge tone="red" className="h-4 w-4" />}
        />
        <StatCard
          label="Elevated"
          value={statsWithThreat.elevated}
          hint="Medium risk devices"
          tone="amber"
          icon={<Badge tone="amber" className="h-4 w-4" />}
        />
      </div>

      <Panel bodyClassName="p-0">
        <div className="flex flex-wrap items-center gap-2 border-b border-white/[0.06] px-4 py-3">
          <div className="relative min-w-[220px] flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              className="input pl-9"
              placeholder="Search IP, MAC, hostname or vendor…"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </div>
          <select className="select max-w-[10rem]" value={typeFilter} onChange={(event) => setTypeFilter(event.target.value)}>
            <option value="">All device types</option>
            {types.map((type) => (
              <option key={type} value={type}>
                {humanise(type)}
              </option>
            ))}
          </select>
          <select
            className="select max-w-[11rem]"
            value={authFilter}
            onChange={(event) => setAuthFilter(event.target.value as "all" | "authorized" | "unknown")}
          >
            <option value="all">All authorisation</option>
            <option value="authorized">Authorized</option>
            <option value="unknown">Unclassified</option>
          </select>
          <span className="text-[11px] text-slate-500">Showing {rows.length}</span>
        </div>

        {devices.loading && !devices.data ? (
          <LoadingBlock label="Loading network inventory…" />
        ) : devices.error && !devices.data ? (
          <div className="p-4">
            <ErrorPanel error={devices.error} onRetry={devices.reload} title="Inventory unavailable" />
          </div>
        ) : !devices.data || devices.data.length === 0 ? (
          <EmptyState
            title="No hosts observed yet"
            description="Inventory fills when an agent performs an ARP snapshot. Run an ARP scan from the Scans page after the agent is connected."
            icon={<Router className="h-5 w-5" />}
            action={
              <Link to="/scans" className="btn btn-primary">
                Open scans
              </Link>
            }
          />
        ) : (
          <>
            {devices.error && (
              <div className="p-4 pb-0">
                <InlineNotice tone="amber" title="Refresh failed — showing the last successful inventory">
                  {devices.error.message}
                </InlineNotice>
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="table">
                <thead>
                  <tr>
                    <th>Address</th>
                    <th>Hostname</th>
                    <th>Vendor</th>
                    <th>Type</th>
                    <th>Subnet</th>
                    <th>Authorisation</th>
                    <th>First seen</th>
                    <th>Last seen</th>
                    <th>Threat</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((device) => {
                    const mac = device.mac_address?.replace(/-/g, ":");
                    // Determine threat status from pre-fetched data
                    const deviceThreat = devices.data!.find(d => d.mac_address?.replace(/-/g, ":") === mac);
                    const isThreat = deviceThreat && (
                      (deviceThreat as any).threat_risk_score >= 80 ||
                      (deviceThreat as any).threat_level === "critical"
                    );

                    return (
                      <tr key={device.id}>
                        <td>
                          <p className="mono text-slate-100">{device.ip_address}</p>
                          <p className="mono text-[10px] text-slate-500">{device.mac_address ?? "MAC unknown"}</p>
                        </td>
                        <td className="text-slate-300">{device.hostname ?? "—"}</td>
                        <td className="text-slate-400">{device.vendor ?? "—"}</td>
                        <td>
                          <Badge tone="slate">{humanise(device.device_type)}</Badge>
                        </td>
                        <td className="mono text-slate-400">{device.subnet ?? "—"}</td>
                        <td>
                          <Badge tone={device.is_authorized ? "emerald" : "amber"}>
                            {device.is_authorized ? "authorized" : "unclassified"}
                          </Badge>
                        </td>
                        <td className="whitespace-nowrap text-slate-400" title={formatDateTime(device.first_seen_at)}>
                          {relativeTime(device.first_seen_at, now)}
                        </td>
                        <td className="whitespace-nowrap text-slate-400" title={formatDateTime(device.last_seen_at)}>
                          {relativeTime(device.last_seen_at, now)}
                        </td>
                        <td>
                          <Badge
                            tone={isThreat ? "red" : "slate"}
                          >
                            {isThreat ? "⚠" : "—"}
                          </Badge>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {rows.length === 0 && (
              <div className="px-4 py-6 text-center text-xs text-slate-500">No hosts match the current filters.</div>
            )}
            <div className="border-t border-white/[0.06] px-4 py-2.5 text-[11px] leading-relaxed text-slate-500">
              Authorisation is an operator classification, not a trust signal from the device. Use{" "}
              <Link to="/scans" className="link">
                lab-scoped scans
              </Link>{" "}
              to investigate an unclassified host.
            </div>
          </>
        )}
      </Panel>
    </PageGrid>
  );
}