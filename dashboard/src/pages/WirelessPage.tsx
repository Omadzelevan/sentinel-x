import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import {
  BatteryCharging,
  Bluetooth,
  Cpu,
  Radio,
  RefreshCw,
  Signal,
  Wifi,
  WifiOff,
} from "lucide-react";
import { formatPercent, formatTime, formatUptime, relativeTime } from "../services/format";
import { useDevices } from "../hooks/useAgents";
import { useNow } from "../hooks/useResource";
import { useDashboardEvent } from "../ws/DashboardSocket";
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
  statusTone,
} from "../components/ui";
import type { BleObservation, Device, DeviceTelemetry, WifiObservation } from "../types/api";

interface LiveTelemetry {
  device_id: string;
  name: string;
  wifi: WifiObservation[];
  ble: BleObservation[];
  status: DeviceTelemetry["status"];
  receivedAt: number;
}

function signalTone(rssi: number | null): "emerald" | "amber" | "rose" | "slate" {
  if (rssi === null) return "slate";
  if (rssi >= -60) return "emerald";
  if (rssi >= -75) return "amber";
  return "rose";
}

function rssiLabel(rssi: number | null): string {
  if (rssi === null) return "—";
  return `${rssi} dBm`;
}

function isHandheld(device: Device): boolean {
  return device.kind === "esp32" || device.kind === "virtual";
}

export function WirelessPage() {
  const { devices, loading, error, lastUpdated, refreshing, reload } = useDevices();
  const now = useNow(2000);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [live, setLive] = useState<Record<string, LiveTelemetry>>({});

  const handhelds = useMemo(() => devices.filter(isHandheld), [devices]);
  const onlineHandhelds = useMemo(() => handhelds.filter((device) => device.status === "online"), [handhelds]);

  useEffect(() => {
    if (selectedId && handhelds.some((device) => device.device_id === selectedId)) return;
    const preferred = onlineHandhelds[0] ?? handhelds[0];
    setSelectedId(preferred?.device_id ?? null);
  }, [handhelds, onlineHandhelds, selectedId]);

  useDashboardEvent(["device.telemetry"], (message) => {
    const data = message.data as DeviceTelemetry | null;
    if (!data || typeof data.device_id !== "string") return;
    const next: LiveTelemetry = {
      device_id: data.device_id,
      name: typeof data.name === "string" ? data.name : data.device_id,
      wifi: Array.isArray(data.wifi) ? data.wifi : [],
      ble: Array.isArray(data.ble) ? data.ble : [],
      status: data.status,
      receivedAt: Date.now(),
    };
    setLive((current) => {
      const updated = { ...current, [data.device_id]: next };
      const keys = Object.keys(updated);
      if (keys.length > 32) {
        const oldest = keys
          .filter((key) => key !== data.device_id)
          .sort((a, b) => updated[a].receivedAt - updated[b].receivedAt)[0];
        if (oldest) delete updated[oldest];
      }
      return updated;
    });
  });

  const selectedDevice = handhelds.find((device) => device.device_id === selectedId) ?? null;
  const telemetry = selectedId ? live[selectedId] ?? null : null;
  const staleAfterMs = 30_000;
  const isStale = telemetry !== null && now - telemetry.receivedAt > staleAfterMs;

  const wifi = useMemo(
    () => [...(telemetry?.wifi ?? [])].sort((a, b) => (b.rssi ?? -999) - (a.rssi ?? -999)),
    [telemetry],
  );
  const ble = useMemo(
    () => [...(telemetry?.ble ?? [])].sort((a, b) => (b.rssi ?? -999) - (a.rssi ?? -999)),
    [telemetry],
  );

  const totals = useMemo(() => {
    const entries = Object.values(live);
    return {
      devicesReporting: entries.length,
      wifiObservations: entries.reduce((sum, item) => sum + item.wifi.length, 0),
      bleObservations: entries.reduce((sum, item) => sum + item.ble.length, 0),
    };
  }, [live]);

  const offlineSelected = selectedDevice !== null && selectedDevice.status !== "online";

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Wi-Fi &amp; BLE observations</h2>
          <p className="mt-1 text-xs text-slate-400">
            Passive scan results pushed by ESP32-S3 handhelds and virtual devices. Raw observations are streamed live
            and are never stored by the backend; counts and battery status are kept on the device record.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <DataAge lastUpdated={lastUpdated} refreshing={refreshing} />
          <button type="button" className="btn btn-secondary" onClick={reload}>
            <RefreshCw className="h-3.5 w-3.5" /> Refresh devices
          </button>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          label="Handhelds registered"
          value={handhelds.length}
          hint={`${onlineHandhelds.length} online now`}
          icon={<Cpu className="h-4 w-4" />}
          tone="violet"
        />
        <StatCard
          label="Devices reporting live"
          value={totals.devicesReporting}
          hint="Since this page was opened"
          icon={<Radio className="h-4 w-4" />}
          tone="cyan"
        />
        <StatCard
          label="Wi-Fi observations"
          value={totals.wifiObservations}
          hint="Latest telemetry per device"
          icon={<Wifi className="h-4 w-4" />}
          tone="sky"
        />
        <StatCard
          label="BLE observations"
          value={totals.bleObservations}
          hint="Latest telemetry per device"
          icon={<Bluetooth className="h-4 w-4" />}
          tone="emerald"
        />
      </div>

      <Panel
        title="Handheld selection"
        subtitle="Choose a registered ESP32 or virtual device"
        actions={
          handhelds.length === 0 ? (
            <Link to="/devices" className="btn btn-ghost">
              Register a handheld
            </Link>
          ) : undefined
        }
      >
        {loading && handhelds.length === 0 ? (
          <LoadingBlock label="Loading devices…" />
        ) : error && handhelds.length === 0 ? (
          <ErrorPanel error={error} onRetry={reload} title="Device list unavailable" />
        ) : handhelds.length === 0 ? (
          <div className="text-xs text-slate-400">
            No handheld devices are registered. An administrator can register an <span className="mono">esp32</span> or{" "}
            <span className="mono">virtual</span> device on the Devices page; telemetry appears here once it connects to{" "}
            <span className="mono">/ws/device</span>.
          </div>
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            {handhelds.map((device) => {
              const active = device.device_id === selectedId;
              const cached = live[device.device_id];
              return (
                <button
                  key={device.device_id}
                  type="button"
                  onClick={() => setSelectedId(device.device_id)}
                  className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-left text-xs transition ${
                    active
                      ? "border-cyan-400/40 bg-cyan-500/10 text-cyan-100"
                      : "border-white/[0.07] bg-white/[0.02] text-slate-300 hover:bg-white/[0.05]"
                  }`}
                >
                  <span
                    className={`h-2 w-2 rounded-full ${
                      device.status === "online" ? "bg-emerald-400" : "bg-slate-600"
                    }`}
                  />
                  <span className="font-medium">{device.name}</span>
                  <span className="text-[10px] text-slate-500">{device.kind}</span>
                  {cached && (
                    <span className="text-[10px] text-cyan-300/80">
                      {cached.wifi.length}w · {cached.ble.length}b
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        )}
      </Panel>

      {offlineSelected && selectedDevice ? (
        <DisconnectedPanel
          title={`${selectedDevice.name} is offline`}
          description="This handheld is not connected to /ws/device, so no live Wi-Fi or BLE observations are available. Cached counts on the device record are not a substitute for live scan data and are not displayed here."
        />
      ) : selectedDevice && !telemetry ? (
        <Panel
          title={selectedDevice.name}
          subtitle={`Connected and waiting for a telemetry frame · last seen ${relativeTime(selectedDevice.last_seen_at, now)}`}
        >
          <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-white/10 bg-black/25 py-12 text-center">
            <Radio className="h-6 w-6 animate-pulse text-cyan-400" />
            <p className="text-sm text-slate-200">Waiting for live telemetry…</p>
            <p className="max-w-lg text-xs leading-relaxed text-slate-400">
              The device is connected, but has not pushed a telemetry frame since this page was opened. Observations are
              not persisted by the backend, so historical scans cannot be replayed here.
            </p>
          </div>
        </Panel>
      ) : telemetry && selectedDevice ? (
        <>
          {isStale && (
            <InlineNotice tone="amber" title="Live telemetry is stale">
              The newest frame from {selectedDevice.name} arrived{" "}
              {relativeTime(new Date(telemetry.receivedAt).toISOString(), now)}. The tables below show that last
              received frame, not current readings.
            </InlineNotice>
          )}
          <div className="grid gap-5 xl:grid-cols-3">
            <Panel
              title="Device status"
              subtitle={`Telemetry frame received ${formatTime(new Date(telemetry.receivedAt).toISOString())}`}
            >
              <dl className="space-y-2.5 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <dt className="text-slate-500">Battery</dt>
                  <dd className="flex items-center gap-1.5 text-slate-100">
                    <BatteryCharging className="h-3.5 w-3.5 text-emerald-300" />
                    {telemetry.status?.battery_percent !== undefined
                      ? formatPercent(telemetry.status.battery_percent, 0)
                      : "—"}
                    {telemetry.status?.charging && <Badge tone="emerald">charging</Badge>}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Battery voltage</dt>
                  <dd className="text-slate-200">
                    {telemetry.status?.battery_mv !== undefined ? `${telemetry.status.battery_mv} mV` : "—"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Link RSSI</dt>
                  <dd className="text-slate-200">{rssiLabel(telemetry.status?.rssi ?? null)}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Connected SSID</dt>
                  <dd className="max-w-[12rem] truncate text-slate-200">{telemetry.status?.connected_ssid ?? "—"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">IP address</dt>
                  <dd className="mono text-slate-200">{telemetry.status?.ip ?? selectedDevice.ip_address ?? "—"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Free heap</dt>
                  <dd className="text-slate-200">
                    {telemetry.status?.free_heap !== undefined
                      ? `${Math.round(telemetry.status.free_heap / 1024)} KiB`
                      : "—"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Uptime</dt>
                  <dd className="text-slate-200">{formatUptime(telemetry.status?.uptime_s)}</dd>
                </div>
                <div className="flex justify-between gap-2 border-t border-white/[0.06] pt-2">
                  <dt className="text-slate-500">Firmware</dt>
                  <dd className="text-slate-200">{selectedDevice.firmware_version ?? "—"}</dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Board profile</dt>
                  <dd className="text-slate-200">
                    {typeof selectedDevice.attributes.board === "string" ? selectedDevice.attributes.board : "—"}
                  </dd>
                </div>
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">Stored observations</dt>
                  <dd className="text-slate-200">
                    {typeof selectedDevice.attributes.wifi_count === "number" ? selectedDevice.attributes.wifi_count : 0} Wi-Fi ·{" "}
                    {typeof selectedDevice.attributes.ble_count === "number" ? selectedDevice.attributes.ble_count : 0} BLE
                  </dd>
                </div>
              </dl>
            </Panel>

            <Panel
              className="xl:col-span-2"
              title="Wi-Fi access points"
              subtitle="Passively observed in the latest frame"
              bodyClassName="p-0"
              actions={<Badge tone="sky">{wifi.length} observed</Badge>}
            >
              {wifi.length === 0 ? (
                <EmptyState title="No Wi-Fi observations in this frame" icon={<Wifi className="h-5 w-5" />} />
              ) : (
                <div className="max-h-[26rem] overflow-auto">
                  <table className="table">
                    <thead className="sticky top-0 z-10 bg-ink-900">
                      <tr>
                        <th>SSID</th>
                        <th>BSSID</th>
                        <th>Channel</th>
                        <th>Security</th>
                        <th>Signal</th>
                      </tr>
                    </thead>
                    <tbody>
                      {wifi.map((ap, index) => (
                        <tr key={`${ap.bssid}-${ap.ssid}-${index}`}>
                          <td>
                            <p className="font-medium text-slate-100">
                              {ap.hidden ? <span className="italic text-slate-500">(hidden network)</span> : ap.ssid || "—"}
                            </p>
                            {ap.hidden && <Badge tone="slate">hidden</Badge>}
                          </td>
                          <td className="mono text-slate-400">{ap.bssid || "—"}</td>
                          <td className="mono text-slate-300">{ap.channel ?? "—"}</td>
                          <td className="text-slate-400">{ap.auth}</td>
                          <td>
                            <div className="flex items-center gap-1.5">
                              <Signal className={`h-3.5 w-3.5 ${signalTone(ap.rssi) === "emerald" ? "text-emerald-300" : signalTone(ap.rssi) === "amber" ? "text-amber-300" : signalTone(ap.rssi) === "rose" ? "text-rose-300" : "text-slate-500"}`} />
                              <span className="mono text-slate-300">{rssiLabel(ap.rssi)}</span>
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Panel>
          </div>

          <Panel
            title="Bluetooth Low Energy devices"
            subtitle="Passively observed advertisements in the latest frame"
            bodyClassName="p-0"
            actions={<Badge tone="emerald">{ble.length} observed</Badge>}
          >
            {ble.length === 0 ? (
              <EmptyState
                title="No BLE devices in this frame"
                description="Either nothing was advertising during the sweep or BLE scanning is disabled in the device's board profile."
                icon={<Bluetooth className="h-5 w-5" />}
              />
            ) : (
              <div className="max-h-[26rem] overflow-auto">
                <table className="table">
                  <thead className="sticky top-0 z-10 bg-ink-900">
                    <tr>
                      <th>Address</th>
                      <th>Name</th>
                      <th>Vendor</th>
                      <th>Type</th>
                      <th>Address type</th>
                      <th>Signal</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ble.map((item, index) => (
                      <tr key={`${item.address}-${index}`}>
                        <td className="mono text-slate-200">{item.address}</td>
                        <td className="text-slate-200">{item.name ?? <span className="text-slate-500">unnamed</span>}</td>
                        <td className="text-slate-400">{item.vendor ?? "—"}</td>
                        <td>
                          <Badge tone="slate">{item.type}</Badge>
                        </td>
                        <td className="text-slate-400">{item.address_type}</td>
                        <td>
                          <div className="flex items-center gap-1.5">
                            <Signal className={`h-3.5 w-3.5 ${signalTone(item.rssi) === "emerald" ? "text-emerald-300" : signalTone(item.rssi) === "amber" ? "text-amber-300" : signalTone(item.rssi) === "rose" ? "text-rose-300" : "text-slate-500"}`} />
                            <span className="mono text-slate-300">{rssiLabel(item.rssi)}</span>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </>
      ) : selectedDevice === null && handhelds.length > 0 ? (
        <LoadingBlock label="Selecting a handheld…" />
      ) : null}

      <Panel title="Telemetry provenance" subtitle="What this page does and does not claim">
        <div className="flex items-start gap-2 text-[11px] leading-relaxed text-slate-400">
          <WifiOff className="mt-0.5 h-4 w-4 shrink-0 text-slate-500" />
          <p>
            Wi-Fi and BLE rows shown above are the exact strings reported by the handheld in its last live telemetry
            frame (SSIDs, BLE names and vendor strings are rendered as plain text, never as HTML). Observations are
            retained in this browser tab only and disappear on refresh. Passive observation labelled{" "}
            <Badge tone={statusTone("info")}>info</Badge> is for authorised laboratory inventory; SENTINEL X contains
            no deauthentication or jamming capability.
          </p>
        </div>
      </Panel>
    </PageGrid>
  );
}
