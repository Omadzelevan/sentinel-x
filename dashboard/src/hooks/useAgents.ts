import { useMemo } from "react";
import { api } from "../services/api";
import type { Device } from "../types/api";
import { useDashboardEvent } from "../ws/DashboardSocket";
import { useResource } from "./useResource";

export interface AgentsState {
  devices: Device[];
  agents: Device[];
  onlineAgents: Device[];
  loading: boolean;
  error: ReturnType<typeof useResource<Device[]>>["error"];
  lastUpdated: number | null;
  reload: () => void;
}

export function useDevices(intervalMs = 15000): ReturnType<typeof useResource<Device[]>> & {
  devices: Device[];
} {
  const resource = useResource(() => api.devices.list(), [], { intervalMs });
  useDashboardEvent(["presence", "agent.updated", "device.updated"], () => resource.reload());
  return { ...resource, devices: resource.data ?? [] };
}

export function useAgents(): AgentsState {
  const resource = useDevices();
  const agents = useMemo(
    () => resource.devices.filter((device) => device.agent !== null),
    [resource.devices],
  );
  const onlineAgents = useMemo(
    () => agents.filter((device) => device.status === "online"),
    [agents],
  );
  return {
    devices: resource.devices,
    agents,
    onlineAgents,
    loading: resource.loading,
    error: resource.error,
    lastUpdated: resource.lastUpdated,
    reload: resource.reload,
  };
}
