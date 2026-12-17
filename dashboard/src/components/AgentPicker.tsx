import { useEffect, useState } from "react";
import type { Device } from "../types/api";
import { useClientPreferences } from "../settings/clientSettings";

export function useAgentSelection(
  agents: Device[],
  onlineOnly = true,
): [string | null, (agentId: string) => void] {
  const candidates = onlineOnly ? agents.filter((agent) => agent.status === "online") : agents;
  const { defaultAgentId } = useClientPreferences();
  const [value, setValue] = useState<string | null>(null);

  useEffect(() => {
    if (candidates.length === 0) {
      if (value !== null) setValue(null);
      return;
    }
    if (!value || !candidates.some((agent) => agent.agent?.agent_id === value)) {
      const preferred = defaultAgentId
        ? candidates.find((agent) => agent.agent?.agent_id === defaultAgentId)
        : undefined;
      setValue((preferred ?? candidates[0]).agent?.agent_id ?? null);
    }
  }, [candidates, value, defaultAgentId]);

  return [value, setValue];
}

export function AgentPicker({
  agents,
  value,
  onChange,
  onlineOnly = true,
  id = "agent",
}: {
  agents: Device[];
  value: string | null;
  onChange: (agentId: string) => void;
  onlineOnly?: boolean;
  id?: string;
}) {
  const candidates = onlineOnly ? agents.filter((agent) => agent.status === "online") : agents;

  if (candidates.length === 0) {
    return (
      <div className="text-xs text-slate-400">
        No {onlineOnly ? "online " : ""}agents.{" "}
        <span className="text-slate-500">Register an agent on the Devices page and start it on the host.</span>
      </div>
    );
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <label className="text-[11px] font-semibold uppercase tracking-wider text-slate-500" htmlFor={id}>
        Agent
      </label>
      <select
        id={id}
        className="select max-w-md"
        value={value ?? ""}
        onChange={(event) => onChange(event.target.value)}
      >
        {candidates.map((device) => (
          <option key={device.agent?.agent_id} value={device.agent?.agent_id ?? ""}>
            {device.name} · {device.agent?.hostname ?? "unknown host"} ({device.status})
          </option>
        ))}
      </select>
    </div>
  );
}
