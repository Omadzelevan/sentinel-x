import { useSyncExternalStore } from "react";

/**
 * Client-side mirror of the server's global settings that affect UI behaviour:
 * polling cadence (`dashboard.refresh_ms`) and the preferred agent selection
 * (`dashboard.default_agent`). Values come from GET /api/settings and are
 * refreshed whenever the backend broadcasts `settings.updated`.
 */
export interface ClientPreferences {
  refreshMs: number | null;
  defaultAgentId: string | null;
}

const EMPTY: ClientPreferences = { refreshMs: null, defaultAgentId: null };
let snapshot: ClientPreferences = EMPTY;
const listeners = new Set<() => void>();

function emit(): void {
  for (const listener of listeners) listener();
}

function normaliseRefreshMs(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  const rounded = Math.trunc(value);
  return rounded >= 1000 && rounded <= 60000 ? rounded : null;
}

function normaliseAgentId(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

export function setPreferencesFromValues(values: Record<string, unknown>): void {
  const next: ClientPreferences = {
    refreshMs: normaliseRefreshMs(values["dashboard.refresh_ms"]),
    defaultAgentId: normaliseAgentId(values["dashboard.default_agent"]),
  };
  if (next.refreshMs === snapshot.refreshMs && next.defaultAgentId === snapshot.defaultAgentId) return;
  snapshot = next;
  emit();
}

export function applyPreference(key: string, value: unknown): void {
  if (key === "dashboard.refresh_ms") {
    const next = normaliseRefreshMs(value);
    if (next === snapshot.refreshMs) return;
    snapshot = { ...snapshot, refreshMs: next };
    emit();
  } else if (key === "dashboard.default_agent") {
    const next = normaliseAgentId(value);
    if (next === snapshot.defaultAgentId) return;
    snapshot = { ...snapshot, defaultAgentId: next };
    emit();
  }
}

export function resetPreferences(): void {
  snapshot = EMPTY;
  emit();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function getSnapshot(): ClientPreferences {
  return snapshot;
}

/** Non-hook accessor for the current preference snapshot (tests, event handlers). */
export function getClientPreferences(): ClientPreferences {
  return snapshot;
}

export function useClientPreferences(): ClientPreferences {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
