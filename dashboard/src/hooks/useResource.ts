import { useCallback, useEffect, useRef, useState } from "react";
import { isAbortError, type ApiError } from "../services/api";
import { useClientPreferences } from "../settings/clientSettings";

export interface ResourceState<T> {
  data: T | null;
  error: ApiError | null;
  loading: boolean;
  refreshing: boolean;
  lastUpdated: number | null;
  reload: () => void;
}

/**
 * Fetch a resource, optionally on an interval.
 *
 * `deps` controls refetching (like useEffect). The loader itself may be inline:
 * it is stored in a ref so a new function identity does not start a loop.
 */
export function useResource<T>(
  loader: () => Promise<T>,
  deps: unknown[],
  options: { intervalMs?: number; enabled?: boolean } = {},
): ResourceState<T> {
  const { intervalMs, enabled = true } = options;
  // Admin-configurable `dashboard.refresh_ms` overrides polling cadences.
  const { refreshMs } = useClientPreferences();
  const effectiveIntervalMs = refreshMs !== null && intervalMs !== undefined ? refreshMs : intervalMs;
  const loaderRef = useRef(loader);
  loaderRef.current = loader;
  const [nonce, setNonce] = useState(0);
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(enabled);
  const [refreshing, setRefreshing] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<number | null>(null);

  const reload = useCallback(() => setNonce((value) => value + 1), []);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      return;
    }
    let active = true;
    const run = async (initial: boolean) => {
      if (initial) setLoading(true);
      else setRefreshing(true);
      try {
        const result = await loaderRef.current();
        if (!active) return;
        setData(result);
        setError(null);
        setLastUpdated(Date.now());
      } catch (caught) {
        if (!active || isAbortError(caught)) return;
        setError(caught as ApiError);
      } finally {
        if (!active) return;
        setLoading(false);
        setRefreshing(false);
      }
    };
    void run(true);
    const timer = effectiveIntervalMs
      ? window.setInterval(() => void run(false), effectiveIntervalMs)
      : undefined;
    return () => {
      active = false;
      if (timer !== undefined) window.clearInterval(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, effectiveIntervalMs, nonce, ...deps]);

  return { data, error, loading, refreshing, lastUpdated, reload };
}

export function useNow(intervalMs = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), intervalMs);
    return () => window.clearInterval(timer);
  }, [intervalMs]);
  return now;
}
