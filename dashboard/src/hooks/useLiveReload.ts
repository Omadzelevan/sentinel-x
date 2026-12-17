import { useCallback, useEffect, useRef } from "react";
import { useDashboardEvent } from "../ws/DashboardSocket";

/** Reload a REST resource shortly after matching real-time events arrive. */
export function useLiveReload(types: string[], reload: () => void, delayMs = 400): void {
  const timer = useRef<number | undefined>(undefined);
  const schedule = useCallback(() => {
    if (timer.current !== undefined) window.clearTimeout(timer.current);
    timer.current = window.setTimeout(() => {
      timer.current = undefined;
      reload();
    }, delayMs);
  }, [reload, delayMs]);

  useDashboardEvent(types, schedule);

  useEffect(
    () => () => {
      if (timer.current !== undefined) window.clearTimeout(timer.current);
    },
    [],
  );
}
