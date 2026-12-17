import { useEffect, type ReactNode } from "react";
import { api } from "../services/api";
import { useResource } from "../hooks/useResource";
import { useDashboardEvent } from "../ws/DashboardSocket";
import { setPreferencesFromValues } from "./clientSettings";

/**
 * Loads the global settings once after sign-in and mirrors the UI-relevant
 * values into the client preferences store. Mount inside AuthProvider and
 * DashboardSocketProvider.
 */
export function ClientSettingsProvider({ children }: { children: ReactNode }) {
  const settings = useResource(() => api.admin.settings(), []);
  const reload = settings.reload;
  useDashboardEvent(["settings.updated"], () => reload());

  useEffect(() => {
    if (settings.data) setPreferencesFromValues(settings.data.values);
  }, [settings.data]);

  return <>{children}</>;
}
