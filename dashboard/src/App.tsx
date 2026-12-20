import { lazy, Suspense } from "react";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import { AuthProvider } from "./auth/AuthContext";
import { RequireAuth } from "./auth/RequireAuth";
import { DashboardSocketProvider } from "./ws/DashboardSocket";
import { ClientSettingsProvider } from "./settings/ClientSettingsProvider";
import { Layout } from "./components/Layout";
import { LoginPage } from "./pages/LoginPage";

const OverviewPage = lazy(() => import("./pages/OverviewPage").then((m) => ({ default: m.OverviewPage })));
const DevicesPage = lazy(() => import("./pages/DevicesPage").then((m) => ({ default: m.DevicesPage })));
const MonitoringPage = lazy(() => import("./pages/MonitoringPage").then((m) => ({ default: m.MonitoringPage })));
const ProcessesPage = lazy(() => import("./pages/ProcessesPage").then((m) => ({ default: m.ProcessesPage })));
const NetworkPage = lazy(() => import("./pages/NetworkPage").then((m) => ({ default: m.NetworkPage })));
const RemoteSessionsPage = lazy(() =>
  import("./pages/RemoteSessionsPage").then((m) => ({ default: m.RemoteSessionsPage })),
);
const ScansPage = lazy(() => import("./pages/ScansPage").then((m) => ({ default: m.ScansPage })));
const EventsPage = lazy(() => import("./pages/EventsPage").then((m) => ({ default: m.EventsPage })));
const InventoryPage = lazy(() => import("./pages/InventoryPage").then((m) => ({ default: m.InventoryPage })));
const WirelessPage = lazy(() => import("./pages/WirelessPage").then((m) => ({ default: m.WirelessPage })));
const AuditPage = lazy(() => import("./pages/AuditPage").then((m) => ({ default: m.AuditPage })));
const SettingsPage = lazy(() => import("./pages/SettingsPage").then((m) => ({ default: m.SettingsPage })));
const SecurityMonitoringPage = lazy(() =>
  import("./pages/SecurityMonitoringPage").then((m) => ({ default: m.SecurityMonitoringPage })),
);

function PageFallback() {
  return <div className="p-6 text-sm text-slate-400">Loading…</div>;
}

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Suspense fallback={<PageFallback />}>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route
              element={
                <RequireAuth>
                  <DashboardSocketProvider>
                    <ClientSettingsProvider>
                      <Layout />
                    </ClientSettingsProvider>
                  </DashboardSocketProvider>
                </RequireAuth>
              }
            >
              <Route path="/" element={<OverviewPage />} />
              <Route path="/devices" element={<DevicesPage />} />
              <Route path="/monitoring" element={<MonitoringPage />} />
              <Route path="/processes" element={<ProcessesPage />} />
              <Route path="/network" element={<NetworkPage />} />
              <Route path="/remote" element={<RemoteSessionsPage />} />
              <Route path="/scans" element={<ScansPage />} />
              <Route path="/events" element={<EventsPage />} />
              <Route path="/threats" element={<SecurityMonitoringPage />} />
              <Route path="/inventory" element={<InventoryPage />} />
              <Route path="/wireless" element={<WirelessPage />} />
              <Route path="/audit" element={<AuditPage />} />
              <Route path="/settings" element={<SettingsPage />} />
            </Route>
          </Routes>
        </Suspense>
      </AuthProvider>
    </BrowserRouter>
  );
}

export default App;
