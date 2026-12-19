import { BrowserRouter, Route, Routes } from "react-router-dom";
import { AuthProvider } from "./auth/AuthContext";
import { RequireAuth } from "./auth/RequireAuth";
import { DashboardSocketProvider } from "./ws/DashboardSocket";
import { ClientSettingsProvider } from "./settings/ClientSettingsProvider";
import { Layout } from "./components/Layout";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { DevicesPage } from "./pages/DevicesPage";
import { MonitoringPage } from "./pages/MonitoringPage";
import { ProcessesPage } from "./pages/ProcessesPage";
import { NetworkPage } from "./pages/NetworkPage";
import { RemoteSessionsPage } from "./pages/RemoteSessionsPage";
import { ScansPage } from "./pages/ScansPage";
import { EventsPage } from "./pages/EventsPage";
import { InventoryPage } from "./pages/InventoryPage";
import { WirelessPage } from "./pages/WirelessPage";
import { AuditPage } from "./pages/AuditPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SecurityMonitoringPage } from "./pages/SecurityMonitoringPage";

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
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
      </AuthProvider>
    </BrowserRouter>
  );
}

export default App;
