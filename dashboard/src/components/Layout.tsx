import { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import {
  Activity,
  LayoutDashboard,
  ListTree,
  LogOut,
  Menu,
  MonitorSmartphone,
  Network,
  Radar,
  Router,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Wifi,
  X,
  type LucideIcon,
} from "lucide-react";
import { useAuth } from "../auth/AuthContext";
import { Badge, statusTone } from "./ui";
import { useDashboardSocket } from "../ws/DashboardSocket";
import { relativeTime } from "../services/format";
import { useNow } from "../hooks/useResource";

interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  adminOnly?: boolean;
}

const NAV_ITEMS: NavItem[] = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/devices", label: "Devices", icon: Server },
  { to: "/monitoring", label: "Monitoring", icon: Activity },
  { to: "/processes", label: "Processes", icon: ListTree },
  { to: "/network", label: "Network", icon: Network },
  { to: "/remote", label: "Remote Sessions", icon: MonitorSmartphone },
  { to: "/scans", label: "Scans & Assessments", icon: Radar },
  { to: "/threats", label: "Threat Detection & Defense", icon: ShieldAlert },
  { to: "/events", label: "Security Events", icon: ShieldAlert },
  { to: "/inventory", label: "Network Inventory", icon: Router },
  { to: "/wireless", label: "Wi-Fi & BLE", icon: Wifi },
  { to: "/audit", label: "Audit Log", icon: ScrollText, adminOnly: true },
  { to: "/settings", label: "Settings", icon: Settings },
];

export function Layout() {
  const { user, isAdmin, logout } = useAuth();
  const { state, lastMessageAt, reconnect } = useDashboardSocket();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [loggingOut, setLoggingOut] = useState(false);
  const now = useNow(1000);

  useEffect(() => {
    setMobileOpen(false);
  }, [location.pathname]);

  const current = NAV_ITEMS.find((item) =>
    item.to === "/" ? location.pathname === "/" : location.pathname.startsWith(item.to),
  );
  const visibleItems = NAV_ITEMS.filter((item) => !item.adminOnly || isAdmin);

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await logout();
    } finally {
      setLoggingOut(false);
    }
  };

  return (
    <div className="flex min-h-screen">
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-white/[0.06] bg-ink-900/95 backdrop-blur transition-transform lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          mobileOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="flex items-center gap-3 border-b border-white/[0.06] px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-cyan-400/30 bg-cyan-500/10 text-cyan-300">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div className="min-w-0">
            <p className="text-sm font-bold tracking-[0.18em] text-white">SENTINEL X</p>
            <p className="text-[10px] uppercase tracking-wider text-slate-500">Security Operations</p>
          </div>
          <button
            type="button"
            className="btn btn-ghost ml-auto !p-1.5 lg:hidden"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-3 py-4">
          {visibleItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/"}
                className={({ isActive }) =>
                  `flex items-center gap-3 rounded-lg px-3 py-2 text-[13px] font-medium transition ${
                    isActive
                      ? "bg-cyan-500/10 text-cyan-200 shadow-[inset_2px_0_0_0_rgb(34_211_238)]"
                      : "text-slate-400 hover:bg-white/[0.04] hover:text-slate-100"
                  }`
                }
              >
                <Icon className="h-4 w-4 shrink-0" />
                {item.label}
              </NavLink>
            );
          })}
        </nav>

        <div className="border-t border-white/[0.06] px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold text-slate-200">{user?.username}</p>
              <p className="truncate text-[10px] text-slate-500">{user?.email}</p>
            </div>
            {user && <Badge tone={user.role === "admin" ? "violet" : user.role === "operator" ? "cyan" : "slate"}>{user.role}</Badge>}
          </div>
          <p className="mt-3 text-[10px] leading-relaxed text-amber-200/60">
            Authorised laboratory use only. All privileged actions are audited.
          </p>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex items-center gap-3 border-b border-white/[0.06] bg-ink-950/85 px-4 py-3 backdrop-blur lg:px-6">
          <button
            type="button"
            className="btn btn-secondary !p-2 lg:hidden"
            onClick={() => setMobileOpen(true)}
            aria-label="Open navigation"
          >
            <Menu className="h-4 w-4" />
          </button>
          <div className="min-w-0">
            <h1 className="truncate text-sm font-semibold text-white">{current?.label ?? "SENTINEL X"}</h1>
            <p className="text-[10px] uppercase tracking-wider text-slate-500">
              {now ? new Date(now).toLocaleString() : ""}
            </p>
          </div>
          <div className="ml-auto flex items-center gap-2">
            <div className="hidden items-center gap-2 rounded-lg border border-white/[0.06] bg-white/[0.02] px-2.5 py-1.5 sm:flex">
              <span
                className={`h-2 w-2 rounded-full ${
                  state === "open"
                    ? "bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.8)]"
                    : state === "connecting" || state === "reconnecting"
                      ? "animate-pulse bg-amber-400"
                      : "bg-rose-400"
                }`}
              />
              <span className="text-[11px] text-slate-300">
                {state === "open" ? "Live channel" : state === "connecting" ? "Connecting…" : state === "reconnecting" ? "Reconnecting…" : "Disconnected"}
              </span>
              {lastMessageAt && (
                <span className="hidden text-[10px] text-slate-500 md:inline">
                  · {relativeTime(new Date(lastMessageAt).toISOString(), now)}
                </span>
              )}
            </div>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => void handleLogout()}
              disabled={loggingOut}
              title="Sign out and revoke this session"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">{loggingOut ? "Signing out…" : "Sign out"}</span>
            </button>
          </div>
        </header>

        {state !== "open" && (
          <div
            className={`flex flex-wrap items-center gap-2 border-b px-4 py-2 text-[11px] lg:px-6 ${
              state === "closed"
                ? "border-rose-400/20 bg-rose-500/[0.06] text-rose-100"
                : "border-amber-400/20 bg-amber-500/[0.06] text-amber-100"
            }`}
          >
            <span className="font-semibold">
              {state === "closed"
                ? "Live event channel closed."
                : state === "connecting"
                  ? "Opening live event channel…"
                  : "Live event channel interrupted — reconnecting with backoff."}
            </span>
            <span className="opacity-75">
              REST snapshots are still fetched from the backend, but real-time events, presence and screen frames are paused.
            </span>
            {state !== "connecting" && (
              <button type="button" className="btn btn-secondary !py-1" onClick={reconnect}>
                Reconnect now
              </button>
            )}
          </div>
        )}

        <main className="flex-1 px-4 py-5 lg:px-6 lg:py-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}

export function RoleBadge({ role }: { role: string }) {
  return <Badge tone={statusTone(role === "admin" ? "online" : role === "operator" ? "info" : "offline")}>{role}</Badge>;
}
