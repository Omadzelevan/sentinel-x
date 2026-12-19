import { useEffect, useState, type ReactNode } from "react";
import {
  AlertTriangle,
  Check,
  Copy,
  Inbox,
  Loader2,
  RefreshCw,
  ShieldAlert,
  WifiOff,
  X,
} from "lucide-react";
import { ApiError } from "../services/api";
import { relativeTime } from "../services/format";
import { useNow } from "../hooks/useResource";

export type Tone = "slate" | "cyan" | "emerald" | "amber" | "rose" | "violet" | "sky" | "red";

const badgeTones: Record<Tone, string> = {
  slate: "border-slate-500/30 bg-slate-500/10 text-slate-300",
  cyan: "border-cyan-400/30 bg-cyan-500/10 text-cyan-200",
  emerald: "border-emerald-400/30 bg-emerald-500/10 text-emerald-200",
  amber: "border-amber-400/30 bg-amber-500/10 text-amber-200",
  rose: "border-rose-400/30 bg-rose-500/10 text-rose-200",
  violet: "border-violet-400/30 bg-violet-500/10 text-violet-200",
  sky: "border-sky-400/30 bg-sky-500/10 text-sky-200",
  red: "text-red-300 bg-red-500/10 border-red-400/20",
};

export function Badge({
  children,
  tone = "slate",
  className = "",
}: {
  children?: ReactNode;
  tone?: Tone;
  className?: string;
}) {
  return <span className={`badge ${badgeTones[tone]} ${className}`}>{children}</span>;
}

export function statusTone(status: string): Tone {
  switch (status) {
    case "online":
    case "active":
    case "completed":
    case "success":
    case "ok":
      return "emerald";
    case "pending_consent":
    case "running":
    case "queued":
      return "amber";
    case "failed":
    case "denied":
    case "rejected":
    case "critical":
    case "failure":
      return "rose";
    case "high":
      return "rose";
    case "medium":
      return "amber";
    case "low":
      return "sky";
    case "offline":
    case "stopped":
    case "expired":
    case "disabled":
      return "slate";
    case "info":
      return "cyan";
    default:
      return "slate";
  }
}

export function Panel({
  title,
  subtitle,
  actions,
  children,
  className = "",
  bodyClassName = "p-5",
}: {
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={`panel ${className}`}>
      {(title || actions) && (
        <header className="panel-header">
          <div className="min-w-0">
            {title && <h2 className="panel-title">{title}</h2>}
            {subtitle && <p className="panel-subtitle">{subtitle}</p>}
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

export function StatCard({
  label,
  value,
  hint,
  icon,
  tone = "cyan",
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: Tone;
}) {
  const accent: Record<Tone, string> = {
    slate: "text-slate-300 bg-slate-500/10 border-slate-500/20",
    cyan: "text-cyan-300 bg-cyan-500/10 border-cyan-400/20",
    emerald: "text-emerald-300 bg-emerald-500/10 border-emerald-400/20",
    amber: "text-amber-300 bg-amber-500/10 border-amber-400/20",
    rose: "text-rose-300 bg-rose-500/10 border-rose-400/20",
    violet: "text-violet-300 bg-violet-500/10 border-violet-400/20",
  red: "text-red-300 bg-red-500/10 border-red-400/20",
    sky: "text-sky-300 bg-sky-500/10 border-sky-400/20",
  };
  return (
    <div className="panel flex items-start justify-between gap-3 p-4">
      <div className="min-w-0">
        <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-500">{label}</p>
        <p className="mt-1.5 truncate text-2xl font-semibold text-white">{value}</p>
        {hint && <p className="mt-1 truncate text-[11px] text-slate-400">{hint}</p>}
      </div>
      {icon && (
        <div className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${accent[tone]}`}>
          {icon}
        </div>
      )}
    </div>
  );
}

export function LoadingBlock({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-10 text-sm text-slate-400">
      <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
      {label}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  icon,
  action,
}: {
  title: string;
  description?: ReactNode;
  icon?: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
      <div className="mb-1 flex h-10 w-10 items-center justify-center rounded-xl border border-white/10 bg-white/[0.03] text-slate-400">
        {icon ?? <Inbox className="h-5 w-5" />}
      </div>
      <p className="text-sm font-medium text-slate-200">{title}</p>
      {description && <p className="max-w-md text-xs leading-relaxed text-slate-400">{description}</p>}
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

export function DisconnectedPanel({
  title,
  description,
  action,
}: {
  title: string;
  description: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-amber-400/25 bg-amber-500/[0.04] px-4 py-12 text-center">
      <div className="mb-1 flex h-11 w-11 items-center justify-center rounded-xl border border-amber-400/20 bg-amber-500/10 text-amber-300">
        <WifiOff className="h-5 w-5" />
      </div>
      <p className="text-sm font-semibold text-amber-100">{title}</p>
      <p className="max-w-lg text-xs leading-relaxed text-amber-100/70">{description}</p>
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

export function InlineNotice({
  tone = "amber",
  title,
  children,
}: {
  tone?: "amber" | "rose" | "cyan" | "emerald";
  title?: string;
  children?: ReactNode;
}) {
  const styles = {
    amber: "border-amber-400/25 bg-amber-500/[0.06] text-amber-100",
    rose: "border-rose-400/25 bg-rose-500/[0.06] text-rose-100",
    cyan: "border-cyan-400/25 bg-cyan-500/[0.06] text-cyan-100",
    emerald: "border-emerald-400/25 bg-emerald-500/[0.06] text-emerald-100",
  }[tone];
  return (
    <div className={`rounded-lg border px-3 py-2.5 text-xs leading-relaxed ${styles}`}>
      {title && <p className="font-semibold">{title}</p>}
      {children && <div className={title ? "mt-1 opacity-90" : ""}>{children}</div>}
    </div>
  );
}

export function ErrorPanel({
  error,
  onRetry,
  title,
}: {
  error: unknown;
  onRetry?: () => void;
  title?: string;
}) {
  const apiError = error instanceof ApiError ? error : null;
  const isOffline = apiError?.code === "agent_offline";
  const isForbidden = apiError?.status === 403;
  const isNetwork = apiError?.code === "network_error";
  let heading = title ?? "Request failed";
  if (isOffline) heading = "Agent disconnected";
  else if (isForbidden) heading = "Insufficient permissions";
  else if (isNetwork) heading = "Backend unreachable";
  const message = apiError?.message ?? (error instanceof Error ? error.message : "Unexpected error");
  const description = isOffline
    ? "No live data is available because the agent is not connected. No placeholder values are shown."
    : isForbidden
      ? "Your role does not allow this operation."
      : message;

  return (
    <div className="flex flex-col items-start gap-2 rounded-xl border border-amber-400/20 bg-amber-500/[0.04] p-4">
      <div className="flex items-center gap-2 text-sm font-semibold text-amber-100">
        {isOffline || isNetwork ? (
          <WifiOff className="h-4 w-4" />
        ) : isForbidden ? (
          <ShieldAlert className="h-4 w-4" />
        ) : (
          <AlertTriangle className="h-4 w-4" />
        )}
        {heading}
      </div>
      <p className="text-xs leading-relaxed text-amber-100/75">{description}</p>
      <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
        {apiError?.code && <span className="mono rounded bg-black/30 px-1.5 py-0.5">{apiError.code}</span>}
        {apiError?.requestId && <span className="mono">request {apiError.requestId}</span>}
      </div>
      {onRetry && (
        <button type="button" className="btn btn-secondary mt-1" onClick={onRetry}>
          <RefreshCw className="h-3.5 w-3.5" /> Retry
        </button>
      )}
    </div>
  );
}

export function DataAge({
  lastUpdated,
  refreshing,
}: {
  lastUpdated: number | null;
  refreshing?: boolean;
}) {
  useNow(5000);
  return (
    <span className="inline-flex items-center gap-1.5 text-[11px] text-slate-500">
      {(refreshing ?? false) && <Loader2 className="h-3 w-3 animate-spin text-cyan-400" />}
      {lastUpdated ? `Updated ${relativeTime(new Date(lastUpdated).toISOString())}` : "Not loaded"}
    </span>
  );
}

export function Modal({
  open,
  title,
  onClose,
  children,
  footer,
  wide = false,
}: {
  open: boolean;
  title: ReactNode;
  onClose: () => void;
  children?: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm">
      <div
        role="dialog"
        aria-modal="true"
        className={`panel max-h-[90vh] w-full overflow-hidden ${wide ? "max-w-3xl" : "max-w-lg"}`}
      >
        <div className="panel-header">
          <h2 className="panel-title">{title}</h2>
          <button type="button" className="btn btn-ghost !p-1.5" onClick={onClose} aria-label="Close dialog">
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="max-h-[65vh] overflow-y-auto p-5">{children}</div>
        {footer && <div className="flex justify-end gap-2 border-t border-white/[0.06] px-5 py-3">{footer}</div>}
      </div>
    </div>
  );
}

export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const [failed, setFailed] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setFailed(false);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setFailed(true);
    }
  };
  return (
    <button type="button" className="btn btn-secondary" onClick={() => void copy()}>
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-300" /> : <Copy className="h-3.5 w-3.5" />}
      {failed ? "Select and copy manually" : copied ? "Copied" : label}
    </button>
  );
}

export function PageGrid({ children, className = "" }: { children?: ReactNode; className?: string }) {
  return <div className={`space-y-5 ${className}`}>{children}</div>;
}

export function MonoBlock({ children, className = "" }: { children?: ReactNode; className?: string }) {
  return (
    <pre
      className={`mono max-h-80 overflow-auto whitespace-pre-wrap break-words rounded-lg border border-white/[0.06] bg-black/40 p-3 text-slate-200 ${className}`}
    >
      {children}
    </pre>
  );
}
