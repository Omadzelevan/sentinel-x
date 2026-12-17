import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { KeyRound, Loader2, Lock, ShieldCheck, User } from "lucide-react";
import { authErrorMessage, useAuth } from "../auth/AuthContext";

export function LoginPage() {
  const { status, login, bootError } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  if (status === "authenticated") {
    return <Navigate to="/" replace />;
  }

  const onSubmit = async (event: FormEvent) => {
    event.preventDefault();
    if (submitting) return;
    setError(null);
    setSubmitting(true);
    try {
      await login(username.trim(), password);
      const from = (location.state as { from?: string } | null)?.from;
      navigate(from && from !== "/login" ? from : "/", { replace: true });
    } catch (caught) {
      setError(authErrorMessage(caught));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden px-4 py-10">
      <div className="pointer-events-none absolute inset-0 opacity-40 [background-image:linear-gradient(rgba(148,163,184,0.06)_1px,transparent_1px),linear-gradient(90deg,rgba(148,163,184,0.06)_1px,transparent_1px)] [background-size:44px_44px]" />
      <div className="relative w-full max-w-md">
        <div className="mb-6 text-center">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-cyan-400/30 bg-cyan-500/10 text-cyan-300 shadow-[0_0_40px_-10px_rgba(34,211,238,0.5)]">
            <ShieldCheck className="h-7 w-7" />
          </div>
          <h1 className="text-2xl font-bold tracking-[0.22em] text-white">SENTINEL X</h1>
          <p className="mt-1 text-xs uppercase tracking-[0.2em] text-slate-500">Security Operations Center</p>
        </div>

        <form onSubmit={onSubmit} className="panel space-y-4 p-6">
          <div>
            <h2 className="text-sm font-semibold text-white">Operator sign in</h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Authenticate to monitor the lab and manage consented sessions.
            </p>
          </div>

          {bootError && (
            <div className="rounded-lg border border-amber-400/25 bg-amber-500/[0.07] px-3 py-2 text-xs text-amber-100">
              {bootError}
            </div>
          )}
          {error && (
            <div role="alert" className="rounded-lg border border-rose-400/30 bg-rose-500/[0.08] px-3 py-2 text-xs text-rose-100">
              {error}
            </div>
          )}

          <div>
            <label className="label" htmlFor="username">
              Username or e-mail
            </label>
            <div className="relative">
              <User className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                id="username"
                className="input pl-9"
                value={username}
                onChange={(event) => setUsername(event.target.value)}
                autoComplete="username"
                autoFocus
                required
                maxLength={255}
                placeholder="admin"
              />
            </div>
          </div>

          <div>
            <label className="label" htmlFor="password">
              Password
            </label>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
              <input
                id="password"
                type="password"
                className="input pl-9"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                autoComplete="current-password"
                required
                maxLength={128}
                placeholder="••••••••••••"
              />
            </div>
          </div>

          <button type="submit" className="btn btn-primary w-full !py-2.5" disabled={submitting}>
            {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : <KeyRound className="h-4 w-4" />}
            {submitting ? "Authenticating…" : "Sign in"}
          </button>

          <div className="border-t border-white/[0.06] pt-3 text-[11px] leading-relaxed text-slate-500">
            <p>
              <span className="text-slate-400">Session handling:</span> the access token is kept in memory only; the
              rotating refresh token is stored in this tab's <span className="mono">sessionStorage</span> and is
              cleared on sign-out.
            </p>
            <p className="mt-2 text-amber-200/60">
              Authorised laboratory use only. No deauthentication, credential capture or exploitation features exist.
            </p>
          </div>
        </form>
      </div>
    </div>
  );
}
