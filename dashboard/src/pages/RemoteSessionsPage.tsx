import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  CircleStop,
  File as FileIcon,
  Folder,
  FolderOpen,
  MonitorPlay,
  Play,
  RefreshCw,
  Save,
  ShieldCheck,
  TerminalSquare,
  Upload,
  Usb,
} from "lucide-react";
import { api, errorText } from "../services/api";
import {
  formatBytes,
  formatDateTime,
  formatTime,
  relativeTime,
  utf8ToBase64,
} from "../services/format";
import { useAgents } from "../hooks/useAgents";
import { AgentPicker, useAgentSelection } from "../components/AgentPicker";
import { useResource } from "../hooks/useResource";
import { useLiveReload } from "../hooks/useLiveReload";
import { useAuth } from "../auth/AuthContext";
import { useDashboardEvent } from "../ws/DashboardSocket";
import {
  Badge,
  DataAge,
  DisconnectedPanel,
  EmptyState,
  ErrorPanel,
  InlineNotice,
  LoadingBlock,
  MonoBlock,
  PageGrid,
  Panel,
  statusTone,
} from "../components/ui";
import type {
  FileListing,
  RemoteKind,
  RemoteSession,
  TerminalResult,
} from "../types/api";

interface Frame {
  sessionId: string;
  url: string;
  width: number | null;
  height: number | null;
  seq: number | null;
  receivedAt: number;
}

/** Only allow image formats the browser can safely render in an <img>. */
function frameMime(format: string): string {
  switch (format.toLowerCase()) {
    case "png":
      return "image/png";
    case "webp":
      return "image/webp";
    default:
      return "image/jpeg";
  }
}

function isLive(session: RemoteSession | null): boolean {
  return session?.state === "pending_consent" || session?.state === "active";
}

export function RemoteSessionsPage() {
  const { canOperate } = useAuth();
  const { agents, onlineAgents, loading: agentsLoading, error: agentsError, reload: reloadAgents } = useAgents();
  const [selectedAgentId, setSelectedAgentId] = useAgentSelection(agents, true);
  const sessions = useResource(() => api.remote.list(false, 50), [], { intervalMs: 15000 });
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [kind, setKind] = useState<RemoteKind>("screen");
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [frames, setFrames] = useState<Record<string, Frame>>({});
  const [lastFrameAt, setLastFrameAt] = useState<Record<string, number>>({});
  const objectUrls = useRef<Set<string>>(new Set());

  useLiveReload(["remote.session"], sessions.reload, 300);

  const selected = useMemo(
    () => (sessions.data ?? []).find((session) => session.session_id === selectedId) ?? null,
    [sessions.data, selectedId],
  );

  const live = useMemo(() => (sessions.data ?? []).filter(isLive), [sessions.data]);

  // Pick up an active session automatically so the view is not blank after a reload.
  useEffect(() => {
    if (selectedId && sessions.data?.some((session) => session.session_id === selectedId)) return;
    const active = sessions.data?.find((session) => session.state === "active");
    if (active) setSelectedId(active.session_id);
  }, [sessions.data, selectedId]);

  useDashboardEvent(["session.frame"], (message) => {
    const data = message.data as {
      session_id?: string;
      format?: string;
      data_b64?: string;
      width?: number | null;
      height?: number | null;
      seq?: number | null;
    } | null;
    if (!data?.session_id || !data.data_b64) return;
    const url = `data:${frameMime(data.format ?? "jpeg")};base64,${data.data_b64}`;
    const frame: Frame = {
      sessionId: data.session_id,
      url,
      width: typeof data.width === "number" ? data.width : null,
      height: typeof data.height === "number" ? data.height : null,
      seq: typeof data.seq === "number" ? data.seq : null,
      receivedAt: Date.now(),
    };
    setFrames((current) => ({ ...current, [data.session_id as string]: frame }));
    setLastFrameAt((current) => ({ ...current, [data.session_id as string]: Date.now() }));
  });

  useEffect(
    () => () => {
      for (const url of objectUrls.current) URL.revokeObjectURL(url);
    },
    [],
  );

  const startSession = async () => {
    if (!selectedAgentId) return;
    setStarting(true);
    setStartError(null);
    setActionError(null);
    try {
      // The backend validates options and applies the server's screen defaults
      // (agent.screen_fps / agent.screen_quality), so the client sends none.
      const session = await api.remote.create(selectedAgentId, kind, {});
      setSelectedId(session.session_id);
      sessions.reload();
    } catch (caught) {
      setStartError(errorText(caught));
    } finally {
      setStarting(false);
    }
  };

  const stopSession = async (sessionId: string) => {
    setActionError(null);
    try {
      await api.remote.stop(sessionId);
      sessions.reload();
      setFrames((current) => {
        const next = { ...current };
        delete next[sessionId];
        return next;
      });
    } catch (caught) {
      setActionError(errorText(caught));
    }
  };

  return (
    <PageGrid>
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">Remote support sessions</h2>
          <p className="mt-1 text-xs text-slate-400">
            Every session requires explicit consent from the person at the Windows host. Screen, terminal and file
            access stop the moment consent is withdrawn, the session is stopped, or the agent disconnects.
          </p>
        </div>
        <DataAge lastUpdated={sessions.lastUpdated} refreshing={sessions.refreshing} />
      </div>

      <Panel title="Request a session" subtitle="The local agent shows an always-on-top consent prompt with a disconnect button">
        {agentsLoading && agents.length === 0 ? (
          <LoadingBlock label="Loading agents…" />
        ) : agentsError && agents.length === 0 ? (
          <ErrorPanel error={agentsError} onRetry={reloadAgents} title="Agent list unavailable" />
        ) : onlineAgents.length === 0 ? (
          <DisconnectedPanel
            title="No agent is online"
            description="Remote support requires a registered Windows agent connected to this backend. Start the agent on the host; the session cannot be created while it is offline."
          />
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <AgentPicker agents={agents} value={selectedAgentId} onChange={setSelectedAgentId} />
              <div className="flex flex-wrap items-end gap-2">
                <div>
                  <label className="label" htmlFor="session-kind">
                    Session kind
                  </label>
                  <select
                    id="session-kind"
                    className="select max-w-[12rem]"
                    value={kind}
                    onChange={(event) => setKind(event.target.value as RemoteKind)}
                  >
                    <option value="screen">Screen view</option>
                    <option value="terminal">Diagnostic terminal</option>
                    <option value="file">File browser</option>
                  </select>
                </div>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => void startSession()}
                  disabled={starting || !canOperate || !selectedAgentId}
                >
                  <Play className="h-3.5 w-3.5" /> {starting ? "Requesting…" : "Request consent"}
                </button>
              </div>
            </div>
            {startError && (
              <InlineNotice tone="rose" title="Session request failed">
                {startError}
              </InlineNotice>
            )}
            {!canOperate && (
              <InlineNotice tone="cyan" title="Read-only role">
                Remote sessions require the operator or admin role. You can review session history below.
              </InlineNotice>
            )}
            <ul className="grid gap-2 text-[11px] leading-relaxed text-slate-400 sm:grid-cols-3">
              <li className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5">
                <span className="flex items-center gap-1.5 font-semibold text-slate-200">
                  <MonitorPlay className="h-3.5 w-3.5 text-cyan-300" /> Screen
                </span>
                JPEG frames delivered over the live dashboard channel at the server-configured frame rate and quality
                (operators and admins only). No input control is offered.
              </li>
              <li className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5">
                <span className="flex items-center gap-1.5 font-semibold text-slate-200">
                  <TerminalSquare className="h-3.5 w-3.5 text-cyan-300" /> Terminal
                </span>
                Fixed allowlist of diagnostic commands. Arbitrary shells and self-elevation are refused by the agent.
              </li>
              <li className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-2.5">
                <span className="flex items-center gap-1.5 font-semibold text-slate-200">
                  <FolderOpen className="h-3.5 w-3.5 text-cyan-300" /> File browser
                </span>
                Confined to configured share roots with path-traversal protection on the agent.
              </li>
            </ul>
          </div>
        )}
      </Panel>

      {actionError && (
        <InlineNotice tone="rose" title="Action failed">
          {actionError}
        </InlineNotice>
      )}

      {selected && (
        <SessionWorkspace
          session={selected}
          frame={frames[selected.session_id] ?? null}
          lastFrameAt={lastFrameAt[selected.session_id] ?? null}
          onStop={() => void stopSession(selected.session_id)}
          canOperate={canOperate}
        />
      )}

      <Panel title="Session history" subtitle="Newest first; active and pending sessions are highlighted" bodyClassName="p-0">
        {sessions.loading && !sessions.data ? (
          <LoadingBlock label="Loading remote sessions…" />
        ) : sessions.error && !sessions.data ? (
          <div className="p-4">
            <ErrorPanel error={sessions.error} onRetry={sessions.reload} title="Session list unavailable" />
          </div>
        ) : (sessions.data ?? []).length === 0 ? (
          <EmptyState
            title="No remote sessions recorded"
            description="A session appears here once an operator requests one. Nothing is stored when you only view this page."
            icon={<Usb className="h-5 w-5" />}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Session</th>
                  <th>Kind</th>
                  <th>State</th>
                  <th>Agent</th>
                  <th>Requested</th>
                  <th>Consent</th>
                  <th>Ended</th>
                  <th className="text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {(sessions.data ?? []).map((session) => (
                  <tr key={session.session_id} className={session.session_id === selectedId ? "bg-cyan-500/[0.04]" : ""}>
                    <td className="mono text-slate-300">{session.session_id.slice(0, 10)}…</td>
                    <td>
                      <Badge tone="slate">{session.kind}</Badge>
                    </td>
                    <td>
                      <Badge tone={statusTone(session.state)}>{session.state.replace(/_/g, " ")}</Badge>
                    </td>
                    <td className="mono text-slate-400">{session.agent_id ?? "—"}</td>
                    <td className="whitespace-nowrap text-slate-400">{formatDateTime(session.created_at)}</td>
                    <td className="whitespace-nowrap text-slate-400">
                      {session.consented_at ? formatDateTime(session.consented_at) : "—"}
                    </td>
                    <td className="max-w-[16rem] text-slate-400">
                      {session.ended_at ? formatDateTime(session.ended_at) : "—"}
                      {session.ended_reason && (
                        <p className="mt-0.5 text-[10px] text-slate-500">{session.ended_reason}</p>
                      )}
                    </td>
                    <td className="text-right">
                      <div className="flex flex-wrap justify-end gap-1">
                        <button
                          type="button"
                          className="btn btn-secondary !px-2 !py-1"
                          onClick={() => setSelectedId(session.session_id)}
                        >
                          Open
                        </button>
                        {canOperate && isLive(session) && (
                          <button
                            type="button"
                            className="btn btn-danger !px-2 !py-1"
                            onClick={() => void stopSession(session.session_id)}
                          >
                            <CircleStop className="h-3.5 w-3.5" /> Stop
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {live.length > 0 && (
          <div className="border-t border-white/[0.06] px-4 py-2 text-[11px] text-amber-200/80">
            {live.length} session{live.length === 1 ? "" : "s"} awaiting consent or active right now.
          </div>
        )}
      </Panel>
    </PageGrid>
  );
}

function SessionWorkspace({
  session,
  frame,
  lastFrameAt,
  onStop,
  canOperate,
}: {
  session: RemoteSession;
  frame: Frame | null;
  lastFrameAt: number | null;
  onStop: () => void;
  canOperate: boolean;
}) {
  if (session.state === "pending_consent") {
    return (
      <Panel title="Awaiting local consent" subtitle={`Session ${session.session_id}`}>
        <div className="space-y-3">
          <InlineNotice tone="amber" title="The person at the host must approve this request">
            The agent is showing a visible consent prompt. Nothing is captured or executed until it is accepted. If the
            prompt is declined, the session moves to <span className="mono">denied</span>.
          </InlineNotice>
          {canOperate && (
            <button type="button" className="btn btn-danger" onClick={onStop}>
              <CircleStop className="h-3.5 w-3.5" /> Cancel request
            </button>
          )}
        </div>
      </Panel>
    );
  }

  if (session.state !== "active") {
    return (
      <Panel title="Session closed" subtitle={`Session ${session.session_id}`}>
        <div className="space-y-2 text-sm text-slate-300">
          <p>
            This session is <Badge tone={statusTone(session.state)}>{session.state.replace(/_/g, " ")}</Badge>.
          </p>
          {session.ended_reason && <p className="text-xs text-slate-400">Reason: {session.ended_reason}</p>}
          <p className="text-xs text-slate-500">
            Terminal commands and file content are not retained by the dashboard after the panel closes.
          </p>
        </div>
      </Panel>
    );
  }

  if (session.kind === "screen") {
    return <ScreenPanel session={session} frame={frame} lastFrameAt={lastFrameAt} onStop={onStop} />;
  }
  if (session.kind === "terminal") {
    return <TerminalPanel session={session} onStop={onStop} />;
  }
  return <FilePanel session={session} onStop={onStop} />;
}

function ScreenPanel({
  session,
  frame,
  lastFrameAt,
  onStop,
}: {
  session: RemoteSession;
  frame: Frame | null;
  lastFrameAt: number | null;
  onStop: () => void;
}) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const stale = lastFrameAt !== null && now - lastFrameAt > 6000;

  return (
    <Panel
      title="Screen view"
      subtitle={`Session ${session.session_id} · consented ${formatDateTime(session.consented_at)}`}
      actions={
        <button type="button" className="btn btn-danger" onClick={onStop}>
          <CircleStop className="h-3.5 w-3.5" /> End session
        </button>
      }
      bodyClassName="p-4"
    >
      {!frame ? (
        <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed border-white/10 bg-black/30 py-16 text-center">
          <MonitorPlay className="h-6 w-6 animate-pulse text-cyan-400" />
          <p className="text-sm text-slate-200">Waiting for the first frame…</p>
          <p className="max-w-md text-xs text-slate-400">
            No image is displayed until the agent actually sends one over the live channel. If the stream is paused, the
            panel says so rather than showing a placeholder screenshot.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {stale && (
            <InlineNotice tone="amber" title="Frame stream appears stalled">
              The newest frame arrived {relativeTime(new Date(lastFrameAt ?? 0).toISOString(), now)}. The image below is
              the last frame actually received, not a live feed.
            </InlineNotice>
          )}
          <div className="overflow-hidden rounded-xl border border-white/10 bg-black">
            <img
              src={frame.url}
              alt="Remote desktop frame streamed by the consented agent"
              className="mx-auto max-h-[70vh] w-auto max-w-full object-contain"
            />
          </div>
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
            <Badge tone={stale ? "amber" : "emerald"}>{stale ? "stalled" : "streaming"}</Badge>
            <span>
              {frame.width ?? "?"}×{frame.height ?? "?"} px
            </span>
            <span>· sequence {frame.seq ?? "—"}</span>
            <span>· received {formatTime(new Date(frame.receivedAt).toISOString())}</span>
          </div>
        </div>
      )}
    </Panel>
  );
}

interface TerminalRecord {
  command: string;
  at: number;
  result?: TerminalResult;
  error?: string;
}

function TerminalPanel({ session, onStop }: { session: RemoteSession; onStop: () => void }) {
  const [command, setCommand] = useState("");
  const [running, setRunning] = useState(false);
  const [history, setHistory] = useState<TerminalRecord[]>([]);
  const endRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ block: "nearest" });
  }, [history]);

  const run = async () => {
    const trimmed = command.trim();
    if (!trimmed || running) return;
    setRunning(true);
    const at = Date.now();
    try {
      const response = await api.remote.terminal(session.session_id, trimmed);
      const result = response.result as unknown as TerminalResult;
      setHistory((current) => [...current, { command: trimmed, at, result }]);
      setCommand("");
    } catch (caught) {
      setHistory((current) => [...current, { command: trimmed, at, error: errorText(caught) }]);
    } finally {
      setRunning(false);
    }
  };

  return (
    <Panel
      title="Diagnostic terminal"
      subtitle={`Session ${session.session_id} · commands are audited and independently checked by the agent`}
      actions={
        <button type="button" className="btn btn-danger" onClick={onStop}>
          <CircleStop className="h-3.5 w-3.5" /> End session
        </button>
      }
    >
      <div className="space-y-3">
        <div className="rounded-xl border border-white/[0.06] bg-black/50 p-3">
          {history.length === 0 ? (
            <p className="py-6 text-center text-xs text-slate-500">
              No commands have been run in this session. Only commands on the agent's fixed allowlist will execute.
            </p>
          ) : (
            <div className="max-h-[24rem] space-y-3 overflow-auto">
              {history.map((record, index) => (
                <div key={`${record.at}-${index}`} className="space-y-1">
                  <p className="mono text-[11px] text-slate-500">
                    <span className="text-cyan-300">operator&gt;</span> {record.command}
                    <span className="ml-2 text-slate-600">{formatTime(new Date(record.at).toISOString())}</span>
                  </p>
                  {record.error ? (
                    <p className="mono whitespace-pre-wrap break-words text-rose-300">{record.error}</p>
                  ) : (
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-500">
                        <Badge tone={record.result?.exit_code === 0 ? "emerald" : "amber"}>
                          exit {record.result?.exit_code ?? "—"}
                        </Badge>
                        {record.result?.timed_out && <Badge tone="rose">timed out</Badge>}
                        {record.result?.truncated && <Badge tone="amber">truncated</Badge>}
                        <span>{record.result?.duration_ms ?? "—"} ms</span>
                      </div>
                      {record.result?.stdout && (
                        <MonoBlock className="max-h-56">{record.result.stdout}</MonoBlock>
                      )}
                      {record.result?.stderr && (
                        <MonoBlock className="max-h-56 !text-rose-200">{record.result.stderr}</MonoBlock>
                      )}
                      {!record.result?.stdout && !record.result?.stderr && (
                        <p className="text-[11px] text-slate-500">No output.</p>
                      )}
                    </div>
                  )}
                </div>
              ))}
              <div ref={endRef} />
            </div>
          )}
        </div>

        <form
          onSubmit={(event) => {
            event.preventDefault();
            void run();
          }}
          className="flex flex-wrap items-center gap-2"
        >
          <div className="relative min-w-[240px] flex-1">
            <TerminalSquare className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              className="input pl-9 font-mono"
              placeholder="e.g. systeminfo"
              value={command}
              onChange={(event) => setCommand(event.target.value)}
              maxLength={512}
              disabled={running}
              autoFocus
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={running || command.trim().length === 0}>
            {running ? <RefreshCw className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
            {running ? "Running…" : "Run command"}
          </button>
        </form>
        <p className="text-[11px] leading-relaxed text-slate-500">
          Shell metacharacters, elevation, persistence and anything outside the allowlist are refused with the agent's
          own error code. Output is truncated by the agent at its configured limit.
        </p>
      </div>
    </Panel>
  );
}

function FilePanel({ session, onStop }: { session: RemoteSession; onStop: () => void }) {
  const [path, setPath] = useState("");
  const [listing, setListing] = useState<FileListing | null>(null);
  const [reading, setReading] = useState(false);
  const [file, setFile] = useState<{ path: string; text: string; size: number; truncated: boolean } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [writePath, setWritePath] = useState("");
  const [writeText, setWriteText] = useState("");
  const [writeMessage, setWriteMessage] = useState<string | null>(null);

  const load = useCallback(
    async (target: string) => {
      setBusy(true);
      setError(null);
      setFile(null);
      try {
        const response = await api.remote.listFiles(session.session_id, target);
        const result = response.result;
        setListing(result);
        setPath(result.path);
        if (!writePath) setWritePath(result.path ? `${result.path}\\new-file.txt` : "");
      } catch (caught) {
        setListing(null);
        setError(errorText(caught));
      } finally {
        setBusy(false);
      }
    },
    [session.session_id, writePath],
  );

  useEffect(() => {
    void load("");
    // Load the configured roots once when the workspace opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [session.session_id]);

  const openFile = async (target: string) => {
    setReading(true);
    setError(null);
    setWriteMessage(null);
    try {
      const response = await api.remote.readFile(session.session_id, target);
      const result = response.result;
      const text = result.encoding === "base64" ? "(binary file — content not displayed)" : result.text ?? "";
      setFile({ path: result.path, text, size: result.size, truncated: result.truncated });
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setReading(false);
    }
  };

  const writeFile = async () => {
    if (!writePath.trim()) return;
    setBusy(true);
    setError(null);
    setWriteMessage(null);
    try {
      const payload = await api.remote.writeFile(session.session_id, writePath.trim(), utf8ToBase64(writeText));
      const result = payload.result as { path?: string; size?: number };
      setWriteMessage(`Wrote ${formatBytes(result.size ?? writeText.length)} to ${result.path ?? writePath.trim()}`);
      await load(listing?.path ?? "");
    } catch (caught) {
      setError(errorText(caught));
    } finally {
      setBusy(false);
    }
  };

  const parent = listing?.parent ?? null;

  return (
    <Panel
      title="File browser"
      subtitle={`Session ${session.session_id} · access is confined to the agent's configured roots`}
      actions={
        <button type="button" className="btn btn-danger" onClick={onStop}>
          <CircleStop className="h-3.5 w-3.5" /> End session
        </button>
      }
    >
      <div className="space-y-4">
        {error && (
          <InlineNotice tone="rose" title="File operation refused">
            {error}
          </InlineNotice>
        )}
        {writeMessage && (
          <InlineNotice tone="emerald" title="File written">
            {writeMessage}
          </InlineNotice>
        )}

        <form
          onSubmit={(event) => {
            event.preventDefault();
            void load(path);
          }}
          className="flex flex-wrap items-center gap-2"
        >
          <div className="relative min-w-[240px] flex-1">
            <Folder className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              className="input pl-9 font-mono"
              placeholder="Leave empty for the first configured root"
              value={path}
              onChange={(event) => setPath(event.target.value)}
              maxLength={1024}
            />
          </div>
          <button type="submit" className="btn btn-secondary" disabled={busy}>
            <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} /> List
          </button>
          {parent && (
            <button type="button" className="btn btn-ghost" onClick={() => void load(parent)}>
              Up one level
            </button>
          )}
        </form>

        {listing && (
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-500">
            <Badge tone="cyan">{listing.path || "root"}</Badge>
            <span>
              roots: {listing.roots.length > 0 ? listing.roots.join(" · ") : "none configured"}
            </span>
            {listing.truncated && <Badge tone="amber">listing truncated</Badge>}
          </div>
        )}

        <div className="grid gap-4 xl:grid-cols-2">
          <div className="rounded-xl border border-white/[0.06] bg-black/25">
            {!listing ? (
              <div className="p-6 text-center text-xs text-slate-500">
                {busy ? "Reading directory…" : "Choose a path and list it to browse files."}
              </div>
            ) : listing.entries.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-500">This directory is empty.</div>
            ) : (
              <div className="max-h-[24rem] overflow-auto">
                <table className="table">
                  <tbody>
                    {listing.entries.map((entry) => (
                      <tr key={entry.path}>
                        <td className="w-8">
                          {entry.type === "directory" ? (
                            <Folder className="h-4 w-4 text-amber-300" />
                          ) : (
                            <FileIcon className="h-4 w-4 text-slate-400" />
                          )}
                        </td>
                        <td>
                          <button
                            type="button"
                            className="text-left font-medium text-slate-100 hover:text-cyan-200"
                            onClick={() =>
                              entry.type === "directory" ? void load(entry.path) : void openFile(entry.path)
                            }
                          >
                            {entry.name}
                          </button>
                          <p className="mono text-[10px] text-slate-500">{entry.path}</p>
                        </td>
                        <td className="whitespace-nowrap text-right text-slate-500">
                          {entry.type === "directory" ? "dir" : formatBytes(entry.size)}
                          {entry.modified_at && (
                            <p className="text-[10px]">{formatDateTime(entry.modified_at)}</p>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="rounded-xl border border-white/[0.06] bg-black/25 p-3">
            {reading ? (
              <LoadingBlock label="Reading file…" />
            ) : file ? (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="mono break-all text-[11px] text-slate-300">{file.path}</p>
                  <div className="flex items-center gap-1">
                    {file.truncated && <Badge tone="amber">truncated</Badge>}
                    <Badge tone="slate">{formatBytes(file.size)}</Badge>
                  </div>
                </div>
                <MonoBlock className="max-h-[20rem]">{file.text || "(empty file)"}</MonoBlock>
              </div>
            ) : (
              <div className="flex h-full min-h-[10rem] flex-col items-center justify-center gap-1 text-center">
                <FileIcon className="h-5 w-5 text-slate-500" />
                <p className="text-xs text-slate-400">Select a text file to view it.</p>
                <p className="text-[10px] text-slate-600">Binary files and oversized reads are labelled, not rendered.</p>
              </div>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
          <p className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            <Upload className="h-3.5 w-3.5" /> Write a UTF-8 text file
          </p>
          <div className="mt-2 grid gap-2 lg:grid-cols-[1fr_1.5fr_auto]">
            <input
              className="input font-mono"
              placeholder="Target path"
              value={writePath}
              onChange={(event) => setWritePath(event.target.value)}
              maxLength={1024}
            />
            <textarea
              className="textarea min-h-[4.5rem] font-mono"
              placeholder="File content"
              value={writeText}
              onChange={(event) => setWriteText(event.target.value)}
            />
            <button type="button" className="btn btn-primary self-start" onClick={() => void writeFile()} disabled={busy || !writePath.trim()}>
              <Save className="h-3.5 w-3.5" /> Write
            </button>
          </div>
          <p className="mt-2 flex items-center gap-1.5 text-[10px] leading-relaxed text-amber-200/60">
            <ShieldCheck className="h-3 w-3" /> Every write is audited and still subject to the agent's path jail. The
            remote file browser cannot escape the configured roots.
          </p>
        </div>
      </div>
    </Panel>
  );
}
