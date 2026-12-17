import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { api, apiUrl, isAbortError } from "../services/api";
import type { WsEnvelope } from "../types/api";

export type SocketState = "connecting" | "open" | "reconnecting" | "closed";

type Listener = (message: WsEnvelope) => void;

interface DashboardSocketValue {
  state: SocketState;
  onlinePeers: string[];
  lastMessageAt: number | null;
  subscribe: (listener: Listener) => () => void;
  reconnect: () => void;
}

const DashboardSocketContext = createContext<DashboardSocketValue | null>(null);

function websocketUrl(ticket: string): string {
  const configured = import.meta.env.VITE_WS_URL as string | undefined;
  const base =
    configured && configured.trim()
      ? configured.trim()
      : (() => {
          const absoluteApi = import.meta.env.VITE_API_BASE_URL as string | undefined;
          if (absoluteApi && /^https?:\/\//i.test(absoluteApi)) {
            return `${absoluteApi.replace(/^http/i, "ws").replace(/\/+$/, "")}/ws/dashboard`;
          }
          const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
          return `${protocol}//${window.location.host}/ws/dashboard`;
        })();
  const url = new URL(base);
  url.searchParams.set("ticket", ticket);
  return url.toString();
}

export function DashboardSocketProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<SocketState>("connecting");
  const [onlinePeers, setOnlinePeers] = useState<string[]>([]);
  const [lastMessageAt, setLastMessageAt] = useState<number | null>(null);
  const listeners = useRef(new Set<Listener>());
  const reconnectSignal = useRef(0);
  const [generation, setGeneration] = useState(0);

  const subscribe = useCallback((listener: Listener) => {
    listeners.current.add(listener);
    return () => {
      listeners.current.delete(listener);
    };
  }, []);

  const reconnect = useCallback(() => {
    reconnectSignal.current += 1;
    setGeneration((value) => value + 1);
  }, []);

  useEffect(() => {
    let disposed = false;
    let socket: WebSocket | null = null;
    let timer: number | undefined;
    let attempt = 0;

    const scheduleReconnect = () => {
      if (disposed) return;
      setState("reconnecting");
      const delay = Math.min(15000, 1000 * 2 ** attempt) + Math.floor(Math.random() * 400);
      attempt += 1;
      timer = window.setTimeout(() => void open(), delay);
    };

    const open = async () => {
      if (disposed) return;
      setState(attempt === 0 ? "connecting" : "reconnecting");
      let ticket: string;
      try {
        const issued = await api.auth.wsTicket();
        ticket = issued.ticket;
      } catch (error) {
        if (isAbortError(error) || disposed) return;
        scheduleReconnect();
        return;
      }
      if (disposed) return;

      let next: WebSocket;
      try {
        next = new WebSocket(websocketUrl(ticket));
      } catch {
        scheduleReconnect();
        return;
      }
      socket = next;

      next.onopen = () => {
        if (disposed) {
          next.close();
          return;
        }
        attempt = 0;
        setState("open");
      };

      next.onmessage = (event: MessageEvent<string>) => {
        let message: WsEnvelope;
        try {
          message = JSON.parse(event.data) as WsEnvelope;
        } catch {
          return;
        }
        if (!message || typeof message.type !== "string") return;
        if (message.type === "ping") {
          if (next.readyState === WebSocket.OPEN) next.send(JSON.stringify({ type: "ping" }));
          return;
        }
        if (message.type === "hello.ack") {
          const data = message.data as { online_peers?: string[] } | null;
          if (Array.isArray(data?.online_peers)) setOnlinePeers(data.online_peers);
        }
        if (message.type === "presence") {
          const data = message.data as { device_id?: string; status?: string } | null;
          if (data?.device_id) {
            setOnlinePeers((current) => {
              if (data.status === "online") {
                return current.includes(data.device_id!) ? current : [...current, data.device_id!];
              }
              return current.filter((id) => id !== data.device_id);
            });
          }
        }
        setLastMessageAt(Date.now());
        for (const listener of listeners.current) {
          try {
            listener(message);
          } catch {
            // A page listener must never break the socket loop.
          }
        }
      };

      next.onclose = () => {
        if (disposed) return;
        setState("reconnecting");
        scheduleReconnect();
      };

      next.onerror = () => {
        // onclose always follows; reconnection is handled there.
      };
    };

    void open();

    return () => {
      disposed = true;
      if (timer !== undefined) window.clearTimeout(timer);
      if (socket && socket.readyState <= WebSocket.OPEN) {
        socket.onclose = null;
        try {
          socket.close(1000, "dashboard unmounted");
        } catch {
          // ignore
        }
      }
      setState("closed");
    };
  }, [generation]);

  const value = useMemo<DashboardSocketValue>(
    () => ({ state, onlinePeers, lastMessageAt, subscribe, reconnect }),
    [state, onlinePeers, lastMessageAt, subscribe, reconnect],
  );

  return <DashboardSocketContext.Provider value={value}>{children}</DashboardSocketContext.Provider>;
}

export function useDashboardSocket(): DashboardSocketValue {
  const value = useContext(DashboardSocketContext);
  if (!value) throw new Error("useDashboardSocket must be used inside DashboardSocketProvider");
  return value;
}

export function useDashboardEvent(
  types: string[] | null,
  handler: (message: WsEnvelope) => void,
): void {
  const { subscribe } = useDashboardSocket();
  const handlerRef = useRef(handler);
  handlerRef.current = handler;
  const key = types ? types.join("|") : "*";

  useEffect(() => {
    const wanted = key === "*" ? null : new Set(key.split("|"));
    return subscribe((message) => {
      if (wanted && !wanted.has(message.type)) return;
      handlerRef.current(message);
    });
  }, [subscribe, key]);
}

export { websocketUrl as buildDashboardWebsocketUrl, apiUrl };
