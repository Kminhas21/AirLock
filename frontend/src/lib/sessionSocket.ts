// sessionSocket.ts — the Session tab's socket lifecycle, free of React so it can be unit-tested with a fake WebSocket
// (hooks/useWebSocket.ts only wires it to the store).
//
// - Incoming frames are parsed defensively and dispatched via routeEvent.
// - The server closes the socket after every finished session (one socket = one session): that close is expected.
// - A close with NO preceding terminal event (session_complete / error) is a drop: `onDropMidSession` fires (B14: the UI must
//   stop "Running..." and disable stale Approve/Deny buttons), then it reconnects with backoff.
// - send() returns whether the frame went out, so a caller never assumes a run started on a closed socket.

import type { ClientMessage } from "../types/contracts";
import { createBackoff, type Backoff } from "./backoff";
import { planReconnect, type ConnectionStatus } from "./reconnect";
import { routeEvent, type EventHandlers } from "./routeEvent";

// WebSocket readyState values (not read from the global, which does not exist under node)
const CONNECTING = 0;
const OPEN = 1;

export interface SocketLike {
  readyState: number;
  send(data: string): void;
  close(): void;
  onopen: (() => void) | null;
  onmessage: ((e: { data: unknown }) => void) | null;
  onclose: (() => void) | null;
  onerror: (() => void) | null;
}

export interface SessionSocketDeps {
  url: string;
  makeSocket: (url: string) => SocketLike;
  handlers: EventHandlers;
  onStatus: (status: ConnectionStatus) => void;
  onDropMidSession: () => void;
  schedule: (fn: () => void, ms: number) => number;
  cancel: (id: number) => void;
  backoff?: Backoff;
}

export function createSessionSocket(deps: SessionSocketDeps) {
  const backoff = deps.backoff ?? createBackoff();
  let ws: SocketLike | null = null;
  let timer: number | null = null;
  // True once a terminal event arrived: the server closing the socket is then expected.
  let sessionEnded = false;
  let disposed = false;

  const handlers: EventHandlers = {
    ...deps.handlers,
    setIsRunning: (running) => {
      if (!running) sessionEnded = true;
      deps.handlers.setIsRunning(running);
    },
  };

  function connect(): void {
    if (disposed) return;
    if (ws && (ws.readyState === OPEN || ws.readyState === CONNECTING)) return;
    const sock = deps.makeSocket(deps.url);
    ws = sock;

    sock.onopen = () => {
      backoff.reset();
      sessionEnded = false;
      deps.onStatus("connected");
    };

    sock.onmessage = (event) => {
      let data: unknown;
      try {
        data = JSON.parse(event.data as string);
      } catch {
        console.warn("[WS] Ignoring non-JSON message");
        return;
      }
      routeEvent(data, handlers);
    };

    sock.onclose = () => {
      if (!sessionEnded) deps.onDropMidSession();
      const plan = planReconnect({ sessionEnded, backoff });
      deps.onStatus(plan.status);
      timer = deps.schedule(() => {
        timer = null;
        connect();
      }, plan.delayMs);
    };

    sock.onerror = () => {
      sock.close();
    };
  }

  function send(message: ClientMessage): boolean {
    if (ws?.readyState === OPEN) {
      ws.send(JSON.stringify(message));
      // A run started on a socket that already carried a terminal event (Run clicked before the server's close landed): a close
      // without a NEW terminal event is a drop again, or "Running..." would stick.
      if (message.event === "start_task") sessionEnded = false;
      return true;
    }
    console.warn("[WS] Cannot send — not connected.");
    return false;
  }

  function dispose(): void {
    disposed = true;
    if (timer !== null) {
      deps.cancel(timer);
      timer = null;
    }
    if (ws) {
      ws.onclose = null; // no reconnect on intentional close
      ws.close();
      ws = null;
    }
  }

  return { connect, send, dispose };
}
