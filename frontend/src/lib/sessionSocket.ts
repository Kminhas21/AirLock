// sessionSocket.ts — the Session tab's socket lifecycle, free of React so it can be unit-tested with a fake WebSocket
// (hooks/useWebSocket.ts only wires it to the store).
//
// - Incoming frames are parsed defensively and dispatched via routeEvent.
// - The server closes the socket after every finished session (one socket = one session): that close is expected.
// - A close with NO preceding terminal event (session_complete / error) is a drop: `onDropMidSession` fires (B14: the UI must
//   stop "Running..." and disable stale Approve/Deny buttons), then it reconnects with backoff.
// - send() returns whether the frame went out, so a caller never assumes a run started on a closed socket.
// - Operator sign-in (review B6, identity mode), through the optional `auth` (lib/sessionAuth): its frames (the stored credential)
//   go out FIRST on open, auth_ok / auth_error are consumed before routing, and a close it reads as a refusal stops reconnecting
//   and is reported via `onAuthRefused` (until credentialChanged() re-opens the socket). Legacy build-time token mode: the auth
//   object is created in legacy mode and does nothing, so the socket behaves exactly as without one.
// - A running session stopped by the server because its operator was revoked or changed (refusal "revoked", ws-revocation) is a
//   refusal too (shown, no reconnect) and also reported via `onSessionRevoked` (the store ends the run and disables its pending node).

import type { ClientMessage } from "../types/contracts";
import { createBackoff, type Backoff } from "./backoff";
import { planReconnect, type ConnectionStatus } from "./reconnect";
import { routeEvent, type EventHandlers } from "./routeEvent";
import type { CredentialChange } from "./credential";
import type { SessionAuth, SessionRefusal } from "./sessionAuth";

// WebSocket readyState values (not read from the global, which does not exist under node)
const CONNECTING = 0;
const OPEN = 1;
const CLOSED = 3;

export interface SocketLike {
  readyState: number;
  send(data: string): void;
  close(): void;
  onopen: (() => void) | null;
  onmessage: ((e: { data: unknown }) => void) | null;
  onclose: ((e?: { code?: number }) => void) | null;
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
  /** Identity-mode sign-in on /ws (review B6). Omitted: no auth frames, every close follows the reconnect plan. */
  auth?: SessionAuth;
  /** The current refusal (null once a credential change clears it). */
  onAuthRefused?: (refusal: SessionRefusal | null) => void;
  /** The server stopped the running session: its operator was revoked or changed (refusal "revoked"). */
  onSessionRevoked?: () => void;
}

export function createSessionSocket(deps: SessionSocketDeps) {
  const backoff = deps.backoff ?? createBackoff();
  let ws: SocketLike | null = null;
  let timer: number | null = null;
  // True once a terminal event arrived: the server closing the socket is then expected.
  let sessionEnded = false;
  let disposed = false;
  // True while auth.onMessage runs: its own creds.clear() (a rejected credential) notifies the store's subscribers synchronously,
  // and that is not a sign-in by the user (re-opening here would swallow the "unauthorized" refusal and reconnect with nothing).
  let inAuthMessage = false;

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
    deps.auth?.connecting(); // a socket that closes before it opens must not inherit the last connection's auth_error
    if (ws) {
      // a replaced (closing / closed) socket must never report again
      ws.onopen = ws.onmessage = ws.onclose = ws.onerror = null;
    }
    const sock = deps.makeSocket(deps.url);
    ws = sock;

    sock.onopen = () => {
      backoff.reset();
      sessionEnded = false;
      for (const frame of deps.auth?.openFrames() ?? []) sock.send(frame); // the credential is the FIRST frame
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
      if (deps.auth) {
        inAuthMessage = true;
        try {
          if (deps.auth.onMessage(data)) return; // auth_ok / auth_error: not session events
        } finally {
          inAuthMessage = false;
        }
      }
      routeEvent(data, handlers);
    };

    sock.onclose = (ev) => {
      if (sock !== ws || disposed) return; // a stale socket (replaced or disposed)
      const refused = deps.auth ? deps.auth.onClose(ev?.code ?? 1006) : null;
      if (refused !== null) {
        // no reconnect loop against a server that wants a (different) credential; credentialChanged() re-opens.
        // Not a drop: the refusal is shown instead, and a Run sent before the verdict is ended.
        deps.onAuthRefused?.(refused);
        if (refused === "revoked") deps.onSessionRevoked?.();
        deps.handlers.setIsRunning(false);
        deps.onStatus("disconnected");
        return;
      }
      if (!sessionEnded) deps.onDropMidSession();
      const plan = planReconnect({ sessionEnded, backoff });
      deps.onStatus(plan.status);
      timer = deps.schedule(() => {
        timer = null;
        connect();
      }, plan.delayMs);
    };

    sock.onerror = () => {
      if (sock !== ws || disposed) return;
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

  /** Sign-in / sign-out / switch on the Inbox tab: re-open the socket when the stored credential is not the one it opened with
   *  (a socket opened during a sign-out would otherwise carry the next Run with NO credential and be refused), or it was refused. */
  function credentialChanged(change?: CredentialChange): void {
    const auth = deps.auth;
    if (disposed || !auth || inAuthMessage) return;
    // The Inbox socket (open at the same time) was told first that the operator was revoked. This socket is signed in as that
    // operator, so the server is sending it the same verdict: wait for it ("revoked"), or the run would end as a lost connection. The same while it is closing: it has just been told.
    if (change === "rejected" && auth.operator() !== null && ws && ws.readyState !== CLOSED) return;
    if (auth.refusal() === null && !auth.credentialChanged()) return;
    auth.clearRefusal();
    deps.onAuthRefused?.(null);
    if (timer !== null) {
      deps.cancel(timer);
      timer = null;
    }
    if (ws && ws.readyState !== CLOSED) {
      ws.close(); // onclose decides (refused => sign-in state; otherwise the usual reconnect)
      return;
    }
    connect();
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

  return { connect, send, dispose, credentialChanged };
}
