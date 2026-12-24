// useWebSocket.ts — React hook that manages the Session tab's WebSocket connection.
//
// - URL comes from VITE_SENTINEL_WS_URL (default ws://localhost:8080/ws), with
//   optional VITE_SENTINEL_WS_TOKEN appended as ?token=.
// - The socket lifecycle (parsing, routing, reconnect with backoff, drop detection, operator sign-in) lives in
//   lib/sessionSocket.ts, which is unit-tested; this hook only wires it to the store.
// - Server errors and failed endings go to the store's sessionError (shown by SessionError, role=alert), not only the console (B14).
// - An error / failed ending, or a drop mid-session, ends the run in the UI and disables the stale pending node's buttons (B14).
// - Exposes send() (returns whether the frame went out) for client messages (approve/deny, start_task).
// - Identity mode (no build-time token; review B6): the operator credential the Inbox holds is sent as the FIRST frame
//   (lib/sessionAuth via sessionSocket). A refusal (auth_error, or 1008 before auth_ok) stops reconnecting and is exposed as
//   `authRefused` until the credential changes (sign in on the Inbox tab), which re-opens the socket. A running session the server
//   stopped because its operator was revoked or changed is refusal "revoked" (ws-revocation); the store ends that run.

import { useEffect, useRef, useState, useCallback } from "react";
import { useSessionStore } from "../stores/sessionStore";
import type { ClientMessage } from "../types/contracts";
import { buildWsUrl, sameOriginWsUrl } from "../lib/wsUrl";
import type { ConnectionStatus } from "../lib/reconnect";
import { createSessionSocket, type SocketLike } from "../lib/sessionSocket";
import { operatorCredentials } from "../lib/credential";
import { createSessionAuth, type SessionRefusal } from "../lib/sessionAuth";

/** Legacy build-time token mode: ?token= in the URL, no auth frame, no sign-in state (unchanged). */
const LEGACY_MODE = Boolean(import.meta.env.VITE_SENTINEL_WS_TOKEN);

export const WS_URL = buildWsUrl({
  // explicit build-time URL wins; a production build served by the backend itself uses the page's own origin; dev falls back to localhost:8080
  url: import.meta.env.VITE_SENTINEL_WS_URL || sameOriginWsUrl("/ws", import.meta.env.PROD, typeof window !== "undefined" ? window.location : null) || undefined,
  token: import.meta.env.VITE_SENTINEL_WS_TOKEN,
});

export function useWebSocket(url: string = WS_URL) {
  const [status, setStatus] = useState<ConnectionStatus>("disconnected");
  const [authRefused, setAuthRefused] = useState<SessionRefusal | null>(null);
  const socketRef = useRef<ReturnType<typeof createSessionSocket> | null>(null);

  const handleReasoningEvent = useSessionStore((s) => s.handleReasoningEvent);
  const handleToolPendingEvent = useSessionStore((s) => s.handleToolPendingEvent);
  const handleToolResolvedEvent = useSessionStore((s) => s.handleToolResolvedEvent);
  const handleDriftUpdateEvent = useSessionStore((s) => s.handleDriftUpdateEvent);
  const handleAlignmentAlertEvent = useSessionStore((s) => s.handleAlignmentAlertEvent);
  const setIsRunning = useSessionStore((s) => s.setIsRunning);
  const setSessionNote = useSessionStore((s) => s.setSessionNote);
  const endSessionWithError = useSessionStore((s) => s.endSessionWithError);
  const markConnectionLost = useSessionStore((s) => s.markConnectionLost);
  const markSessionRevoked = useSessionStore((s) => s.markSessionRevoked);

  useEffect(() => {
    const socket = createSessionSocket({
      url,
      makeSocket: (u) => new WebSocket(u) as unknown as SocketLike,
      handlers: {
        onReasoning: handleReasoningEvent,
        onToolPending: handleToolPendingEvent,
        onToolResolved: handleToolResolvedEvent,
        onDriftUpdate: handleDriftUpdateEvent,
        onAlignmentAlert: handleAlignmentAlertEvent,
        setIsRunning,
        onError: (message) => {
          console.error("[WS] Server error:", message);
          endSessionWithError(message);
        },
        onNote: setSessionNote,
        onUnknown: (data) => console.warn("[WS] Unknown event:", data),
      },
      onStatus: setStatus,
      onDropMidSession: markConnectionLost,
      schedule: (fn, ms) => window.setTimeout(fn, ms),
      cancel: (id) => window.clearTimeout(id),
      auth: createSessionAuth(LEGACY_MODE, operatorCredentials),
      onAuthRefused: setAuthRefused,
      onSessionRevoked: markSessionRevoked,
    });
    socketRef.current = socket;
    socket.connect();
    // Sign-in / sign-out / switch on the Inbox tab: the socket is re-opened when the stored credential is not the one it opened
    // with, or it was refused (legacy mode: nothing to do).
    const unsubscribe = LEGACY_MODE ? () => {} : operatorCredentials.subscribe((change) => socket.credentialChanged(change));
    return () => {
      unsubscribe();
      socket.dispose();
      setAuthRefused(null); // a re-created socket reports its own refusal
      if (socketRef.current === socket) socketRef.current = null;
    };
  }, [
    url,
    setSessionNote,
    handleReasoningEvent,
    handleToolPendingEvent,
    handleToolResolvedEvent,
    handleDriftUpdateEvent,
    handleAlignmentAlertEvent,
    setIsRunning,
    endSessionWithError,
    markConnectionLost,
    markSessionRevoked,
  ]);

  const send = useCallback((message: ClientMessage): boolean => socketRef.current?.send(message) ?? false, []);

  return { connected: status === "connected", reconnecting: status === "reconnecting", send, authRefused };
}
