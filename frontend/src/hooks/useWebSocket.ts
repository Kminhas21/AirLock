// useWebSocket.ts — React hook that manages the Session tab's WebSocket connection.
//
// - URL comes from VITE_SENTINEL_WS_URL (default ws://localhost:8080/ws), with
//   optional VITE_SENTINEL_WS_TOKEN appended as ?token=.
// - The socket lifecycle (parsing, routing, reconnect with backoff, drop detection) lives in lib/sessionSocket.ts,
//   which is unit-tested; this hook only wires it to the store.
// - Server errors and failed endings go to the store's sessionError (shown by SessionError, role=alert), not only the console (B14).
// - An error / failed ending, or a drop mid-session, ends the run in the UI and disables the stale pending node's buttons (B14).
// - Exposes send() (returns whether the frame went out) for client messages (approve/deny, start_task).

import { useEffect, useRef, useState, useCallback } from "react";
import { useSessionStore } from "../stores/sessionStore";
import type { ClientMessage } from "../types/contracts";
import { buildWsUrl, sameOriginWsUrl } from "../lib/wsUrl";
import type { ConnectionStatus } from "../lib/reconnect";
import { createSessionSocket, type SocketLike } from "../lib/sessionSocket";

const WS_URL = buildWsUrl({
  // explicit build-time URL wins; a production build served by the backend itself uses the page's own origin; dev falls back to localhost:8080
  url: import.meta.env.VITE_SENTINEL_WS_URL || sameOriginWsUrl("/ws", import.meta.env.PROD, typeof window !== "undefined" ? window.location : null) || undefined,
  token: import.meta.env.VITE_SENTINEL_WS_TOKEN,
});

export function useWebSocket(url: string = WS_URL) {
  const [status, setStatus] = useState<ConnectionStatus>("disconnected");
  const socketRef = useRef<ReturnType<typeof createSessionSocket> | null>(null);

  const handleReasoningEvent = useSessionStore((s) => s.handleReasoningEvent);
  const handleToolPendingEvent = useSessionStore((s) => s.handleToolPendingEvent);
  const handleToolResolvedEvent = useSessionStore((s) => s.handleToolResolvedEvent);
  const handleDriftUpdateEvent = useSessionStore((s) => s.handleDriftUpdateEvent);
  const handleAlignmentAlertEvent = useSessionStore((s) => s.handleAlignmentAlertEvent);
  const setIsRunning = useSessionStore((s) => s.setIsRunning);
  const endSessionWithError = useSessionStore((s) => s.endSessionWithError);
  const markConnectionLost = useSessionStore((s) => s.markConnectionLost);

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
        onUnknown: (data) => console.warn("[WS] Unknown event:", data),
      },
      onStatus: setStatus,
      onDropMidSession: markConnectionLost,
      schedule: (fn, ms) => window.setTimeout(fn, ms),
      cancel: (id) => window.clearTimeout(id),
    });
    socketRef.current = socket;
    socket.connect();
    return () => {
      socket.dispose();
      if (socketRef.current === socket) socketRef.current = null;
    };
  }, [
    url,
    handleReasoningEvent,
    handleToolPendingEvent,
    handleToolResolvedEvent,
    handleDriftUpdateEvent,
    handleAlignmentAlertEvent,
    setIsRunning,
    endSessionWithError,
    markConnectionLost,
  ]);

  const send = useCallback((message: ClientMessage): boolean => socketRef.current?.send(message) ?? false, []);

  return { connected: status === "connected", reconnecting: status === "reconnecting", send };
}
