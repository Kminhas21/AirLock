// useWebSocket.ts — React hook that manages the WebSocket connection.
//
// - URL comes from VITE_SENTINEL_WS_URL (default ws://localhost:8080/ws), with
//   optional VITE_SENTINEL_WS_TOKEN appended as ?token=.
// - Incoming messages are parsed defensively and dispatched via lib/routeEvent.
// - Reconnects with exponential, capped, jittered backoff (reset on open).
// - Exposes send() for client messages (approve/deny, start_task).
// - Identity mode (no build-time token; review B6): the operator credential the Inbox holds is sent as the FIRST frame
//   (lib/sessionAuth). A refusal (auth_error, or 1008 before auth_ok) stops reconnecting and is exposed as `authRefused`
//   until the credential changes (sign in on the Inbox tab).

import { useEffect, useRef, useState, useCallback } from "react";
import { useSessionStore } from "../stores/sessionStore";
import type { ClientMessage } from "../types/contracts";
import { buildWsUrl, sameOriginWsUrl } from "../lib/wsUrl";
import { createBackoff } from "../lib/backoff";
import { planReconnect, type ConnectionStatus } from "../lib/reconnect";
import { routeEvent, type EventHandlers } from "../lib/routeEvent";
import { operatorCredentials } from "../lib/credential";
import { createSessionAuth, type SessionRefusal } from "../lib/sessionAuth";

/** Legacy build-time token mode: ?token= in the URL, no auth frame, no sign-in state (unchanged). */
const LEGACY_MODE = Boolean(import.meta.env.VITE_SENTINEL_WS_TOKEN);

const WS_URL = buildWsUrl({
  // explicit build-time URL wins; a production build served by the backend itself uses the page's own origin; dev falls back to localhost:8080
  url: import.meta.env.VITE_SENTINEL_WS_URL || sameOriginWsUrl("/ws", import.meta.env.PROD, typeof window !== "undefined" ? window.location : null) || undefined,
  token: import.meta.env.VITE_SENTINEL_WS_TOKEN,
});

export function useWebSocket(url: string = WS_URL) {
  const [status, setStatus] = useState<ConnectionStatus>("disconnected");
  const [authRefused, setAuthRefused] = useState<SessionRefusal | null>(null);
  const authRef = useRef(createSessionAuth(LEGACY_MODE, operatorCredentials));

  const wsRef = useRef<WebSocket | null>(null);
  const reconnectTimeoutRef = useRef<number | null>(null);
  const backoffRef = useRef(createBackoff());
  // True once a terminal event (session_complete / error) arrived: the server closing the socket is then expected.
  const sessionEndedRef = useRef(false);
  // Holds the latest connect function so onclose can call it without
  // referencing the const being defined (avoids use-before-declare).
  const connectRef = useRef<() => void>(() => {});

  const handleReasoningEvent = useSessionStore((s) => s.handleReasoningEvent);
  const handleToolPendingEvent = useSessionStore((s) => s.handleToolPendingEvent);
  const handleToolResolvedEvent = useSessionStore((s) => s.handleToolResolvedEvent);
  const handleDriftUpdateEvent = useSessionStore((s) => s.handleDriftUpdateEvent);
  const handleAlignmentAlertEvent = useSessionStore((s) => s.handleAlignmentAlertEvent);
  const setIsRunning = useSessionStore((s) => s.setIsRunning);

  const connect = useCallback(() => {
    const state = wsRef.current?.readyState;
    if (state === WebSocket.OPEN || state === WebSocket.CONNECTING) return;

    const handlers: EventHandlers = {
      onReasoning: handleReasoningEvent,
      onToolPending: handleToolPendingEvent,
      onToolResolved: handleToolResolvedEvent,
      onDriftUpdate: handleDriftUpdateEvent,
      onAlignmentAlert: handleAlignmentAlertEvent,
      setIsRunning: (running) => {
        if (!running) sessionEndedRef.current = true;
        setIsRunning(running);
      },
      onError: (message) => console.error("[WS] Server error:", message),
      onUnknown: (data) => console.warn("[WS] Unknown event:", data),
    };

    authRef.current.connecting(); // a socket that closes before it opens must not inherit the last connection's auth_error
    const ws = new WebSocket(url);
    wsRef.current = ws;

    ws.onopen = () => {
      backoffRef.current.reset();
      sessionEndedRef.current = false;
      for (const frame of authRef.current.openFrames()) ws.send(frame);
      setStatus("connected");
    };

    ws.onmessage = (event) => {
      let data: unknown;
      try {
        data = JSON.parse(event.data as string);
      } catch {
        console.warn("[WS] Ignoring non-JSON message");
        return;
      }
      if (authRef.current.onMessage(data)) return;
      routeEvent(data, handlers);
    };

    ws.onclose = (ev) => {
      const refused = authRef.current.onClose(ev.code);
      if (refused !== null) {
        // no reconnect loop against a server that wants a (different) credential; a credential change reconnects
        setAuthRefused(refused);
        setIsRunning(false);
        setStatus("disconnected");
        return;
      }
      const plan = planReconnect({ sessionEnded: sessionEndedRef.current, backoff: backoffRef.current });
      setStatus(plan.status);
      reconnectTimeoutRef.current = window.setTimeout(() => connectRef.current(), plan.delayMs);
    };

    ws.onerror = () => {
      ws.close();
    };
  }, [
    url,
    handleReasoningEvent,
    handleToolPendingEvent,
    handleToolResolvedEvent,
    handleDriftUpdateEvent,
    handleAlignmentAlertEvent,
    setIsRunning,
  ]);

  useEffect(() => {
    connectRef.current = connect;
  }, [connect]);

  const send = useCallback((message: ClientMessage) => {
    if (wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify(message));
    } else {
      console.warn("[WS] Cannot send — not connected.");
    }
  }, []);

  // Sign-in / sign-out / switch on the Inbox tab: the socket is re-opened whenever the stored credential is not the one it opened
  // with (a socket opened during a sign-out would otherwise carry the next Run with NO credential and be refused), or it was refused.
  useEffect(() => {
    if (LEGACY_MODE) return;
    return operatorCredentials.subscribe(() => {
      const auth = authRef.current;
      if (auth.refusal() === null && !auth.credentialChanged()) return;
      auth.clearRefusal();
      setAuthRefused(null);
      if (reconnectTimeoutRef.current !== null) {
        clearTimeout(reconnectTimeoutRef.current);
        reconnectTimeoutRef.current = null;
      }
      if (wsRef.current && wsRef.current.readyState !== WebSocket.CLOSED) {
        wsRef.current.close(); // onclose decides (refused => sign-in state; otherwise the usual reconnect)
        return;
      }
      connectRef.current();
    });
  }, []);

  useEffect(() => {
    connect();
    return () => {
      if (reconnectTimeoutRef.current !== null) {
        clearTimeout(reconnectTimeoutRef.current);
        reconnectTimeoutRef.current = null;
      }
      if (wsRef.current) {
        wsRef.current.onclose = null; // no reconnect on intentional close
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [connect]);

  return { connected: status === "connected", reconnecting: status === "reconnecting", send, authRefused };
}
