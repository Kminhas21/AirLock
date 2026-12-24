// sessionAuth.ts — operator sign-in for the Session tab's /ws socket (the built-in demo agent; review B6).
//
// Identity mode (no build-time VITE_SENTINEL_WS_TOKEN): the server runs the demo agent only for a signed-in operator with role
// approver or admin. The credential is the one the Inbox already holds (lib/credential.ts, sessionStorage), sent as the FIRST
// FRAME {"event":"auth","token":...}; never in the URL. The server answers auth_ok, or auth_error + close 1008 (nothing at all
// when no credential arrived within its first-frame window). A server without an identity file skips the auth frame.
// Legacy mode (build-time token in the URL): nothing changes; no auth frame, a 1008 just reconnects as before.
// A session already running is stopped by the server when its operator is revoked or changed (ws-revocation): the same auth_error
// "unauthorized" + 1008 the Inbox gets, but AFTER auth_ok; that is reported as its own refusal, "revoked".
// Pure (no React, no WebSocket) so it can be unit-tested; useWebSocket drives it.

import { authFrame, type CredentialStore } from "./credential";

export type SessionRefusal = "signin_required" | "unauthorized" | "throttled" | "forbidden" | "revoked";

export interface SessionOperator {
  id: string;
  tenant: string;
  role: string;
}

export interface SessionAuth {
  /** Call when a new socket is created: forgets everything about the previous connection (it may close before it opens). */
  connecting(): void;
  /** Frames to send right after the socket opens (starts a fresh connection attempt). */
  openFrames(): string[];
  /** true when the message was an auth event (consumed here, not a session event). */
  onMessage(data: unknown): boolean;
  /** -> the refusal when this close means "sign-in needed / refused" (then: do NOT reconnect), else null. */
  onClose(code: number): SessionRefusal | null;
  refusal(): SessionRefusal | null;
  clearRefusal(): void;
  operator(): SessionOperator | null;
  /** true when the stored credential is not the one this connection opened with (sign-in / sign-out / switch on the Inbox tab):
   *  the socket must be re-opened, or its next frame (start_task) would be judged with the OLD credential (or none). */
  credentialChanged(): boolean;
}

const KNOWN: ReadonlySet<string> = new Set(["unauthorized", "throttled", "forbidden"]);

export function createSessionAuth(legacyMode: boolean, creds: CredentialStore): SessionAuth {
  let sentCredential = false;
  let usedCredential: string | null = null;
  let authOk: SessionOperator | null = null;
  let errorReason: SessionRefusal | null = null;
  let sawSessionEvent = false;
  let refused: SessionRefusal | null = null;
  const reset = () => {
    sentCredential = false;
    sawSessionEvent = false;
    authOk = null;
    errorReason = null;
  };
  return {
    connecting: reset,
    openFrames() {
      reset();
      if (legacyMode) return [];
      const cred = creds.get();
      usedCredential = cred;
      if (!cred) return [];
      sentCredential = true;
      return [JSON.stringify(authFrame(cred))];
    },
    onMessage(data) {
      if (legacyMode || typeof data !== "object" || data === null) return false;
      const d = data as { event?: unknown; reason?: unknown; principal?: unknown };
      if (d.event === "auth_ok") {
        const p = (d.principal ?? {}) as Record<string, unknown>;
        authOk = { id: String(p.id ?? ""), tenant: String(p.tenant ?? ""), role: String(p.role ?? "") };
        return true;
      }
      if (d.event === "auth_error") {
        const reason = typeof d.reason === "string" && KNOWN.has(d.reason) ? (d.reason as SessionRefusal) : "unauthorized";
        // a rejected credential must not be retried (throttle) nor kept; a viewer's valid credential stays for the Inbox.
        // Only the credential THIS connection sent: one signed in meanwhile (socket opened without it) was never judged.
        if (reason === "unauthorized" && sentCredential && creds.get() === usedCredential) creds.clear("rejected");
        // after auth_ok: this connection WAS signed in; the server stopped it because the operator was revoked or changed
        errorReason = authOk !== null ? "revoked" : reason;
        return true;
      }
      sawSessionEvent = true;
      return false;
    },
    onClose(code) {
      if (legacyMode) return null;
      const stored = creds.get();
      // signed in / switched while this socket was closing (the server's 1008 raced our own close): not a refusal of the
      // credential now stored; reconnect with it. (Our own clear() after "unauthorized" leaves null: that refusal stands.)
      if (stored !== null && stored !== usedCredential) return null;
      if (errorReason) {
        // "unauthorized" for a connection that sent no credential means "nobody signed in", not "credential rejected"
        refused = errorReason === "unauthorized" && !sentCredential ? "signin_required" : errorReason;
      } else if (code === 1008 && authOk === null && !sawSessionEvent && !sentCredential) {
        refused = "signin_required";     // nothing sent and the server's first-frame window ran out
      } else {
        // includes a 1008 before auth_ok after a credential WAS sent but no auth_error came (e.g. a first-frame timeout on a slow
        // link): the credential is kept and the usual backoff reconnect retries it
        return null;
      }
      return refused;
    },
    refusal: () => refused,
    clearRefusal() {
      refused = null;
      errorReason = null;
    },
    operator: () => authOk,
    credentialChanged: () => !legacyMode && creds.get() !== usedCredential,
  };
}

export function refusalMessage(r: SessionRefusal): string {
  switch (r) {
    case "forbidden":
      return "Your sign-in is a viewer. Running the demo agent needs an approver or admin operator.";
    case "throttled":
      return "Too many failed sign-ins from this address. Wait a minute, then sign in again on the Inbox tab.";
    case "unauthorized":
      return "Your credential was not accepted. Sign in again on the Inbox tab (an approver or admin operator).";
    case "revoked":
      return "Your operator access was revoked or changed while this session was open: the demo agent was stopped. Sign in again on the Inbox tab (an approver or admin operator), then run again.";
    default:
      return "This server requires a signed-in operator (approver or admin) to run the demo agent. Sign in on the Inbox tab.";
  }
}
