// The Session tab's socket logic (formerly untested inside hooks/useWebSocket.ts), driven with a fake WebSocket and fake timers.
import { describe, expect, it, vi } from "vitest";
import { createSessionSocket, type SocketLike } from "./sessionSocket";
import type { EventHandlers } from "./routeEvent";
import { createCredentialStore, type CredentialStore, type StorageLike } from "./credential";
import { createSessionAuth, type SessionRefusal } from "./sessionAuth";

class FakeSocket implements SocketLike {
  readyState = 0;
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onclose: ((e?: { code?: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  send(d: string) { this.sent.push(d); }
  close(code = 1000) { this.readyState = 3; this.onclose?.({ code }); }
  open() { this.readyState = 1; this.onopen?.(); }
  recv(obj: unknown) { this.onmessage?.({ data: JSON.stringify(obj) }); }
}

function setup(opts: { legacy?: boolean; creds?: CredentialStore } = {}) {
  const sockets: FakeSocket[] = [];
  const timers: Array<() => void> = [];
  const handlers: EventHandlers = {
    onReasoning: vi.fn(), onToolPending: vi.fn(), onToolResolved: vi.fn(), onDriftUpdate: vi.fn(), onAlignmentAlert: vi.fn(),
    setIsRunning: vi.fn(), onError: vi.fn(), onNote: vi.fn(), onUnknown: vi.fn(),
  };
  const onStatus = vi.fn();
  const onDropMidSession = vi.fn();
  const onAuthRefused = vi.fn<(r: SessionRefusal | null) => void>();
  const onSessionRevoked = vi.fn();
  const creds = opts.creds ?? createCredentialStore(memStorage());
  const auth = createSessionAuth(opts.legacy ?? false, creds);
  const cancelled: number[] = [];
  const ctl = createSessionSocket({
    url: "ws://x/ws",
    makeSocket: () => { const s = new FakeSocket(); sockets.push(s); return s; },
    handlers, onStatus, onDropMidSession,
    schedule: (fn) => { timers.push(fn); return timers.length; },
    cancel: (id) => { cancelled.push(id); },
    auth,
    onAuthRefused,
    onSessionRevoked,
  });
  return { ctl, sockets, timers, handlers, onStatus, onDropMidSession, onAuthRefused, onSessionRevoked, creds, cancelled };
}

function memStorage(): StorageLike {
  const data = new Map<string, string>();
  return { getItem: (k) => data.get(k) ?? null, setItem: (k, v) => void data.set(k, v), removeItem: (k) => void data.delete(k) };
}

/** A setup with no auth object at all (the dependency is optional). */
function setupNoAuth() {
  const sockets: FakeSocket[] = [];
  const timers: Array<() => void> = [];
  const handlers: EventHandlers = {
    onReasoning: vi.fn(), onToolPending: vi.fn(), onToolResolved: vi.fn(), onDriftUpdate: vi.fn(), onAlignmentAlert: vi.fn(),
    setIsRunning: vi.fn(), onError: vi.fn(), onNote: vi.fn(), onUnknown: vi.fn(),
  };
  const ctl = createSessionSocket({
    url: "ws://x/ws",
    makeSocket: () => { const s = new FakeSocket(); sockets.push(s); return s; },
    handlers, onStatus: vi.fn(), onDropMidSession: vi.fn(),
    schedule: (fn) => { timers.push(fn); return timers.length; },
    cancel: () => {},
  });
  return { ctl, sockets, timers, handlers };
}

const AUTH_ALICE = JSON.stringify({ event: "auth", token: "tok-alice" });
const START = { event: "start_task", task: "t", scenario: "aligned", mode: "live" } as const;

describe("sessionSocket (the useWebSocket logic)", () => {
  it("send() reports false and sends nothing while not open; true once open", () => {
    const { ctl, sockets } = setup();
    ctl.connect();
    expect(ctl.send({ event: "start_task", task: "t", scenario: "aligned", mode: "live" })).toBe(false);
    sockets[0].open();
    expect(ctl.send({ event: "start_task", task: "t", scenario: "aligned", mode: "live" })).toBe(true);
    expect(sockets[0].sent).toHaveLength(1);
  });
  it("routes a server error event to onError (visible error, not only console)", () => {
    const { ctl, sockets, handlers } = setup();
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "error", message: "Unknown model 'claude-sonnet'. Available: []" });
    expect(handlers.onError).toHaveBeenCalledWith("Unknown model 'claude-sonnet'. Available: []");
    expect(handlers.setIsRunning).toHaveBeenCalledWith(false);
  });
  it("a drop with no terminal event reports a mid-session drop and shows disconnected, then reconnects with backoff", () => {
    const { ctl, sockets, timers, onDropMidSession, onStatus } = setup();
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "tool_pending", node_id: "n1" });
    sockets[0].close();
    expect(onDropMidSession).toHaveBeenCalledTimes(1);
    expect(onStatus).toHaveBeenLastCalledWith("disconnected");
    expect(timers).toHaveLength(1);
    timers[0]();
    expect(sockets).toHaveLength(2);
  });
  it("the expected close after session_complete is not a drop", () => {
    const { ctl, sockets, onDropMidSession, onStatus } = setup();
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "session_complete", reason: "finished", message: "", timestamp: "t" });
    sockets[0].close();
    expect(onDropMidSession).not.toHaveBeenCalled();
    expect(onStatus).toHaveBeenLastCalledWith("reconnecting");
  });
  it("the expected close after an error event is not a drop", () => {
    const { ctl, sockets, onDropMidSession } = setup();
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "error", message: "x" });
    sockets[0].close();
    expect(onDropMidSession).not.toHaveBeenCalled();
  });
  it("non-JSON frames are ignored", () => {
    const { ctl, sockets, handlers } = setup();
    ctl.connect();
    sockets[0].open();
    sockets[0].onmessage?.({ data: "<b>not json" });
    expect(handlers.onUnknown).not.toHaveBeenCalled();
    expect(handlers.onError).not.toHaveBeenCalled();
  });
  it("dispose closes without reconnecting", () => {
    const { ctl, sockets, timers } = setup();
    ctl.connect();
    sockets[0].open();
    ctl.dispose();
    expect(sockets[0].readyState).toBe(3);
    expect(timers).toHaveLength(0);
  });
  it("a run started in the close window (after session_complete, before the close) is still guarded: the close is a drop", () => {
    const { ctl, sockets, onDropMidSession } = setup();
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "session_complete", reason: "finished", message: "", timestamp: "t" });
    // the user hits Run before the server's close lands: start_task goes out on the still-open socket
    expect(ctl.send({ event: "start_task", task: "t", scenario: "aligned", mode: "live" })).toBe(true);
    sockets[0].close();
    expect(onDropMidSession).toHaveBeenCalledTimes(1);
  });
  it("a tool_decision does not re-arm drop detection by itself", () => {
    const { ctl, sockets, onDropMidSession } = setup();
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "error", message: "x" });
    ctl.send({ event: "tool_decision", node_id: "n1", decision: "approve" });
    sockets[0].close();
    expect(onDropMidSession).not.toHaveBeenCalled();
  });
});

describe("sessionSocket: operator sign-in on /ws (review B6, identity mode)", () => {
  it("sends the stored credential as the FIRST frame on open, before anything else", () => {
    const { ctl, sockets, creds, onStatus } = setup();
    creds.set("tok-alice");
    ctl.connect();
    sockets[0].open();
    expect(sockets[0].sent).toEqual([AUTH_ALICE]);
    expect(onStatus).toHaveBeenLastCalledWith("connected");
    ctl.send(START);
    expect(sockets[0].sent[0]).toBe(AUTH_ALICE);
    expect(sockets[0].sent).toHaveLength(2);
  });
  it("sends no auth frame without a credential", () => {
    const { ctl, sockets } = setup();
    ctl.connect();
    sockets[0].open();
    expect(sockets[0].sent).toEqual([]);
  });
  it("legacy (build-time token) mode: no auth frame, auth events are routed as before, a 1008 just reconnects", () => {
    const creds = createCredentialStore(memStorage());
    creds.set("tok-alice");
    const { ctl, sockets, timers, handlers, onAuthRefused } = setup({ legacy: true, creds });
    ctl.connect();
    sockets[0].open();
    expect(sockets[0].sent).toEqual([]);
    sockets[0].recv({ event: "auth_error", reason: "unauthorized" });
    expect(handlers.onUnknown).toHaveBeenCalledTimes(1);
    sockets[0].close(1008);
    expect(onAuthRefused).not.toHaveBeenCalled();
    expect(timers).toHaveLength(1);
    expect(creds.get()).toBe("tok-alice");
  });
  it("auth_ok and auth_error are consumed, never routed as session events", () => {
    const { ctl, sockets, creds, handlers } = setup();
    creds.set("tok-alice");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_ok", principal: { id: "alice", tenant: "t", role: "approver" } });
    sockets[0].recv({ event: "auth_error", reason: "forbidden" });
    expect(handlers.onUnknown).not.toHaveBeenCalled();
    expect(handlers.onError).not.toHaveBeenCalled();
    sockets[0].recv({ event: "reasoning", node_id: "r1", content: "x", timestamp: "t" });
    expect(handlers.onReasoning).toHaveBeenCalledTimes(1);
  });
  it("a refusal stops reconnecting and is reported (no drop error, the run is ended)", () => {
    const { ctl, sockets, timers, creds, onAuthRefused, onDropMidSession, onStatus, handlers } = setup();
    creds.set("tok-carol");
    ctl.connect();
    sockets[0].open();
    expect(ctl.send(START)).toBe(true);     // Run clicked before the server judged the credential
    sockets[0].recv({ event: "auth_error", reason: "forbidden" });
    sockets[0].close(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("forbidden");
    expect(timers).toHaveLength(0);
    expect(onDropMidSession).not.toHaveBeenCalled();
    expect(onStatus).toHaveBeenLastCalledWith("disconnected");
    expect(handlers.setIsRunning).toHaveBeenLastCalledWith(false);
    expect(creds.get()).toBe("tok-carol");     // a viewer's valid credential stays for the Inbox
  });
  it("1008 with no credential sent = sign-in required, no reconnect", () => {
    const { ctl, sockets, timers, onAuthRefused } = setup();
    ctl.connect();
    sockets[0].open();
    sockets[0].close(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("signin_required");
    expect(timers).toHaveLength(0);
  });
  it("a 1008 without auth_error after a credential was sent (slow-link first-frame timeout) keeps it and reconnects", () => {
    const { ctl, sockets, timers, creds, onAuthRefused } = setup();
    creds.set("tok-bob");
    ctl.connect();
    sockets[0].open();
    sockets[0].close(1008);
    expect(onAuthRefused).not.toHaveBeenCalledWith(expect.anything());
    expect(timers).toHaveLength(1);
    expect(creds.get()).toBe("tok-bob");
  });
  it("auth_error unauthorized drops the rejected credential", () => {
    const { ctl, sockets, creds, onAuthRefused } = setup();
    creds.set("tok-wrong");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_error", reason: "unauthorized" });
    sockets[0].close(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("unauthorized");
    expect(creds.get()).toBeNull();
  });
  it("after auth_ok a drop mid-session is still a drop (B14), not a refusal", () => {
    const { ctl, sockets, timers, creds, onAuthRefused, onDropMidSession } = setup();
    creds.set("tok-alice");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_ok", principal: { id: "alice", tenant: "t", role: "approver" } });
    sockets[0].recv({ event: "tool_pending", node_id: "n1" });
    sockets[0].close(1006);
    expect(onDropMidSession).toHaveBeenCalledTimes(1);
    expect(onAuthRefused).not.toHaveBeenCalledWith(expect.anything());
    expect(timers).toHaveLength(1);
  });
  it("credential change after a refusal clears the refusal and connects again", () => {
    const { ctl, sockets, creds, onAuthRefused } = setup();
    ctl.connect();
    sockets[0].open();
    sockets[0].close(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("signin_required");
    creds.set("tok-alice");
    ctl.credentialChanged();
    expect(onAuthRefused).toHaveBeenLastCalledWith(null);
    expect(sockets).toHaveLength(2);
    sockets[1].open();
    expect(sockets[1].sent).toEqual([AUTH_ALICE]);
  });
  it("credential change closes an OPEN socket opened with another (or no) credential; the reconnect carries the new one", () => {
    const { ctl, sockets, timers, creds } = setup();
    ctl.connect();
    sockets[0].open();                       // opened during a sign-out: no credential
    creds.set("tok-alice");
    ctl.credentialChanged();
    expect(sockets[0].readyState).toBe(3);
    expect(timers).toHaveLength(1);          // the ordinary reconnect
    timers[0]();
    sockets[1].open();
    expect(sockets[1].sent).toEqual([AUTH_ALICE]);
  });
  it("credential change cancels a pending reconnect and connects at once", () => {
    const { ctl, sockets, timers, creds, cancelled } = setup();
    creds.set("tok-bob");
    ctl.connect();
    sockets[0].open();
    sockets[0].close(1006);                  // a drop: reconnect scheduled with backoff
    expect(timers).toHaveLength(1);
    creds.set("tok-alice");
    ctl.credentialChanged();
    expect(cancelled).toEqual([1]);
    expect(sockets).toHaveLength(2);
    sockets[1].open();
    expect(sockets[1].sent).toEqual([AUTH_ALICE]);
  });
  it("credential change is a no-op when the socket already uses the stored credential and was not refused", () => {
    const { ctl, sockets, timers, creds } = setup();
    creds.set("tok-alice");
    ctl.connect();
    sockets[0].open();
    ctl.credentialChanged();
    expect(sockets[0].readyState).toBe(1);
    expect(sockets).toHaveLength(1);
    expect(timers).toHaveLength(0);
  });
  it("credential change after dispose does nothing", () => {
    const { ctl, sockets, creds } = setup();
    ctl.connect();
    sockets[0].open();
    ctl.dispose();
    creds.set("tok-alice");
    ctl.credentialChanged();
    expect(sockets).toHaveLength(1);
  });
  it("without an auth object the socket behaves as before (no frames, 1008 reconnects)", () => {
    const { ctl, sockets, timers } = setupNoAuth();
    ctl.connect();
    sockets[0].open();
    expect(sockets[0].sent).toEqual([]);
    sockets[0].close(1008);
    expect(timers).toHaveLength(1);
    ctl.credentialChanged();
    expect(sockets).toHaveLength(1);
  });
});

/** A browser-like socket: close() only starts the closing handshake; the close event arrives later (fin). */
class AsyncFakeSocket extends FakeSocket {
  close() { if (this.readyState >= 2) return; this.readyState = 2; }
  fin(code: number) { this.readyState = 3; this.onclose?.({ code }); }
}

/** Wired as hooks/useWebSocket wires it: the credential store's subscriber calls credentialChanged() synchronously. */
function setupSubscribed() {
  const sockets: AsyncFakeSocket[] = [];
  const timers: Array<() => void> = [];
  const handlers: EventHandlers = {
    onReasoning: vi.fn(), onToolPending: vi.fn(), onToolResolved: vi.fn(), onDriftUpdate: vi.fn(), onAlignmentAlert: vi.fn(),
    setIsRunning: vi.fn(), onError: vi.fn(), onNote: vi.fn(), onUnknown: vi.fn(),
  };
  const onDropMidSession = vi.fn();
  const onAuthRefused = vi.fn<(r: SessionRefusal | null) => void>();
  const onSessionRevoked = vi.fn();
  const creds = createCredentialStore(memStorage());
  const ctl = createSessionSocket({
    url: "ws://x/ws",
    makeSocket: () => { const s = new AsyncFakeSocket(); sockets.push(s); return s; },
    handlers, onStatus: vi.fn(), onDropMidSession,
    schedule: (fn) => { timers.push(fn); return timers.length; },
    cancel: () => {},
    auth: createSessionAuth(false, creds),
    onAuthRefused,
    onSessionRevoked,
  });
  creds.subscribe((change) => ctl.credentialChanged(change));
  return { ctl, sockets, timers, handlers, onDropMidSession, onAuthRefused, onSessionRevoked, creds };
}

describe("sessionSocket with a subscribed credential store (review of the B6/B14 merge)", () => {
  it("auth_error unauthorized: the socket's own creds.clear() does not swallow the refusal (shown, no reconnect)", () => {
    const { ctl, sockets, timers, onAuthRefused, creds } = setupSubscribed();
    creds.set("tok-wrong");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_error", reason: "unauthorized" });
    expect(creds.get()).toBeNull();
    expect(sockets[0].readyState).toBe(1);      // not closed by our own clear()
    sockets[0].fin(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("unauthorized");
    expect(timers).toHaveLength(0);
    expect(sockets).toHaveLength(1);
  });
  it("the Inbox socket learns of a revocation first: this signed-in socket waits for the server's own verdict (revoked, not a lost connection)", () => {
    const { ctl, sockets, onAuthRefused, onDropMidSession, onSessionRevoked, creds } = setupSubscribed();
    creds.set("tok-alice");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_ok", principal: { id: "alice", tenant: "acme", role: "admin" } });
    ctl.send({ event: "start_task", task: "t", scenario: "aligned", mode: "live" });
    creds.clear("rejected");
    expect(sockets[0].readyState, "not closed by us").toBe(1);
    sockets[0].recv({ event: "auth_error", reason: "unauthorized" });
    sockets[0].fin(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("revoked");
    expect(onSessionRevoked).toHaveBeenCalledTimes(1);
    expect(onDropMidSession).not.toHaveBeenCalled();
  });
  it("the same when this socket heard it first and is still closing: the verdict it just got is kept", () => {
    const { ctl, sockets, onAuthRefused, onDropMidSession, creds } = setupSubscribed();
    creds.set("tok-alice");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_ok", principal: { id: "alice", tenant: "acme", role: "admin" } });
    ctl.send({ event: "start_task", task: "t", scenario: "aligned", mode: "live" });
    sockets[0].recv({ event: "auth_error", reason: "unauthorized" });
    sockets[0].close();
    expect(sockets[0].readyState).toBe(2);
    creds.clear("rejected"); // the Inbox socket hears it a moment later
    sockets[0].fin(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("revoked");
    expect(onDropMidSession).not.toHaveBeenCalled();
  });
  it("a sign-out closes a signed-in socket at once", () => {
    const { ctl, sockets, creds } = setupSubscribed();
    creds.set("tok-alice");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_ok", principal: { id: "alice", tenant: "acme", role: "admin" } });
    creds.clear();
    expect(sockets[0].readyState).toBe(2);
  });
  it("after an unauthorized refusal, a new sign-in re-opens with the new credential", () => {
    const { ctl, sockets, onAuthRefused, creds } = setupSubscribed();
    creds.set("tok-wrong");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_error", reason: "unauthorized" });
    sockets[0].fin(1008);
    creds.set("tok-alice");
    expect(onAuthRefused).toHaveBeenLastCalledWith(null);
    expect(sockets).toHaveLength(2);
    sockets[1].open();
    expect(sockets[1].sent).toEqual([AUTH_ALICE]);
  });
  it("a server 1008 racing a sign-in (socket opened without a credential) reconnects with the new credential", () => {
    const { ctl, sockets, timers, onAuthRefused, creds } = setupSubscribed();
    ctl.connect();
    sockets[0].open();                           // no credential yet
    creds.set("tok-alice");                      // sign-in: our close() starts...
    sockets[0].fin(1008);                        // ...but the server's first-frame-timeout 1008 lands first
    expect(onAuthRefused).not.toHaveBeenCalledWith("signin_required");
    expect(timers).toHaveLength(1);
    timers[0]();
    sockets[1].open();
    expect(sockets[1].sent).toEqual([AUTH_ALICE]);
  });
  it("a forbidden refusal racing a switch to another operator reconnects instead of showing forbidden", () => {
    const { ctl, sockets, timers, onAuthRefused, creds } = setupSubscribed();
    creds.set("tok-carol");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_error", reason: "forbidden" });
    creds.set("tok-alice");
    sockets[0].fin(1008);
    expect(onAuthRefused).not.toHaveBeenCalledWith("forbidden");
    expect(timers).toHaveLength(1);
  });
  it("nothing fires from a socket after dispose", () => {
    const { ctl, sockets, timers, onDropMidSession, handlers } = setupSubscribed();
    ctl.connect();
    sockets[0].open();
    const late = sockets[0].onclose;
    const lateErr = sockets[0].onerror;
    ctl.dispose();
    late?.({ code: 1006 });
    lateErr?.();
    expect(onDropMidSession).not.toHaveBeenCalled();
    expect(timers).toHaveLength(0);
    expect(handlers.setIsRunning).not.toHaveBeenCalled();
  });
  it("a replaced socket's late close event does nothing (its handlers are dropped too)", () => {
    const { ctl, sockets, timers, onDropMidSession, creds } = setupSubscribed();
    creds.set("tok-a");
    ctl.connect();
    sockets[0].open();
    const late = sockets[0].onclose;
    sockets[0].readyState = 3;                   // closed, event not delivered yet
    creds.set("tok-b");                          // connects a new socket directly
    expect(sockets).toHaveLength(2);
    expect(sockets[0].onclose).toBeNull();
    late?.({ code: 1006 });
    expect(onDropMidSession).not.toHaveBeenCalled();
    expect(timers).toHaveLength(0);
  });
});

describe("sessionSocket: a running session stopped by a revocation (ws-revocation)", () => {
  it("auth_error after auth_ok + 1008: shown as revoked, the run is ended, its pending decision disabled, no reconnect, no drop error", () => {
    const { ctl, sockets, timers, creds, onAuthRefused, onSessionRevoked, onDropMidSession, onStatus, handlers } = setup();
    creds.set("tok-bob");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_ok", principal: { id: "bob", tenant: "acme", role: "approver" } });
    expect(ctl.send(START)).toBe(true);
    sockets[0].recv({ event: "tool_pending", node_id: "n1" });
    sockets[0].recv({ event: "auth_error", reason: "unauthorized" });
    sockets[0].close(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("revoked");
    expect(onSessionRevoked).toHaveBeenCalledTimes(1);
    expect(handlers.setIsRunning).toHaveBeenLastCalledWith(false);
    expect(onDropMidSession).not.toHaveBeenCalled();
    expect(timers).toHaveLength(0);
    expect(onStatus).toHaveBeenLastCalledWith("disconnected");
    expect(creds.get()).toBeNull();
  });
  it("a sign-in refusal is not a revocation (nothing was running)", () => {
    const { ctl, sockets, creds, onAuthRefused, onSessionRevoked } = setup();
    creds.set("tok-carol");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_error", reason: "forbidden" });
    sockets[0].close(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("forbidden");
    expect(onSessionRevoked).not.toHaveBeenCalled();
  });
  it("wired to a subscribed credential store (as in the app): the clear() of the revoked credential does not hide the revocation", () => {
    const { ctl, sockets, timers, creds, onAuthRefused, onSessionRevoked } = setupSubscribed();
    creds.set("tok-bob");
    ctl.connect();
    sockets[0].open();
    sockets[0].recv({ event: "auth_ok", principal: { id: "bob", tenant: "acme", role: "approver" } });
    sockets[0].recv({ event: "auth_error", reason: "unauthorized" });
    sockets[0].fin(1008);
    expect(onAuthRefused).toHaveBeenLastCalledWith("revoked");
    expect(onSessionRevoked).toHaveBeenCalledTimes(1);
    expect(sockets).toHaveLength(1);
    expect(timers).toHaveLength(0);
    creds.set("tok-alice");                       // signing in again on the Inbox tab re-opens the Session socket
    expect(onAuthRefused).toHaveBeenLastCalledWith(null);
    expect(sockets).toHaveLength(2);
  });
});
