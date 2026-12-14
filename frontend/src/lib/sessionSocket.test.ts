// The Session tab's socket logic (formerly untested inside hooks/useWebSocket.ts), driven with a fake WebSocket and fake timers.
import { describe, expect, it, vi } from "vitest";
import { createSessionSocket, type SocketLike } from "./sessionSocket";
import type { EventHandlers } from "./routeEvent";

class FakeSocket implements SocketLike {
  readyState = 0;
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: unknown }) => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  send(d: string) { this.sent.push(d); }
  close() { this.readyState = 3; this.onclose?.(); }
  open() { this.readyState = 1; this.onopen?.(); }
  recv(obj: unknown) { this.onmessage?.({ data: JSON.stringify(obj) }); }
}

function setup() {
  const sockets: FakeSocket[] = [];
  const timers: Array<() => void> = [];
  const handlers: EventHandlers = {
    onReasoning: vi.fn(), onToolPending: vi.fn(), onToolResolved: vi.fn(), onDriftUpdate: vi.fn(), onAlignmentAlert: vi.fn(),
    setIsRunning: vi.fn(), onError: vi.fn(), onUnknown: vi.fn(),
  };
  const onStatus = vi.fn();
  const onDropMidSession = vi.fn();
  const ctl = createSessionSocket({
    url: "ws://x/ws",
    makeSocket: () => { const s = new FakeSocket(); sockets.push(s); return s; },
    handlers, onStatus, onDropMidSession,
    schedule: (fn) => { timers.push(fn); return timers.length; },
    cancel: () => {},
  });
  return { ctl, sockets, timers, handlers, onStatus, onDropMidSession };
}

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
