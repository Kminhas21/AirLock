import { beforeEach, describe, expect, it } from "vitest";
import { useSessionStore } from "./sessionStore";

const pending = { event: "tool_pending", node_id: "n1", parent_id: null, tool_name: "send_email", tool_params: {}, risk_level: "high",
  reasoning_context: "", timestamp: "t" } as const;

describe("sessionStore: errors and connection loss (B14)", () => {
  beforeEach(() => useSessionStore.getState().reset());

  it("setSessionError stores the message; reset (a new Run) clears it", () => {
    useSessionStore.getState().setSessionError("boom");
    expect(useSessionStore.getState().sessionError).toBe("boom");
    useSessionStore.getState().reset();
    expect(useSessionStore.getState().sessionError).toBeNull();
  });
  it("a drop mid-run stops 'Running...', marks the connection lost and says so", () => {
    const s = useSessionStore.getState();
    s.setIsRunning(true);
    s.handleToolPendingEvent(pending as never);
    useSessionStore.getState().markConnectionLost();
    const after = useSessionStore.getState();
    expect(after.isRunning).toBe(false);
    expect(after.connectionLost).toBe(true);
    expect(after.pendingNodeId).toBe("n1"); // the node stays visible, its buttons are disabled by KillChain
    expect(after.sessionError).toMatch(/connection to the server was lost/i);
  });
  it("a drop while idle changes nothing (no session to lose)", () => {
    useSessionStore.getState().markConnectionLost();
    expect(useSessionStore.getState().connectionLost).toBe(false);
    expect(useSessionStore.getState().sessionError).toBeNull();
  });
  it("reset clears connectionLost", () => {
    useSessionStore.getState().setIsRunning(true);
    useSessionStore.getState().markConnectionLost();
    useSessionStore.getState().reset();
    expect(useSessionStore.getState().connectionLost).toBe(false);
  });
  it("an error / failed ending while a node is pending disables its decision (the server-side gate is gone)", () => {
    const s = useSessionStore.getState();
    s.setIsRunning(true);
    s.handleToolPendingEvent(pending as never);
    useSessionStore.getState().endSessionWithError("Internal server error.");
    const after = useSessionStore.getState();
    expect(after.isRunning).toBe(false);
    expect(after.connectionLost).toBe(true);
    expect(after.sessionError).toBe("Internal server error.");
  });
  it("an error with nothing pending only shows the message", () => {
    useSessionStore.getState().endSessionWithError("Unknown model");
    expect(useSessionStore.getState().connectionLost).toBe(false);
    expect(useSessionStore.getState().sessionError).toBe("Unknown model");
  });
});

describe("sessionStore: a session stopped by a revocation (ws-revocation)", () => {
  beforeEach(() => useSessionStore.getState().reset());

  it("ends the run and disables a pending decision, without a second error message (the refusal alert says why)", () => {
    const s = useSessionStore.getState();
    s.setIsRunning(true);
    s.handleToolPendingEvent(pending as never);
    useSessionStore.getState().markSessionRevoked();
    const after = useSessionStore.getState();
    expect(after.isRunning).toBe(false);
    expect(after.connectionLost).toBe(true);
    expect(after.pendingNodeId).toBe("n1");
    expect(after.sessionError).toBeNull();
  });
  it("with nothing pending it only ends the run", () => {
    useSessionStore.getState().setIsRunning(true);
    useSessionStore.getState().markSessionRevoked();
    expect(useSessionStore.getState().isRunning).toBe(false);
    expect(useSessionStore.getState().connectionLost).toBe(false);
  });

  it("an alert that arrives before its call marks that call (the live order: alert, then tool_pending)", () => {
    const st = () => useSessionStore.getState();
    st().reset();
    st().handleAlignmentAlertEvent({ event: "alignment_alert", severity: "critical", trigger: "t", message: "m", linked_node_id: "n2", drift_score: 1, threshold: 1 } as never);
    const pend = (id: string) => ({ event: "tool_pending", node_id: id, parent_id: null, node_type: "tool_call", tool_name: "x", tool_params: {}, risk_level: "high", reasoning_context: "" }) as never;
    st().handleToolPendingEvent(pend("n1"));
    st().handleToolPendingEvent(pend("n2"));
    expect(st().nodes.map((n) => n.data.isAlertTarget)).toEqual([false, true]);
  });
  it("a note goes with the run it is about", () => {
    useSessionStore.getState().setSessionNote("The recording stops here.");
    expect(useSessionStore.getState().sessionNote).toBe("The recording stops here.");
    useSessionStore.getState().reset();
    expect(useSessionStore.getState().sessionNote).toBeNull();
  });
});
