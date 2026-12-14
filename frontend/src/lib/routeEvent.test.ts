import { describe, expect, it, vi } from "vitest";
import { routeEvent, type EventHandlers } from "./routeEvent";

function handlers(): EventHandlers {
  return {
    onReasoning: vi.fn(),
    onToolPending: vi.fn(),
    onToolResolved: vi.fn(),
    onDriftUpdate: vi.fn(),
    onAlignmentAlert: vi.fn(),
    setIsRunning: vi.fn(),
    onError: vi.fn(),
    onUnknown: vi.fn(),
  };
}

describe("routeEvent", () => {
  it("stops running on session_complete", () => {
    const h = handlers();
    routeEvent({ event: "session_complete", reason: "finished", message: "", timestamp: "t" }, h);
    expect(h.setIsRunning).toHaveBeenCalledWith(false);
  });
  it("treats legacy task_complete as session_complete", () => {
    const h = handlers();
    routeEvent({ event: "task_complete", timestamp: "t" }, h);
    expect(h.setIsRunning).toHaveBeenCalledWith(false);
  });
  it("on error: stops running and surfaces the message", () => {
    const h = handlers();
    routeEvent({ event: "error", message: "bad key" }, h);
    expect(h.setIsRunning).toHaveBeenCalledWith(false);
    expect(h.onError).toHaveBeenCalledWith("bad key");
  });
  it("dispatches data events to their handlers", () => {
    const h = handlers();
    const e = { event: "reasoning", node_id: "n", parent_id: null, text: "x", timestamp: "t" } as const;
    routeEvent(e, h);
    expect(h.onReasoning).toHaveBeenCalledWith(e);
    expect(h.setIsRunning).not.toHaveBeenCalled();
  });
  it("reports unknown events and non-objects without throwing", () => {
    const h = handlers();
    routeEvent({ event: "bogus" }, h);
    routeEvent(null, h);
    routeEvent("str", h);
    expect(h.onUnknown).toHaveBeenCalledTimes(3);
  });
  it("a failed session ending (llm_error / gate_timeout / max_iterations) surfaces its reason and message (B14)", () => {
    for (const reason of ["llm_error", "gate_timeout", "max_iterations"]) {
      const h = handlers();
      routeEvent({ event: "session_complete", reason, message: "The model API is unavailable.", timestamp: "t" }, h);
      expect(h.setIsRunning).toHaveBeenCalledWith(false);
      expect(h.onError).toHaveBeenCalledWith(`Session ended (${reason}): The model API is unavailable.`);
    }
  });
  it("a normal ending and the legacy task_complete show no error", () => {
    const h = handlers();
    routeEvent({ event: "session_complete", reason: "finished", message: "done", timestamp: "t" }, h);
    routeEvent({ event: "task_complete", timestamp: "t" }, h);
    expect(h.onError).not.toHaveBeenCalled();
  });
  it("a failed ending with no message still says why", () => {
    const h = handlers();
    routeEvent({ event: "session_complete", reason: "gate_timeout", timestamp: "t" }, h);
    expect(h.onError).toHaveBeenCalledWith("Session ended (gate_timeout).");
  });
});
