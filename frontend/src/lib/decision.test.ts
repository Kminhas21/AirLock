import { describe, expect, it, vi } from "vitest";
import { submitDecision } from "./decision";

describe("submitDecision (App's Approve/Deny path)", () => {
  it("sends a tool_decision when the session is live", () => {
    const send = vi.fn(() => true), setSessionError = vi.fn();
    submitDecision({ send, connectionLost: false, setSessionError }, "n1", "deny");
    expect(send).toHaveBeenCalledWith({ event: "tool_decision", node_id: "n1", decision: "deny" });
    expect(setSessionError).not.toHaveBeenCalled();
  });
  it("a click the socket could not send is not dropped silently: it shows an error", () => {
    const send = vi.fn(() => false), setSessionError = vi.fn();
    submitDecision({ send, connectionLost: false, setSessionError }, "n1", "approve");
    expect(setSessionError).toHaveBeenCalledWith(expect.stringMatching(/not sent/i));
  });
  it("after the session ended or the connection was lost, nothing is sent", () => {
    const send = vi.fn(() => true), setSessionError = vi.fn();
    submitDecision({ send, connectionLost: true, setSessionError }, "n1", "approve");
    expect(send).not.toHaveBeenCalled();
  });
});
