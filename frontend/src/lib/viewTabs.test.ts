import { describe, expect, it } from "vitest";
import { nextView, pageTitle, waitingText } from "./viewTabs";
describe("view tabs", () => {
  it("arrow keys wrap, Home / End jump, other keys are not tab keys", () => {
    expect(nextView("session", "ArrowRight")).toBe("inbox");
    expect(nextView("inbox", "ArrowRight")).toBe("session");
    expect(nextView("session", "ArrowLeft")).toBe("inbox");
    expect(nextView("inbox", "Home")).toBe("session");
    expect(nextView("session", "End")).toBe("inbox");
    expect(nextView("session", "Enter")).toBeNull();
  });
  it("the page title counts waiting calls", () => {
    expect(pageTitle(0)).toBe("SENTINEL");
    expect(pageTitle(3)).toBe("(3) SENTINEL");
  });
  it("says it in words", () => {
    expect([0, 1, 2].map(waitingText)).toEqual(["No calls waiting", "1 call is waiting for your decision", "2 calls are waiting for your decision"]);
  });
});
