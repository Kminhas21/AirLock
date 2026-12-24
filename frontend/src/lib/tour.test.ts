import { describe, expect, it } from "vitest";
import { guideSeen, markGuideSeen, tourSteps, type FlagStorage } from "./tour";

const ids = (signInNeeded: boolean) => tourSteps({ signInNeeded, live: true }).map((s) => s.id);
describe("tourSteps", () => {
  it("walks the Session tab, then the Inbox, then the tabs", () => {
    expect(ids(false)).toEqual(["run", "chain", "drift", "pending", "resolved", "connect", "tabs"]);
  });
  it("signed out: the Inbox shows only the sign-in form, so the tour explains that instead of lists nobody can see", () => {
    expect(ids(true)).toEqual(["run", "chain", "drift", "signin", "tabs"]);
  });
  it("a server without credentials: the tour does not ask for a token nobody can have", () => {
    const s = tourSteps({ signInNeeded: true, needsSetting: true, live: null }).find((x) => x.id === "signin")!;
    expect(s.body).toContain("one more setting");
    expect(s.body).not.toContain("Paste");
  });
  it("says there is no model only when the server said so", () => {
    const body = (live: boolean | null) => tourSteps({ signInNeeded: false, live })[0].body;
    expect(body(false)).toContain("no AI model");
    expect(body(true)).not.toContain("no AI model");
    expect(body(null)).not.toContain("no AI model");
  });
  it("every step's target exists in the UI source (the browser spec checks its ring)", () => {
    const src = Object.values(import.meta.glob<string>("../**/*.tsx", { query: "?raw", import: "default", eager: true })).join("\n");
    for (const s of [...tourSteps({ signInNeeded: false, live: true }), ...tourSteps({ signInNeeded: true, live: true })]) {
      expect(src, s.id).toContain(`data-tour="${s.target}"`);
    }
  });
});

describe("the welcome is remembered", () => {
  it("shows until marked, then not again", () => {
    const m = new Map<string, string>();
    const st = (): FlagStorage => ({ getItem: (k) => m.get(k) ?? null, setItem: (k, v) => void m.set(k, v) });
    expect(guideSeen(st)).toBe(false);
    markGuideSeen(st);
    expect(guideSeen(st)).toBe(true);
  });
  it("storage that throws never breaks the page", () => {
    const st = (): FlagStorage => { throw new Error("SecurityError"); };
    expect(guideSeen(st)).toBe(false);
    expect(() => markGuideSeen(st)).not.toThrow();
  });
});
