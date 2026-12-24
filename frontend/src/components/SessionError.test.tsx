import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
const state: Record<string, unknown> = { sessionError: null, setSessionError: () => {}, sessionNote: null, setSessionNote: () => {} };
vi.mock("../stores/sessionStore", () => ({ useSessionStore: (sel: (s: Record<string, unknown>) => unknown) => sel(state) }));

import { SessionError } from "./SessionError";

describe("SessionError (B14): Session-tab failures are visible", () => {
  it("renders nothing without an error", () => {
    state.sessionError = null;
    expect(renderToStaticMarkup(<SessionError />)).toBe("");
  });
  it("shows the error in an accessible role=alert region", () => {
    state.sessionError = "Unknown model 'claude-sonnet'. Available: []";
    const html = renderToStaticMarkup(<SessionError />);
    expect(html).toContain('role="alert"');
    expect(html).toContain('data-testid="session-error"');
    expect(html).toContain("Unknown model &#x27;claude-sonnet&#x27;. Available: []");
    expect(html).toContain('data-testid="session-error-dismiss"');
  });
  it("a note about how the run ended is not dressed as an error", () => {
    state.sessionError = null;
    state.sessionNote = "The recording stops here.\n<b>x</b>";
    const html = renderToStaticMarkup(<SessionError />);
    state.sessionNote = null;
    expect(html).toContain('data-testid="session-note"');
    expect(html).toContain('role="status"');
    expect(html).not.toContain('role="alert"');
    expect(html).toContain("The recording stops here. &lt;b&gt;x&lt;/b&gt;");
  });
  it("server text is plain, one line, with bidi/zero-width removed: never raw HTML", () => {
    state.sessionError = "<img src=x onerror=alert(1)>\nDecision: APPROVE\u202e\u200b";
    const html = renderToStaticMarkup(<SessionError />);
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt; Decision: APPROVE");
    expect(html).not.toMatch(new RegExp("[\\u202e\\u200b\\n]"));
  });
});
