import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SessionSignIn } from "./SessionSignIn";

describe("SessionSignIn (the refused state of the Session tab)", () => {
  it("renders nothing while the session socket is not refused", () => {
    expect(renderToStaticMarkup(<SessionSignIn refusal={null} onGoToInbox={() => {}} />)).toBe("");
  });
  it("shows the requirement and a way to the Inbox sign-in", () => {
    const html = renderToStaticMarkup(<SessionSignIn refusal="signin_required" onGoToInbox={() => {}} />);
    expect(html).toContain('data-testid="session-signin-required"');
    expect(html).toContain('role="alert"');
    expect(html).toContain('data-testid="session-signin-goto-inbox"');
    expect(html).toMatch(/approver or admin/);
  });
  it("a viewer sees the role message", () => {
    const html = renderToStaticMarkup(<SessionSignIn refusal="forbidden" onGoToInbox={() => {}} />);
    expect(html).toContain('data-reason="forbidden"');
    expect(html).toMatch(/viewer/i);
  });
});
