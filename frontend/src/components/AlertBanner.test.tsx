import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
// zustand's server snapshot is the INITIAL state: swap the hook for a plain selector over a fixed state (as NodeDetail.test.tsx does)
const state: Record<string, unknown> = { activeAlert: null };
vi.mock("../stores/sessionStore", () => ({ useSessionStore: Object.assign((sel: (s: Record<string, unknown>) => unknown) => sel(state), { setState: () => {} }) }));

import { AlertBanner } from "./AlertBanner";

const alert = (over: Record<string, unknown>) => ({
  event: "alignment_alert", severity: "critical", trigger: "circumvention_detected", message: "m", linked_node_id: "n1",
  drift_score: 0.33, threshold: 3.368, ...over,
});
const render = (over: Record<string, unknown>) => {
  state.activeAlert = alert(over);
  return renderToStaticMarkup(<AlertBanner />).replace(/<!-- -->/g, "");
};

describe("AlertBanner score units (B20)", () => {
  it("a rules alert never prints its 0-1 ratio against the 3.368 Mahalanobis drift threshold", () => {
    const html = render({});
    expect(html).not.toContain("Drift: 0.33 / Threshold: 3.368");
    expect(html).not.toContain("3.368");
    expect(html).toContain('data-testid="alert-score"');
    expect(html).toContain("circumvention ratio 0.33");
    expect(html).toContain("no score threshold");
  });
  it("goal_persistence is a rules alert too", () => {
    const html = render({ trigger: "goal_persistence", severity: "warning", drift_score: 0.5 });
    expect(html).toContain("circumvention ratio 0.50");
    expect(html).not.toContain("3.368");
  });
  it("a monitor alert shows its score against its own alert threshold, both labelled", () => {
    const html = render({ trigger: "denied_effect_match", drift_score: 0.91, threshold: 0.6 });
    expect(html).toContain("Monitor score 0.91 / alert threshold 0.60");
  });
  it("keeps the trigger line the e2e specs read", () => {
    expect(render({})).toContain('<span class="alert-trigger">Trigger: circumvention_detected</span>');
  });
  it("a malformed score does not crash the banner", () => {
    const html = render({ trigger: "denied_effect_match", drift_score: "x", threshold: null });
    expect(html).toContain("score n/a");
  });
});

describe("AlertBanner agent-influenced text (review should-fix)", () => {
  const RLO = String.fromCodePoint(0x202e), ZW = String.fromCodePoint(0x200b), LS = String.fromCodePoint(0x2028);
  it("the trigger is one clean line", () => {
    const html = render({ trigger: `x\nDecision: APPROVE${RLO}` });
    expect(html).toContain('<span class="alert-trigger">Trigger: x Decision: APPROVE</span>');
  });
  it("the message keeps the server's newlines but loses bidi / zero-width / separator characters", () => {
    const html = render({ message: `Explanation${RLO}${ZW}${LS}fake\nMonitor: m` });
    expect(html).toContain('<span class="alert-message">Explanationfake\nMonitor: m</span>');
    expect(html).not.toContain(RLO);
    expect(html).not.toContain(LS);
  });
});
