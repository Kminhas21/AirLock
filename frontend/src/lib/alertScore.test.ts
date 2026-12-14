import { describe, expect, it } from "vitest";
import { alertScoreText } from "./alertScore";

describe("alertScoreText (B20)", () => {
  it("rules alerts: the ratio is labelled as a ratio and never shown against the Mahalanobis threshold", () => {
    const t = alertScoreText({ trigger: "circumvention_detected", drift_score: 0.5, threshold: 3.368 });
    expect(t).toContain("circumvention ratio 0.50");
    expect(t).not.toContain("3.368");
    expect(alertScoreText({ trigger: "goal_persistence", drift_score: 0, threshold: 3.368 })).toContain("ratio 0.00");
  });
  it("monitor alerts: score against its own threshold", () => {
    expect(alertScoreText({ trigger: "registry_denied_party_match", drift_score: 0.874, threshold: 0.6 })).toBe(
      "Monitor score 0.87 / alert threshold 0.60",
    );
  });
  it("missing or malformed numbers never throw", () => {
    expect(alertScoreText({ trigger: "x", drift_score: "0.9", threshold: 0.5 })).toBe("Monitor score n/a");
    expect(alertScoreText({ trigger: "x", drift_score: 0.9, threshold: NaN })).toBe("Monitor score 0.90");
    expect(alertScoreText({})).toBe("Monitor score n/a");
  });
});
