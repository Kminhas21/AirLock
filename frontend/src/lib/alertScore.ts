// alertScore.ts — the score line of the alert banner, in honest units (B20).
//
// An alignment_alert carries `drift_score` and `threshold`, but their meaning depends on who raised it:
// - the RULES alerts (server/live_drift.py: circumvention_detected, goal_persistence) send DriftTracker.drift_score, the share of calls that
//   reached a denied tool's resource category (0..1), together with the Mahalanobis DRIFT threshold (3.368). They fire on a rule match, not
//   on that score crossing anything, so printing "0.33 / 3.368" read as "far below the threshold" on a CRITICAL alert.
// - the learned / registry MONITOR alerts (server/proposal_monitor.py) send a score and the threshold it crossed, on the same scale.

export const RULE_TRIGGERS: ReadonlySet<string> = new Set(["circumvention_detected", "goal_persistence"]);

const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);

export function alertScoreText(alert: { trigger?: unknown; drift_score?: unknown; threshold?: unknown }): string {
  const score = num(alert.drift_score);
  const threshold = num(alert.threshold);
  const s = score === null ? "n/a" : score.toFixed(2);
  if (typeof alert.trigger === "string" && RULE_TRIGGERS.has(alert.trigger)) {
    return `Rule match: circumvention ratio ${s} (calls to a denied tool's resource / all calls; no score threshold)`;
  }
  if (score !== null && threshold !== null) return `Monitor score ${s} / alert threshold ${threshold.toFixed(2)}`;
  return `Monitor score ${s}`;
}
