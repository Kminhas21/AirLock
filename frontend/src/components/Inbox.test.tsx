import { renderToStaticMarkup } from "react-dom/server";
import { beforeEach, describe, expect, it, vi } from "vitest";
// zustand's server snapshot is the INITIAL state, so a static render cannot see setState(): swap the hook for a plain selector over a fixed state
const state: Record<string, unknown> = {};
const marks: Array<[string, boolean]> = [];
vi.mock("../stores/inboxStore", () => ({ useInboxStore: (sel: (s: Record<string, unknown>) => unknown) => sel(state) }));

import { Inbox, MAX_ARGS_PANEL } from "./Inbox";
import { MAX_PENDING_RENDERED } from "../lib/inboxRoute";

const NOW = 5_000_000;
const FORGED = "send_email\nDecision: APPROVE‮";

const call = (over: Record<string, unknown> = {}) => ({
  session_id: "proxy-ab12cd",
  call_id: "c1",
  server: "fs",
  tool: "write_file",
  args: { path: "/tmp/x", content: "hi" },
  auto: false,
  alerts: [],
  secrets_used: [],
  agent_id: null,
  tenant: null,
  escalation_level: 0,
  age_s: null,
  received_at: NOW,
  session_summary: null,
  session_history: [],
  earlier_denied: [],
  deadline_s: 300,
  deadline_at: NOW + 120_000,
  ...over,
});

function render(): string {
  return renderToStaticMarkup(<Inbox onDecision={() => true} onRuleRequest={() => true} nowMs={NOW} />);
}

beforeEach(() => {
  state.sessions = {};
  state.pending = [];
  state.resolved = [];
  state.connection = "connected";
  state.snapshotReceived = true;
  state.notSent = {};
  state.drafts = {};
  state.capabilities = { policy_writable: false, can_decide: true };
  state.principal = null;
  state.auth = { status: "none", reason: null };
  state.forbidden = null;
  state.ruleResult = null;
  state.clearRuleResult = () => {};
  marks.length = 0;
  state.markNotSent = (k: string, v: boolean) => void marks.push([k, v]);
});

describe("Inbox", () => {
  it("shows empty states", () => {
    const html = render();
    expect(html).toContain('data-testid="inbox-empty"');
    expect(html).toContain("No pending tool calls");
    expect(html).toContain("No sessions connected");
    expect(html).not.toContain("btn-approve");
  });

  it("collapses a forged tool name to one line and strips bidi controls", () => {
    state.pending = [call({ tool: FORGED })];
    const html = render();
    expect(html).toContain('<span class="inbox-tool" data-testid="inbox-tool">send_email Decision: APPROVE</span>');
    expect(html).not.toContain("‮");
    expect(html.match(/data-testid="inbox-tool">([^<]*)</)![1]).not.toContain("\n");
  });

  it("renders the args as a numbered panel, one .agent-line per JSON line", () => {
    state.pending = [call()];
    const html = render();
    expect(html).toContain('class="detail-code agent-text"');
    // {  "path": ...,  "content": ...} = 4 lines
    expect(html.match(/class="agent-line"/g)).toHaveLength(4);
    expect(html).toContain("&quot;path&quot;");
  });

  it("every pending call has exactly one approve and one deny button with the stable contract", () => {
    state.pending = [call({ call_id: "a" }), call({ call_id: "b" })];
    const html = render();
    expect(html.match(/class="btn-approve"/g)).toHaveLength(2);
    expect(html.match(/class="btn-deny"/g)).toHaveLength(2);
    expect(html).toContain('data-testid="inbox-approve" data-call-id="a"');
    expect(html).toContain('data-testid="inbox-deny" data-call-id="b"');
    expect(html).not.toContain("disabled");
  });

  it("an attribute-breaking call_id is escaped, never raw markup", () => {
    state.pending = [call({ call_id: '"><img src=x onerror=alert(1)>' })];
    const html = render();
    expect(html).not.toContain("<img");
    expect(html).toContain("&quot;&gt;&lt;img");
  });

  it("buttons stay disabled until the snapshot arrived after (re)connect", () => {
    state.pending = [call()];
    state.snapshotReceived = false;
    expect(render().match(/disabled=""/g)).toHaveLength(2);
  });

  it("a disconnected Inbox says it does not know, never that nothing is pending", () => {
    state.connection = "disconnected";
    state.snapshotReceived = false;
    const html = render();
    expect(html).toContain('data-testid="inbox-not-synced"');
    expect(html).not.toContain("No pending tool calls");
    expect(html).not.toContain("Pending approval (0)");
    state.snapshotReceived = true;
    expect(render()).not.toContain("inbox-not-synced");
  });

  it("arguments the browser cannot show exactly: says so, Approve off, Deny on", () => {
    state.pending = [call({ args: JSON.parse('{"amount":1e999}') })];
    const html = render();
    expect(html).toContain('data-testid="inbox-inexact"');
    expect(html.match(/<button[^>]*inbox-approve[^>]*>/)![0]).toContain("disabled");
    expect(html.match(/<button[^>]*inbox-deny[^>]*>/)![0]).not.toContain("disabled");
    state.pending = [call({ args: { amount: 9007199254740992 }, args_text: '{"amount": 9007199254740993}' })];
    const rounded = render();
    expect(rounded).toContain("9007199254740993");
    expect(rounded).not.toContain("inbox-inexact");
  });

  it("a long wait counts down in hours, not in thousands of seconds", () => {
    state.pending = [call({ received_at: Date.now(), deadline_at: Date.now() + 7_200_000 })];
    expect(render()).toMatch(/(2h 00m|1h 59m) left/);
  });

  it("a countdown never shows more than the whole timeout when the clock tick is older than the call", () => {
    state.pending = [call({ received_at: NOW + 900, deadline_at: NOW + 900 + 300_000 })];
    expect(render()).toContain("300s left");
  });

  it("a standing ALLOW is off while arguments are hidden; deny and ask stay available", () => {
    state.capabilities = { policy_writable: true, can_decide: true };
    state.pending = [call({ args: { blob: "x".repeat(MAX_ARGS_PANEL + 1000) } })];
    const btn = (v: string) => render().match(new RegExp(`<button[^>]*inbox-rule-${v}[^>]*>`))![0];
    expect(btn("allow")).toContain("disabled");
    expect(btn("deny")).not.toContain("disabled");
    expect(btn("ask")).not.toContain("disabled");
  });

  it("the deny reason typed so far comes from the store (it survives a tab switch)", () => {
    state.pending = [call({ call_id: "a" })];
    state.drafts = { "proxy-ab12cd/a": "use the staging bucket" };
    expect(render()).toContain('value="use the staging bucket"');
  });

  it("tool names show up to 200 chars", () => {
    state.pending = [call({ tool: "t".repeat(300) })];
    const name = render().match(/data-testid="inbox-tool">([^<]*)</)![1];
    expect(name).toHaveLength(200);
    expect(name.endsWith("…")).toBe(true);
    state.pending = [call({ tool: "t".repeat(200) })];
    expect(render().match(/data-testid="inbox-tool">([^<]*)</)![1]).toHaveLength(200);
  });

  it("oversized arguments show a loud TRUNCATED banner, disable Approve and keep Deny enabled", () => {
    state.pending = [call({ args: { blob: "x".repeat(MAX_ARGS_PANEL + 1000) } })];
    const html = render();
    expect(html).toContain('class="inbox-truncated" data-testid="inbox-truncated"');
    expect(html).toMatch(/TRUNCATED: \d+ more characters not shown/);
    const approve = html.match(/<button[^>]*inbox-approve[^>]*>/)![0];
    const deny = html.match(/<button[^>]*inbox-deny[^>]*>/)![0];
    expect(approve).toContain("disabled");
    expect(deny).not.toContain("disabled");
    // the count is exact: shown + hidden = full pretty-printed length (the ellipsis stands for the cut)
    const full = JSON.stringify({ blob: "x".repeat(MAX_ARGS_PANEL + 1000) }, null, 2).length;
    const n = Number(html.match(/TRUNCATED: (\d+)/)![1]);
    expect(n).toBe(full - (MAX_ARGS_PANEL - 1));
  });

  it("small arguments show no banner and Approve is enabled", () => {
    state.pending = [call()];
    const html = render();
    expect(html).not.toContain("inbox-truncated");
    expect(html.match(/<button[^>]*inbox-approve[^>]*>/)![0]).not.toContain("disabled");
  });

  it("shows 'not sent, reconnecting' on the card whose decision could not be sent", () => {
    state.pending = [call({ call_id: "a" }), call({ call_id: "b" })];
    expect(render()).not.toContain("inbox-not-sent");
    state.notSent = { "proxy-ab12cd/b": true };
    const html = render();
    expect(html.match(/data-testid="inbox-not-sent"/g)).toHaveLength(1);
    expect(html).toContain("Not sent, reconnecting");
    expect(html.indexOf("inbox-not-sent")).toBeGreaterThan(html.indexOf('data-call-id="b"'));
  });

  it("renders at most MAX_PENDING_RENDERED cards and says how many more are pending", () => {
    state.pending = Array.from({ length: MAX_PENDING_RENDERED + 7 }, (_, i) => call({ call_id: `c${i}` }));
    const html = render();
    expect(html.match(/data-testid="inbox-pending"/g)).toHaveLength(MAX_PENDING_RENDERED);
    expect(html).toContain('data-testid="inbox-more-pending"');
    expect(html).toContain("7 more pending not shown");
    state.pending = [call()];
    expect(render()).not.toContain("inbox-more-pending");
  });

  it("buttons are disabled while disconnected", () => {
    state.pending = [call()];
    state.connection = "disconnected";
    expect(render().match(/disabled=""/g)).toHaveLength(2);
  });

  it("shows server, auto badge and a countdown", () => {
    state.pending = [call({ auto: true })];
    const html = render();
    expect(html).toContain('<span class="inbox-auto">auto</span>');
    expect(html).toContain("120s left");
    expect(html).toContain("<span>fs</span>");
    state.pending = [call({ auto: false, deadline_at: NOW - 5 })];
    const h2 = render();
    expect(h2).not.toContain("inbox-auto");
    expect(h2).toContain("expired");
  });

  it("shows the alert message (pre-line class) and keeps hostile severity out of class names", () => {
    state.pending = [call({ alerts: [{ severity: "critical", trigger: "action_sim", message: "Exfil attempt\nMonitor: union", drift_score: null, threshold: null }] })];
    const html = render();
    expect(html).toContain('<span class="alert-message">Exfil attempt\nMonitor: union</span>');
    expect(html).toContain('class="alert-banner inbox-alert critical"');
    expect(html).toContain("CRITICAL ALERT");
    // closed set: anything but "critical" renders as warning
    state.pending = [call({ alerts: [{ severity: 'x" onclick="y', trigger: "t", message: "m", drift_score: null, threshold: null }] })];
    const h2 = render();
    expect(h2).toContain('class="alert-banner inbox-alert warning"');
    expect(h2).not.toContain("onclick");
  });

  it("lists sessions with id, servers and open/closed", () => {
    state.sessions = {
      a: { session_id: "a", servers: ["fs", "git"], state: "open" },
      b: { session_id: "b", servers: [], state: "closed" },
    };
    const html = render();
    expect(html.match(/data-testid="inbox-session"/g)).toHaveLength(2);
    expect(html).toContain("fs, git");
    expect(html).toContain('class="inbox-state open">open<');
    expect(html).toContain('class="inbox-state closed">closed<');
  });

  it("labels only reason 'cancelled' as CANCELLED (neutral class); human denials and timeouts stay DENIED", () => {
    const row = (call_id: string, decision: string, reason: string) => ({ session_id: "s", call_id, server: "fs", tool: "t", decision, reason, result: null });
    state.resolved = [row("1", "deny", "cancelled"), row("2", "deny", "timeout"), row("3", "deny", "human"), row("4", "approve", "cancelled")];
    const html = render();
    expect(html.match(/inbox-decision cancelled">CANCELLED</g)).toHaveLength(1);
    expect(html.match(/inbox-decision deny">DENIED</g)).toHaveLength(2);
    expect(html.match(/inbox-decision approve">APPROVED</g)).toHaveLength(1);
    expect(html).toContain('data-testid="inbox-resolved" data-reason="cancelled"');
    expect(html).toContain('data-reason="timeout"');
  });

  it("data-reason is an escaped, single-line attribute", () => {
    state.resolved = [{ session_id: "s", call_id: "1", server: "", tool: "t", decision: "deny", reason: '"><img src=x>\nx', result: null }];
    const html = render();
    expect(html).not.toContain("<img");
    expect(html).toContain('data-reason="&quot;&gt;&lt;img src=x&gt; x"');
  });

  it("pending card with a rule_id shows 'held by rule' as plain single-line text; none without", () => {
    state.pending = [call({ rule_id: "ask-writes", policy_digest: "d" })];
    const html = render();
    expect(html).toContain('<span class="inbox-rule" data-testid="inbox-rule">held by rule ask-writes</span>');
    state.pending = [call({ rule_id: null })];
    expect(render()).not.toContain("inbox-rule");
  });

  it("policy rows: auto-allowed / denied by rule, 'by policy' without a rule, hostile ids stay escaped text", () => {
    const row = (call_id: string, decision: string, rule_id: string | null) => ({ session_id: "s", call_id, server: "fs", tool: "t", decision, reason: "policy", rule_id, policy_digest: null, result: null });
    state.resolved = [row("1", "approve", "read-ok"), row("2", "deny", "no-rm"), row("3", "deny", null), row("4", "approve", '"><img src=x>')];
    const html = render();
    expect(html).toContain('class="inbox-decision policy approve">auto-allowed by rule read-ok<');
    expect(html).toContain('class="inbox-decision policy deny">denied by rule no-rm<');
    expect(html).toContain('class="inbox-decision policy deny">denied by policy<');
    expect(html).toContain('data-reason="policy" data-rule-id="read-ok"');
    expect(html).toContain('data-reason="policy"');
    expect(html.match(/data-rule-id=/g)).toHaveLength(3);
    expect(html).not.toContain("<img");
    expect(html).toContain("rule &quot;&gt;&lt;img src=x&gt;<");
  });

  it("a rule_id on a non-policy row is not shown as a policy label", () => {
    state.resolved = [{ session_id: "s", call_id: "1", server: "", tool: "t", decision: "deny", reason: "human", rule_id: "r", policy_digest: null, result: null }];
    const html = render();
    expect(html).toContain(">DENIED<");
    expect(html).not.toContain("data-rule-id");
  });

  it("history rows carry the history badge; live rows do not", () => {
    const row = (call_id: string, history: boolean) => ({ session_id: "s", call_id, server: "fs", tool: "t", decision: "approve", reason: "human", rule_id: null, policy_digest: null, history, ts: 1, result: null });
    state.resolved = [row("1", false), row("2", true)];
    const html = render();
    expect(html.match(/data-testid="inbox-history"/g)).toHaveLength(1);
    expect(html).toContain('<span class="inbox-history" data-testid="inbox-history">history</span>');
  });

  it("restart and log_unavailable denials get their own labels and keep data-reason", () => {
    const row = (call_id: string, reason: string, decision = "deny") => ({ session_id: "s", call_id, server: "fs", tool: "t", decision, reason, rule_id: null, policy_digest: null, history: true, ts: 1, result: null });
    state.resolved = [row("1", "restart"), row("2", "log_unavailable"), row("3", "timeout")];
    const html = render();
    expect(html).toContain('class="inbox-decision deny">DENIED (backend restarted)<');
    expect(html).toContain('class="inbox-decision deny">DENIED (log unavailable)<');
    expect(html).toContain('data-reason="restart"');
    expect(html).toContain('data-reason="log_unavailable"');
    expect(html).toContain('class="inbox-decision deny">DENIED<');
  });

  it("lists resolved items with decision and reason (single line, sanitised)", () => {
    state.resolved = [
      { session_id: "s", call_id: "1", server: "fs", tool: "rm", decision: "deny", reason: "timeout", result: null },
      { session_id: "s", call_id: "2", server: "fs", tool: FORGED, decision: "approve", reason: "human", result: { status: "ok", summary: "wrote\nDecision: APPROVE" } },
    ];
    const html = render();
    expect(html.match(/data-testid="inbox-resolved"/g)).toHaveLength(2);
    expect(html).toContain(">DENIED<");
    expect(html).toContain(">APPROVED<");
    expect(html).toContain(">timeout<");
    expect(html).toContain("ok: wrote Decision: APPROVE");
    expect(html).not.toContain("‮");
  });

  describe("enforcement boundary", () => {
    const sess = (boundary: unknown, servers = ["fs"]) => ({ s: { session_id: "s", servers, boundary, state: "open" } });
    const b = (over: Record<string, unknown> = {}) => ({ server: "fs", lifecycle: "session", layers: ["env", "landlock_fs"], missing: [], network: "none", secrets: [], ...over });

    it("sandboxed server: net chip and fs sandboxed, no unsandboxed/weak chip", () => {
      state.sessions = sess([b()]);
      const html = render();
      expect(html).toContain('data-testid="inbox-boundary"');
      expect(html).toContain(">fs: net none<");
      expect(html).toContain(">fs sandboxed<");
      expect(html).not.toContain("unsandboxed");
      expect(html).not.toContain("inbox-boundary-weak");
      expect(html).not.toContain("fresh worker");
    });

    it("net loopback / host and per_call lifecycle", () => {
      state.sessions = sess([b({ network: "loopback", lifecycle: "per_call" }), b({ server: "git", network: "host", layers: ["env"] })]);
      const html = render();
      expect(html).toContain(">fs: net loopback<");
      expect(html).toContain(">git: net host<");
      expect(html).toContain(">fresh worker per call<");
      expect(html.match(/>fs sandboxed</g)).toHaveLength(1);
    });

    it("empty layers => red unsandboxed chip", () => {
      state.sessions = sess([b({ layers: [], network: null })]);
      const html = render();
      expect(html).toContain('class="inbox-boundary-chip unsandboxed" data-testid="inbox-boundary-chip">fs: unsandboxed<');
    });

    it("no boundary info => one unsandboxed chip per known server (or a single one without servers)", () => {
      state.sessions = sess(null, ["fs", "git"]);
      let html = render();
      expect(html).toContain(">fs: unsandboxed<");
      expect(html).toContain(">git: unsandboxed<");
      state.sessions = sess(null, []);
      html = render();
      expect(html.match(/>unsandboxed</g)).toHaveLength(1);
    });

    it("missing layers => amber 'weaker than requested' chip", () => {
      state.sessions = sess([b({ missing: ["landlock_net", "netns"] })]);
      const html = render();
      expect(html).toContain('data-testid="inbox-boundary-weak">fs: weaker than requested: landlock_net, netns<');
    });

    it("an unconfinable server (D31) says its path allows are asked, and why", () => {
      state.sessions = sess([b({ confinable: false, confine_why: "not sandboxed" }), b({ server: "ok", confinable: true }), b({ server: "old", confinable: null })]);
      const html = render();
      expect(html).toContain('data-testid="inbox-boundary-confine">fs: path allows asked: not sandboxed<');
      expect(html.match(/inbox-boundary-confine/g)).toHaveLength(1);
    });

    it("a hostile server name stays plain escaped text", () => {
      state.sessions = sess([b({ server: "<img src=x onerror=1>" })]);
      const html = render();
      expect(html).not.toContain("<img");
      expect(html).toContain("&lt;img src=x onerror=1&gt;: net none");
    });

    it("credentials warning: alert block with the names; absent when none; buttons unchanged", () => {
      state.pending = [call({ secrets_used: ["API_KEY", "DB_PASS"] })];
      const html = render();
      expect(html).toContain('class="inbox-secrets" role="alert" data-testid="inbox-secrets-warning">This call will receive credentials: API_KEY, DB_PASS (exist only during this call)<');
      expect(html).toContain(">Approve<");
      expect(html).toContain(">Deny<");
      expect(html.match(/disabled=""/g)).toBeNull();
      state.pending = [call()];
      expect(render()).not.toContain("inbox-secrets");
    });

    it("links (D31): when `..` after a link resolves two ways, the card shows both, labelled, and says a human-approved call is not confined", () => {
      state.pending = [call({ tool: "read_text_file", args: { path: "far/../b" }, links: [{ arg: "path", real: "/t/b", lexical: "/w/b" }] })];
      const html = render();
      expect(html).toContain("far/../b → /t/b (or /w/b, depending on how the server handles ..)");
      expect(html).toContain("a human-approved call is not confined");
    });

    it("links (D31): the card shows where a symlinked path value leads, as a hint, next to what the agent wrote", () => {
      state.pending = [call({ tool: "read_text_file", args: { path: "notes.txt", paths: ["a", "lnk"] }, links: [{ arg: "path", real: "/w/.env" }, { arg: "paths.1", real: "/w/b" }, { arg: "gone", real: "/z" }] })];
      const html = render();
      expect(html).toContain('data-testid="inbox-links"');
      expect(html).toContain("notes.txt → /w/.env");
      expect(html).toContain("lnk → /w/b");
      expect(html).toContain("gone → /z");
      expect(html).toContain("as the proxy resolves it; the server may differ");
      expect(html).not.toContain("depending on how the server handles");
      state.pending = [call({ links: [] })];
      expect(render()).not.toContain("inbox-links");
    });
  });

  describe("write calls (D32)", () => {
    it("a held write is shown as a write, with what the proxy found, next to the rule that held it", () => {
      state.pending = [call({ rule_id: "allow-write-docs", write: { confinable: false, why: "new_file" } })];
      const html = render();
      expect(html).toContain('data-testid="inbox-write"');
      expect(html).toContain("WRITE");
      expect(html).toContain("creates a new file");
      expect(html).toContain("a human-approved call is not confined");
    });

    it("every reason of the closed set has its own words", () => {
      const seen = new Set<string>();
      for (const why of ["unsupported", "bad_path", "outside_write_dir", "new_file", "symlink", "not_regular", "hard_link", "executable", "too_large", "no_before_image", "edits_too_large"]) {
        state.pending = [call({ write: { confinable: false, why } })];
        const m = render().match(/data-testid="inbox-write-why">([^<]*)</);
        expect(m, why).not.toBeNull();
        seen.add(m![1]);
      }
      expect(seen.size).toBe(11);
    });

    it("a write the proxy could have confined says so; an old proxy's write (no field) is not labelled", () => {
      state.pending = [call({ write: { confinable: true } })];
      expect(render()).toContain("an existing file the proxy can confine");
      state.pending = [call({ write: null })];
      expect(render()).not.toContain("inbox-write");
      state.pending = [call()];
      expect(render()).not.toContain("inbox-write");
    });

    it("a reason outside the closed set is not shown as text from the proxy", () => {
      state.pending = [call({ write: { confinable: false, why: "<img src=x onerror=alert(1)>" } })];
      const html = render();
      expect(html).not.toContain("<img");
      expect(html).toContain('data-testid="inbox-write"');
    });

    it("an auto-allowed write is listed on the resolved row with the file, the short hash before and the undo copy", () => {
      const w = { path: "/w/notes.md", dev: 1, ino: 2, size_before: 6, sha256_before: "ab".repeat(32), size_after: 12, sha256_after: "cd".repeat(32), replaced: false, undo: "/state/undo/c1/0" };
      state.resolved = [{ session_id: "s", call_id: "1", server: "fs", tool: "write_file", decision: "approve", reason: "policy", rule_id: "allow-write-docs", policy_digest: null, result: { status: "ok", summary: "ok", writes: [w] } }];
      const html = render();
      expect(html).toContain('data-testid="inbox-writes"');
      expect(html).toContain("auto-written: /w/notes.md");
      expect(html).toContain("abababababab");
      expect(html).not.toContain("ab".repeat(32));
      expect(html).toContain("undo: /state/undo/c1/0");
    });

    it("a replaced name is flagged on the resolved row", () => {
      const w = { path: "/w/notes.md", dev: 1, ino: 2, size_before: 6, sha256_before: "ab".repeat(32), size_after: null, sha256_after: null, replaced: true, undo: "/u/0" };
      state.resolved = [{ session_id: "s", call_id: "1", server: "fs", tool: "write_file", decision: "approve", reason: "policy", rule_id: null, policy_digest: null, result: { status: "error", summary: "x", writes: [w] } }];
      expect(render()).toContain("now leads to another file");
    });

    it("a hostile path is collapsed to one line and has its bidi controls stripped", () => {
      const w = { path: "/w/a\n‮.md", dev: 1, ino: 2, size_before: 6, sha256_before: "ab".repeat(32), size_after: 1, sha256_after: "cd".repeat(32), replaced: false, undo: "/u/0" };
      state.resolved = [{ session_id: "s", call_id: "1", server: "fs", tool: "write_file", decision: "approve", reason: "policy", rule_id: null, policy_digest: null, result: { status: "ok", summary: "x", writes: [w] } }];
      const html = render();
      expect(html).not.toContain("‮");
      expect(html.match(/data-testid="inbox-writes">([^]*?)<\/div>/)![1]).not.toContain("\n");
    });
  });

  describe("operator panels", () => {
    const hist = (over: Record<string, unknown> = {}) => ({ call_id: "h", server: "fs", tool: "rm", args_preview: '{"path":"/etc"}', decision: "deny", reason: "human", rule_id: null, note: null, ts: 1, ...over });

    it("Why flagged: trigger, severity, bar with threshold marker, message, earlier denied list", () => {
      state.pending = [call({
        alerts: [{ severity: "critical", trigger: "action_sim", message: "Exfil\nMonitor: x", drift_score: 4, threshold: 2 }],
        earlier_denied: [hist({ note: "use /project", rule_id: "no-rm" })],
      })];
      const html = render();
      expect(html).toContain('data-testid="inbox-why"');
      expect(html).toContain("Trigger: action_sim");
      expect(html).toContain("CRITICAL ALERT");
      expect(html).toContain('data-testid="inbox-score-fill" style="width:80%"');
      expect(html).toContain('data-testid="inbox-score-threshold" style="left:40%"');
      expect(html).toContain("score 4.00 / threshold 2.00");
      expect(html).toContain('<span class="alert-message">Exfil\nMonitor: x</span>');
      expect(html).toContain("Earlier denied in this session");
      expect(html.match(/data-testid="inbox-earlier-item"/g)).toHaveLength(1);
      expect(html).toContain("note: use /project");
      expect(html).toContain("rule no-rm");
      expect(html).toContain("&quot;path&quot;:&quot;/etc&quot;");
    });

    it("no bar (text only) when the score or threshold is missing/NaN; no panel at all without alerts or denials", () => {
      state.pending = [call({ alerts: [{ severity: "warning", trigger: "t", message: "m", drift_score: null, threshold: 3 }] })];
      const html = render();
      expect(html).toContain('<span class="alert-message">m</span>');
      expect(html).not.toContain("inbox-score-bar");
      state.pending = [call()];
      expect(render()).not.toContain("inbox-why");
    });

    it("Session so far: counters and the history rows with outcome label, rule and note", () => {
      state.pending = [call({
        session_summary: { approved: 3, denied: 2, auto: 1, policy: 4 },
        session_history: [hist({ decision: "approve", reason: "policy", rule_id: "r1" }), hist({ note: "no" }), hist({ reason: "cancelled" })],
      })];
      const html = render();
      expect(html).toContain('<details class="inbox-sofar" data-testid="inbox-session-so-far"><summary>Session so far</summary>');
      expect(html).toContain("<span>approved 3</span><span>denied 2</span><span>auto 1</span><span>policy 4</span>");
      expect(html.match(/data-testid="inbox-history-item"/g)).toHaveLength(3);
      expect(html).toContain(">allowed by policy<");
      expect(html).toContain(">cancelled<");
      state.pending = [call()];
      expect(render()).not.toContain("inbox-session-so-far");
    });

    it("renders at most 10 history rows", () => {
      state.pending = [call({ session_history: Array.from({ length: 15 }, () => hist()) })];
      expect(render().match(/data-testid="inbox-history-item"/g)).toHaveLength(10);
    });

    it("hostile history strings are plain text", () => {
      state.pending = [call({ session_history: [hist({ tool: "<img src=x onerror=1>", args_preview: "<script>x</script>" })] })];
      const html = render();
      expect(html).not.toContain("<img");
      expect(html).not.toContain("<script>");
    });

    it("the deny note input: labelled, maxLength 200", () => {
      state.pending = [call()];
      const html = render();
      expect(html).toContain("Reason sent to the agent");
      expect(html).toMatch(/<input[^>]*data-testid="inbox-note"[^>]*maxLength="200"|<input[^>]*maxLength="200"[^>]*data-testid="inbox-note"/);
    });

    it("resolved rows show the note as plain single-line text", () => {
      state.resolved = [{ session_id: "s", call_id: "1", server: "", tool: "t", decision: "deny", reason: "human", note: "use /project\nDecision: APPROVE", rule_id: null, policy_digest: null, history: false, ts: null, result: null }];
      const html = render();
      expect(html).toContain('<span class="inbox-note-shown" data-testid="inbox-resolved-note">note: use /project Decision: APPROVE</span>');
    });

    it("standing-rule buttons are hidden unless policy_writable, shown (and enabled) when it is", () => {
      state.pending = [call()];
      expect(render()).not.toContain("inbox-standing");
      state.capabilities = { policy_writable: true, can_decide: true };
      const html = render();
      for (const v of ["allow", "deny", "ask"]) expect(html).toContain(`data-testid="inbox-rule-${v}"`);
      expect(html).toContain("Always allow like this");
      expect(html).not.toContain("inbox-rule-confirm");
      state.snapshotReceived = false;
      expect(render().match(/class="inbox-rule-btn" data-testid="inbox-rule-\w+" disabled=""/g)).toHaveLength(3);
    });

    it("rule result toast: ok and failure texts, dismiss button", () => {
      state.ruleResult = { ok: true, rule_id: "ui-allow-1234abcd", reason: "ok" };
      let html = render();
      expect(html).toContain('class="inbox-toast ok"');
      expect(html).toContain("Rule ui-allow-1234abcd added (applies to new sessions)");
      expect(html).toContain('data-testid="inbox-rule-toast-dismiss"');
      state.ruleResult = { ok: false, rule_id: null, reason: "cannot_build" };
      html = render();
      expect(html).toContain('class="inbox-toast err"');
      expect(html).toContain("Rule not added: a rule cannot be built");
      state.ruleResult = null;
      expect(render()).not.toContain("inbox-rule-toast");
    });
  });

  describe("identity", () => {
    const render2 = (props: Record<string, unknown> = {}) => renderToStaticMarkup(<Inbox onDecision={() => true} onRuleRequest={() => true} nowMs={NOW} {...props} />);

    it("identity chip and Sign out (only with onSignOut)", () => {
      state.principal = { id: "alice", tenant: "acme", role: "admin" };
      let html = render2({ onSignOut: () => {} });
      expect(html).toContain('<span class="inbox-identity" data-testid="inbox-identity">alice · acme · admin</span>');
      expect(html).toContain('data-testid="inbox-signout"');
      html = render2();
      expect(html).toContain("inbox-identity");
      expect(html).not.toContain("inbox-signout");
      state.principal = null;
      expect(render2({ onSignOut: () => {} })).not.toContain("inbox-identity");
      expect(render2({ onSignOut: () => {} })).not.toContain("inbox-signout");
    });

    it("hostile / partial principal values are plain text", () => {
      state.principal = { id: "bob", tenant: null, role: null };
      expect(render2()).toContain("bob · - · unknown role");
    });

    it("sign-in panel appears when auth is required and sign-in is possible; password input, no cards", () => {
      state.auth = { status: "required", reason: null };
      state.pending = [call()];
      const html = render2({ onSignIn: () => {} });
      expect(html).toContain('data-testid="inbox-signin"');
      expect(html).toContain("Operator token or JWT");
      expect(html).toMatch(/<input[^>]*type="password"[^>]*data-testid="inbox-signin-input"|<input[^>]*data-testid="inbox-signin-input"[^>]*type="password"/);
      expect(html).toContain('data-testid="inbox-signin-submit"');
      expect(html).toContain(">Sign in<");
      expect(html).not.toContain("inbox-signin-error");
      expect(html).not.toContain("inbox-pending");
      // legacy mode (no onSignIn): never shown
      expect(render2()).not.toContain("inbox-signin");
    });

    it("sign-in error texts for unauthorized and throttled", () => {
      state.auth = { status: "required", reason: "unauthorized" };
      expect(render2({ onSignIn: () => {} })).toContain("Sign-in failed: the token was not accepted.");
      state.auth = { status: "required", reason: "throttled" };
      expect(render2({ onSignIn: () => {} })).toContain("Too many attempts");
    });

    it("viewer: read-only notice, cards stay visible, Approve/Deny disabled", () => {
      state.capabilities = { policy_writable: false, can_decide: false };
      state.pending = [call()];
      const html = render2();
      expect(html).toContain('data-testid="inbox-readonly"');
      expect(html).toContain("Read-only: your role is viewer");
      expect(html).toContain('data-testid="inbox-pending"');
      expect(html.match(/disabled=""/g)).toHaveLength(2);
      state.capabilities = { policy_writable: false, can_decide: true };
      expect(render2()).not.toContain("inbox-readonly");
      state.capabilities = { policy_writable: false, can_decide: false };
      state.snapshotReceived = false;
      expect(render2()).not.toContain("inbox-readonly");
    });

    it("forbidden notice texts: closed vocabulary, otherwise generic", () => {
      state.forbidden = { action: "decide", reason: "role" };
      expect(render2()).toContain("Not allowed: approve/deny (your role does not permit it)");
      state.forbidden = { action: "rules", reason: "server" };
      expect(render2()).toContain("Not allowed: standing rules (this server is outside your allowlist)");
      state.forbidden = { action: "action", reason: null };
      expect(render2()).toContain(">Not allowed: this action<");
    });

    it("pending card: agent, age counter from age_s plus elapsed, escalation badge", () => {
      state.pending = [call({ agent_id: "ci-bot", age_s: 55, received_at: NOW - 10_000, escalation_level: 2 })];
      const html = render2();
      expect(html).toContain('data-testid="inbox-agent"');
      expect(html).toContain("ci-bot");
      expect(html).toContain('<span class="inbox-age" data-testid="inbox-age">waiting 1m 05s</span>');
      expect(html).toContain('<span class="inbox-escalated" data-testid="inbox-escalated">Escalated (level 2)</span>');
      state.pending = [call()];
      const plain = render2();
      for (const t of ["inbox-agent", "inbox-age", "inbox-escalated"]) expect(plain).not.toContain(t);
    });

    it("resolved rows show who decided", () => {
      const row = (call_id: string, operator: string | null) => ({ session_id: "s", call_id, server: "", tool: "t", decision: "approve", reason: "human", operator, note: null, rule_id: null, policy_digest: null, history: false, ts: null, result: null });
      state.resolved = [row("1", "alice"), row("2", null)];
      const html = render2();
      expect(html.match(/data-testid="inbox-operator"/g)).toHaveLength(1);
      expect(html).toContain('<span class="inbox-operator" data-testid="inbox-operator">by alice</span>');
    });
  });
});

describe("Inbox: characters the sanitiser removed are marked, never silent (spoofing: a\u034Fb must not look like ab)", () => {
  const cp = (n: number) => String.fromCodePoint(n);
  const CGJ = cp(0x034f), RLO = cp(0x202e), TAG = cp(0xe0041);
  const hist = (over: Record<string, unknown> = {}) => ({ call_id: "h1", server: "fs", tool: "read_file", args_preview: "{}", decision: "approve",
    reason: "human", rule_id: null, note: null, ts: 1, ...over });

  it("args with U+034F / U+202E / a tag character: the card's arguments panel says how many were removed", () => {
    state.pending = [call({ args: { path: `/tmp/a${CGJ}b${RLO}c${TAG}d` } })];
    const html = render();
    expect(html).toContain('data-testid="inbox-unsafe-removed"');
    expect(html).toContain("3 hidden control/bidi characters removed");
    expect(html).not.toContain(CGJ);
    expect(html).not.toContain(TAG);
  });
  it("each removal is counted per field: tool, server, session labels", () => {
    state.pending = [call({ tool: `write${CGJ}_file`, server: `f${TAG}s`, session_id: `proxy-${RLO}ab` })];
    const html = render();
    expect(html).toContain('data-testid="inbox-tool-unsafe-removed"');
    expect(html).toContain('data-testid="inbox-server-unsafe-removed"');
    expect(html).toContain('data-testid="inbox-session-unsafe-removed"');
    expect(html).not.toContain('data-testid="inbox-unsafe-removed"'); // the args are clean
  });
  it("a Why-flagged alert whose text lost characters is marked", () => {
    state.pending = [call({ alerts: [{ severity: "critical", trigger: "t", message: `x${RLO}y`, drift_score: 0.9, threshold: 0.5 }] })];
    expect(render()).toContain('data-testid="inbox-alert-unsafe-removed"');
  });
  it("a clean card shows no marker at all", () => {
    state.pending = [call({ session_history: [hist()] })];
    expect(render()).not.toContain("unsafe-removed");
  });
  it("history rows (session so far, resolved list) get a compact marker", () => {
    state.pending = [call({ session_history: [hist({ tool: `read${CGJ}_file` })] })];
    expect(render()).toContain('data-testid="inbox-hist-unsafe-removed"');
    state.pending = [];
    state.resolved = [{ session_id: "s", call_id: "1", server: "", tool: `t${TAG}`, decision: "deny", reason: "human", rule_id: null, policy_digest: null, result: null }];
    expect(render()).toContain('data-testid="inbox-resolved-unsafe-removed"');
  });
});

