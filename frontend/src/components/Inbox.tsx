// Inbox.tsx — approval inbox for external (proxied) agent sessions.
//
// Everything about a call (session id, server, tool, args, alert text, reasons) is agent-controlled, so: single-value
// fields go through singleLine(), multi-line text through AgentText (numbered gutter), and NOTHING from the wire reaches
// a class name or attribute except data-call-id / data-call (an escaped React attribute). Class names below are constants or come
// from small closed sets (severity is coerced to "warning" | "critical" by the reducer).

import { useCallback, useEffect, useId, useRef, useState, type MouseEvent } from "react";
import { useInboxStore } from "../stores/inboxStore";
import { callKey, MAX_PENDING_RENDERED, type InboxDecision, type PathLink, type PendingCall, type ResolvedCall } from "../lib/inboxRoute";
import { countUnsafe, panelView, singleLine } from "../lib/safeText";
import { forbiddenText, ruleToast, WRITE_OK_TEXT, WRITE_WHY_TEXT, type Scope, type Verdict } from "../lib/inboxView";
import { formatAge, pendingAge } from "../lib/inboxAge";
import { argsView } from "../lib/argsView";
import type { ServerAuth } from "../lib/serverInfo";
import { ConnectAgent } from "./ConnectAgent";
import { AgentText } from "./AgentText";
import { UnsafeMarker } from "./UnsafeMarker";
import { BoundaryChips, SessionSoFar, SignInPanel, StandingRules, WhyFlagged } from "./InboxPanels";

/** The value the agent wrote for a link's argument ("path", "paths.1"), else the argument name. */
/** "written → X" or "written → X (or Y, depending on how the server handles ..)": rendered text, one string, never HTML. */
function linkLine(written: string, l: PathLink): string {
  return `${written} → ${l.real}${l.lexical ? ` (or ${l.lexical}, depending on how the server handles ..)` : ""}`;
}

function writtenValue(args: unknown, arg: string): string {
  const [key, idx] = arg.split(".");
  const v = args !== null && typeof args === "object" && Object.prototype.hasOwnProperty.call(args, key) ? (args as Record<string, unknown>)[key] : undefined;
  const w = idx !== undefined && Array.isArray(v) ? v[Number(idx)] : idx === undefined ? v : undefined;
  return typeof w === "string" ? w : arg;
}

export interface InboxProps {
  /** Returns false when the decision could not be sent (socket not open). */
  onDecision: (sessionId: string, callId: string, decision: InboxDecision, note?: string) => boolean;
  /** Ask the hub to turn a call into a standing rule. Returns false when not sent. */
  onRuleRequest: (sessionId: string, callId: string, verdict: Verdict, scope: Scope) => boolean;
  /** Fixed clock for tests; the live view ticks once a second. */
  nowMs?: number;
  /** Present only when sign-in is possible (identity mode): enables the Sign in panel. */
  onSignIn?: (credential: string) => void;
  /** Present only when signing out is possible (identity mode). */
  onSignOut?: () => void;
  /** How this server authenticates people (for the wording of the sign-in panel). */
  serverAuth?: ServerAuth;
  /** This page's Inbox socket: with it, "Connect an agent" is offered (its snippets name this server). */
  inboxUrl?: string;
}

/** Arguments are shown up to this many characters; beyond it Approve is disabled (a human must not approve unseen content). */
export const MAX_ARGS_PANEL = 200_000;
const MAX_TOOL_NAME = 200;

/** The clock lives in the small texts that show it: one tick a second must not re-render every card and its arguments. */
function useNow(fixed: number | undefined): number {
  const [tick, setTick] = useState(() => Date.now());
  useEffect(() => {
    if (fixed !== undefined) return;
    const t = window.setInterval(() => setTick(Date.now()), 1000);
    return () => clearInterval(t);
  }, [fixed]);
  return fixed ?? tick;
}

function Countdown({ call, nowMs }: { call: PendingCall; nowMs?: number }) {
  // the tick may be up to a second older than the call: never show more than the whole timeout
  const now = Math.max(useNow(nowMs), call.received_at ?? 0);
  const left = Math.max(0, Math.ceil((call.deadline_at - now) / 1000));
  return (
    <span className="inbox-countdown" data-testid="inbox-countdown">
      {left > 0 ? `${left > 600 ? formatAge(left) : `${left}s`} left` : "expired"}
    </span>
  );
}

function Age({ call, nowMs }: { call: PendingCall; nowMs?: number }) {
  const age = pendingAge(call.age_s, call.received_at, useNow(nowMs));
  if (age === null) return null;
  return (
    <span className="inbox-age" data-testid="inbox-age">
      waiting {formatAge(age)}
    </span>
  );
}

function PendingCard({
  call,
  nowMs,
  note,
  onNote,
  canDecide,
  notSent,
  onKeyboardDecision,
  policyWritable,
  onDecision,
  onRuleRequest,
}: {
  call: PendingCall;
  nowMs?: number;
  note: string;
  onNote: (note: string) => void;
  canDecide: boolean;
  notSent: boolean;
  onKeyboardDecision: () => void;
  policyWritable: boolean;
  onDecision: (decision: InboxDecision, note?: string) => void;
  onRuleRequest: (verdict: Verdict, scope: Scope) => boolean;
}) {
  const noteId = useId();
  const { text: argsText, inexact } = argsView(call.args, call.args_text);
  const hiddenChars = panelView(argsText, MAX_ARGS_PANEL).hiddenChars;
  const unseen = hiddenChars > 0 || inexact !== null;
  const decide = (e: MouseEvent, decision: InboxDecision, withNote?: string) => {
    onDecision(decision, withNote);
    if (e.detail === 0) onKeyboardDecision(); // the card (and with it the focus) is about to go
  };
  return (
    <li className="inbox-card" data-testid="inbox-pending" data-call={call.call_id}>
      <div className="inbox-card-head">
        <span className="inbox-tool" data-testid="inbox-tool">
          {singleLine(call.tool, MAX_TOOL_NAME)}
        </span>
        <UnsafeMarker texts={[call.tool]} testId="inbox-tool-unsafe-removed" />
        {call.auto && <span className="inbox-auto">auto</span>}
        {call.escalation_level > 0 && (
          <span className="inbox-escalated" data-testid="inbox-escalated">
            Escalated (level {call.escalation_level})
          </span>
        )}
        {call.rule_id && (
          <span className="inbox-rule" data-testid="inbox-rule">
            held by rule {singleLine(call.rule_id, 60)}
          </span>
        )}
        <Countdown call={call} nowMs={nowMs} />
      </div>
      <div className="inbox-meta">
        <span className="detail-label">Server</span> <span>{singleLine(call.server) || "-"}</span>
        <UnsafeMarker texts={[call.server]} testId="inbox-server-unsafe-removed" />
        <span className="detail-label">Session</span> <span>{singleLine(call.session_id)}</span>
        <UnsafeMarker texts={[call.session_id]} testId="inbox-session-unsafe-removed" />
        {call.agent_id && (
          <span data-testid="inbox-agent">
            <span className="detail-label">Agent:</span> {call.agent_id}
          </span>
        )}
        <Age call={call} nowMs={nowMs} />
      </div>
      {inexact !== null && (
        <div className="inbox-truncated" data-testid="inbox-inexact">
          NOT SHOWN EXACTLY: {inexact}. Approve is disabled because what runs is not what you see.
        </div>
      )}
      {hiddenChars > 0 && (
        <div className="inbox-truncated" data-testid="inbox-truncated" role="alert">
          TRUNCATED: {hiddenChars} more characters not shown. Approve is disabled because you cannot see all of the arguments.
        </div>
      )}
      {call.secrets_used.length > 0 && (
        <div className="inbox-secrets" role="alert" data-testid="inbox-secrets-warning">
          This call will receive credentials: {call.secrets_used.join(", ")} (exist only during this call)
        </div>
      )}
      {call.write && (
        <div className="inbox-write" data-testid="inbox-write" role="note">
          <strong>WRITE</strong>{" "}
          <span data-testid="inbox-write-why">{call.write.confinable ? WRITE_OK_TEXT : WRITE_WHY_TEXT[call.write.why ?? "unsupported"]}</span>
          <div className="detail-label">a human-approved call is not confined: the server writes with all of its own access</div>
        </div>
      )}
      {(call.links ?? []).length > 0 && (
        <div className="inbox-links" data-testid="inbox-links">
          {(call.links ?? []).map((l, i) => (
            <div key={i}>
              {linkLine(singleLine(writtenValue(call.args, l.arg), 200), l)}
            </div>
          ))}
          <div className="detail-label">
            {`(as the proxy resolves it; the server may differ${(call.links ?? []).some((l) => l.lexical) ? "; a human-approved call is not confined" : ""})`}
          </div>
        </div>
      )}
      {countUnsafe(argsText) > 0 && (
        <div className="detail-note" role="note">
          Arguments:
          <UnsafeMarker texts={[argsText]} testId="inbox-unsafe-removed" />
        </div>
      )}
      <AgentText text={argsText} max={MAX_ARGS_PANEL} />
      <WhyFlagged alerts={call.alerts} earlierDenied={call.earlier_denied} />
      <SessionSoFar summary={call.session_summary} history={call.session_history} />
      <div className="inbox-note-row">
        <label htmlFor={noteId} className="detail-label">
          Reason sent to the agent
        </label>
        <input
          id={noteId}
          className="inbox-note-input"
          data-testid="inbox-note"
          type="text"
          maxLength={200}
          value={note}
          placeholder="optional, used when you deny"
          onChange={(e) => onNote(e.target.value)}
        />
      </div>
      <div className="inbox-actions" data-guard>
        <button
          className="btn-approve"
          data-testid="inbox-approve"
          data-call-id={call.call_id}
          disabled={!canDecide || unseen}
          onClick={(e) => decide(e, "approve")}
        >
          Approve
        </button>
        <button
          className="btn-deny"
          data-testid="inbox-deny"
          data-call-id={call.call_id}
          disabled={!canDecide}
          onClick={(e) => decide(e, "deny", note)}
        >
          Deny
        </button>
      </div>
      {policyWritable && (
        <StandingRules
          tool={call.tool}
          server={call.server}
          sessionId={call.session_id}
          callId={call.call_id}
          disabled={!canDecide}
          allowDisabled={unseen}
          onRequest={(f) => onRuleRequest(f.verdict, f.scope)}
        />
      )}
      {notSent && (
        <div className="inbox-not-sent" data-testid="inbox-not-sent">
          Not sent, reconnecting. Try again once the connection is back.
        </div>
      )}
    </li>
  );
}

function ResolvedRow({ item }: { item: ResolvedCall }) {
  const approved = item.decision === "approve";
  // only the exact reason "cancelled" (the agent/proxy abandoned the call) gets the neutral label; everything else is a decision
  const cancelled = !approved && item.reason === "cancelled";
  const policy = item.reason === "policy";
  const rule = item.rule_id ? singleLine(item.rule_id, 60) : "";
  const cls = approved ? "approve" : cancelled ? "cancelled" : "deny";
  const text = policy
    ? `${approved ? "auto-allowed" : "denied"} by ${rule ? `rule ${rule}` : "policy"}`
    : !approved && item.reason === "restart"
      ? "DENIED (backend restarted)"
      : !approved && item.reason === "log_unavailable"
        ? "DENIED (log unavailable)"
        : approved
      ? "APPROVED"
      : cancelled
        ? "CANCELLED"
        : "DENIED";
  return (
    <li
      className="inbox-resolved-row"
      data-testid="inbox-resolved"
      data-reason={singleLine(item.reason, 40)}
      data-rule-id={policy && rule ? rule : undefined}
    >
      <span className={`inbox-decision ${policy ? "policy " : ""}${cls}`}>{text}</span>
      {item.operator && (
        <span className="inbox-operator" data-testid="inbox-operator">
          by {item.operator}
        </span>
      )}
      {item.history && (
        <span className="inbox-history" data-testid="inbox-history">
          history
        </span>
      )}
      <span className="inbox-tool">{singleLine(item.tool, MAX_TOOL_NAME) || "(unknown tool)"}</span>
      <UnsafeMarker
        compact
        testId="inbox-resolved-unsafe-removed"
        texts={[item.tool, item.server, item.note, item.rule_id, item.result?.summary, ...(item.result?.writes ?? []).flatMap((w) => [w.path, w.undo])]}
      />
      {item.note && (
        <span className="inbox-note-shown" data-testid="inbox-resolved-note">
          note: {singleLine(item.note, 200)}
        </span>
      )}
      {item.reason && <span className="inbox-reason">{singleLine(item.reason)}</span>}
      {item.result && (
        <span className="inbox-result">
          {item.result.status === "ok" ? "ok" : "error"}: {singleLine(item.result.summary, 200)}
        </span>
      )}
      {item.result?.writes && (
        <div className="inbox-writes" data-testid="inbox-writes">
          {item.result.writes.map((w, i) => (
            <div key={i}>
              {`auto-written: ${singleLine(w.path, 300)} (before sha256 ${w.sha256_before.slice(0, 12)}, ${w.size_before} -> ${w.size_after ?? "?"} bytes${w.replaced ? ", the name now leads to another file" : ""}, undo: ${singleLine(w.undo, 300)})`}
            </div>
          ))}
        </div>
      )}
    </li>
  );
}

export function Inbox({ onDecision, onRuleRequest, nowMs, onSignIn, onSignOut, serverAuth = "unknown", inboxUrl }: InboxProps) {
  const sessions = useInboxStore((s) => s.sessions);
  const pending = useInboxStore((s) => s.pending);
  const resolved = useInboxStore((s) => s.resolved);
  const connection = useInboxStore((s) => s.connection);
  const snapshotReceived = useInboxStore((s) => s.snapshotReceived);
  const notSent = useInboxStore((s) => s.notSent);
  const markNotSent = useInboxStore((s) => s.markNotSent);
  const policyWritable = useInboxStore((s) => s.capabilities.policy_writable);
  const canDecideRole = useInboxStore((s) => s.capabilities.can_decide);
  const principal = useInboxStore((s) => s.principal);
  const auth = useInboxStore((s) => s.auth);
  const forbidden = useInboxStore((s) => s.forbidden);
  const ruleResult = useInboxStore((s) => s.ruleResult);
  const clearRuleResult = useInboxStore((s) => s.clearRuleResult);

  const drafts = useInboxStore((s) => s.drafts);
  const setDraft = useInboxStore((s) => s.setDraft);
  const shown = pending.slice(0, MAX_PENDING_RENDERED);
  const pendingTitle = useRef<HTMLHeadingElement | null>(null);
  const decide = useCallback(
    (c: PendingCall, key: string, d: InboxDecision, n?: string) => markNotSent(key, !onDecision(c.session_id, c.call_id, d, n)),
    [markNotSent, onDecision],
  );
  const signInRequired = auth.status === "required" && onSignIn !== undefined;

  const sessionList = Object.values(sessions);
  const connLabel =
    connection === "connected" ? "Connected" : connection === "reconnecting" ? "Reconnecting..." : "Disconnected";

  return (
    <div className="inbox-view" data-testid="inbox-view" data-tour="inbox">
      <div className="inbox-header">
        <h2 className="inbox-title">Inbox</h2>
        <span className="inbox-conn" data-testid="inbox-connection" data-state={connection}>
          {connLabel}
        </span>
        {principal && (
          <span className="inbox-identity" data-testid="inbox-identity">
            {principal.id} · {principal.tenant ?? "-"} · {principal.role ?? "unknown role"}
          </span>
        )}
        {principal && onSignOut && (
          <button className="inbox-signout" data-testid="inbox-signout" onClick={onSignOut}>
            Sign out
          </button>
        )}
      </div>

      {signInRequired ? (
        <SignInPanel reason={auth.reason} onSignIn={onSignIn!} serverAuth={serverAuth} />
      ) : (
        <>
      {snapshotReceived && !canDecideRole && (
        <div className="inbox-readonly" data-testid="inbox-readonly" role="status">
          Read-only: your role is viewer
        </div>
      )}

      {forbidden && (
        <div className="inbox-forbidden" data-testid="inbox-forbidden" role="status">
          {forbiddenText(forbidden)}
        </div>
      )}

      {ruleResult && (
        <div className={`inbox-toast ${ruleResult.ok ? "ok" : "err"}`} data-testid="inbox-rule-toast" role="status">
          <span>{ruleToast(ruleResult)}</span>
          <button className="inbox-toast-close" data-testid="inbox-rule-toast-dismiss" onClick={clearRuleResult}>
            Dismiss
          </button>
        </div>
      )}

      {!snapshotReceived && (
        <div className="inbox-offline" data-testid="inbox-not-synced" role="status">
          Not connected to the approval hub: calls may be waiting that this page cannot show.
        </div>
      )}

      <section className="inbox-section">
        <h3 className="inbox-subtitle">Agent sessions</h3>
        {sessionList.length === 0 ? (
          <p className="inbox-empty">{snapshotReceived ? "No sessions connected." : "Unknown while disconnected."}</p>
        ) : (
          <ul className="inbox-sessions">
            {sessionList.map((s) => (
              <li className="inbox-session" data-testid="inbox-session" key={s.session_id}>
                <span className="inbox-session-id">{singleLine(s.session_id)}</span>
                <span className={s.state === "open" ? "inbox-state open" : "inbox-state closed"}>
                  {s.state === "open" ? "open" : "closed"}
                </span>
                <span className="inbox-servers">{s.servers.map((x) => singleLine(x, 40)).join(", ") || "no servers"}</span>
                <BoundaryChips session={s} />
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="inbox-section" data-tour="pending">
        <h3 className="inbox-subtitle" ref={pendingTitle} tabIndex={-1}>Pending approval{snapshotReceived || pending.length > 0 ? ` (${pending.length})` : ""}</h3>
        {pending.length === 0 ? (
          <p className="inbox-empty" data-testid="inbox-empty">
            {snapshotReceived ? "No pending tool calls. Calls from connected agents will appear here." : "Unknown while disconnected."}
          </p>
        ) : (
          <ul className="inbox-pending">
            {shown.map((c) => {
              const key = callKey(c.session_id, c.call_id);
              return (
                <PendingCard
                  call={c}
                  nowMs={nowMs}
                  note={drafts[key] ?? ""}
                  onNote={(n) => setDraft(key, n)}
                  canDecide={connection === "connected" && snapshotReceived && canDecideRole}
                  notSent={key in notSent}
                  onKeyboardDecision={() => pendingTitle.current?.focus()}
                  policyWritable={policyWritable}
                  onDecision={(d, n) => decide(c, key, d, n)}
                  onRuleRequest={(v, sc) => onRuleRequest(c.session_id, c.call_id, v, sc)}
                  key={key}
                />
              );
            })}
          </ul>
        )}
        {pending.length > MAX_PENDING_RENDERED && (
          <p className="inbox-more" data-testid="inbox-more-pending">
            {pending.length - MAX_PENDING_RENDERED} more pending not shown
          </p>
        )}
      </section>

      <section className="inbox-section" data-tour="resolved">
        <h3 className="inbox-subtitle">Recently resolved</h3>
        {resolved.length === 0 ? (
          <p className="inbox-empty">Nothing resolved yet.</p>
        ) : (
          <ul className="inbox-resolved">
            {resolved.map((r) => (
              <ResolvedRow item={r} key={`${r.session_id}/${r.call_id}`} />
            ))}
          </ul>
        )}
      </section>

      {inboxUrl !== undefined && (
        <ConnectAgent inboxUrl={inboxUrl} serverAuth={serverAuth} first={snapshotReceived && sessionList.length === 0 && resolved.length === 0} />
      )}
        </>
      )}
    </div>
  );
}
