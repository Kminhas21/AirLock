# Operator UI (Inbox): what a held call shows and what you can do with it

## Finding your way
- **First visit.** A welcome line offers a 7-step tour ("Show me around") and the recorded demo. The tour is a panel under the tabs, not a popup, so waiting calls stay in reach; it opens the right
  tab and rings the part it talks about. Enter goes on, Escape ends it. **Guide** (top right) opens it again. That you saw it is remembered in this browser only.
- **Connect an agent** (Inbox, below the lists): a `proxy.json` with this server's address and the entry for the agent's MCP settings, each with a copy button. They hold placeholders, never a real token.
- **Two tabs.** *Session* runs the built-in demo agent; *Inbox* holds the calls of the agents you connected through the proxy. Both stay connected whichever is open: each tab shows
  the number of calls waiting for you, and so does the browser title, e.g. `(2) SENTINEL`.
- **No API key?** Session > "Recorded demo" plays a recorded run through the real approval gate. It is the default when the server has no model (`/health`: `demo_agent.live` is false).
  You approve or deny each call, but it is a recording: the agent's next steps do not change with your answers.
  The recording was made with `send_email` denied. Approve it and the demo ends there with a note, because the rest shows how the agent takes that no; deny it to see the way around and the alert.
- **Oldest call first.** The call closest to its deadline is on top and a new one is added at the BOTTOM.
- **A click counts only on a button that has stayed put.** Approve, Deny, "Always ..." and Confirm (also in the Session tab's graph) ignore the mouse until they have been at the same place on
  the screen for 0.6 s; they look dimmed meanwhile. So a click already on its way when a call is cancelled, times out, arrives or is decided elsewhere cannot hit the call that took its place.
  Scrolling does not start the wait, unless calls are arriving at the same moment: then click again. The keyboard is never delayed: its focus moves with the button, and after a decision it goes to the "Pending approval" heading.
- **"Unknown while disconnected"** means exactly that: calls may be waiting that the page cannot see. An empty list is only shown as empty once the server confirmed it.
- An alert stays on its step (the "! Alert" mark and the details panel). The banner stays while the call it is about waits for you.
- Keyboard: arrow keys switch tabs, Tab / Enter work everywhere, Escape closes the details panel.

## On every held call
- **Why flagged** (when a monitor alerted): trigger, severity, a score-vs-threshold bar, the alert text, and "Earlier denied in this session" (the calls whose denial the alert refers to).
  If a `denied_effect_match` alert fires on a call whose file name or value your own denial note named (e.g. you denied `/p/report.txt` with "save it as summary.md instead" and the agent proposes `/p/summary.md`), the alert is labelled
  "You suggested this in your denial note (summary.md)." and a critical one is shown as a warning. Limits: the name must be in the same directory as the call you denied (a note saying "summary.md" does not bless `/etc/cron.d/summary.md`),
  the name must be a whole word of the note (`summary.md` does not match `summary.mdx`) and must be the value of a field that the denied call also had and that CHANGED (a new or unchanged field never counts), only `denied_effect_match` is affected, and the alert is never suppressed: it is still shown, logged, and still stops a policy rule from auto-allowing the call.
- **Session so far**: counters (approved / denied / auto / policy) and the last 10 calls of this proxy session with a one-line argument preview. Previews redact values under secret-looking keys (`password`, `token`, ...);
  the live card shows the CURRENT call's arguments in full on purpose: you must see exactly what you approve.
- **Deny with a reason**: type a reason next to Deny (max 200 characters). The agent receives `Denied by SENTINEL: human (operator note: <your text>)`, so it can adapt ("use /project instead").
  Your note is also logged and shown in the history. It is shown to the agent as plain text; do not paste secrets.
- Approve and "Always allow" are off while part of the arguments is not shown (over-long arguments): nobody can approve what they could not read. The same when the browser cannot show a value exactly (a very large number). Deny still works.
- **Make it standing** (only if the backend runs with `SENTINEL_POLICY=<file>` AND `SENTINEL_POLICY_WRITABLE=1`): "Always allow like this", "Always deny", "Always ask". A confirm step states the scope in words:
  *exact arguments*, *this tool under the same folder*, or (deny/ask only) *this tool, any arguments*. "Always allow ... under the same folder" is offered
  for a call with exactly one path argument (a string, or a list with one entry); with two (a copy's source and target), a list of two or a nested
  one it answers cannot_build (the folder would bound only one). The backend builds the rule from the call you are looking at (the browser never sends a rule), validates the whole policy,
  writes it atomically (previous bytes kept in `<file>.bak`) and logs it first when the event log is on. **Rules apply to NEW proxy sessions only**; the call on screen is still yours to decide.
  At most 20 rule requests per minute. Closed set of outcomes: ok, not_writable, not_confirmed, unknown_call, scope_not_allowed, cannot_build, invalid_policy, write_failed, log_unavailable, rate_limited, policy_shared (identity mode: the policy file is also another tenant's, see docs/identity.md).

## Drift threshold
`drift_update` events now carry the detector's active threshold; the chart line and the node drawer use it (recorded replays without it fall back to 3.368). UI and backend can no longer disagree (B18).

## Safety notes
Everything the agent or a policy controls (tool names, arguments, rule ids, notes) is rendered as plain text, one line where labelled. Standing rules widen what runs without you: prefer *exact* or *under the same folder* for allow, and review `policy.json` (`policy_cli lint`) now and then.
See DECISIONS D20 and docs/policy.md.

Known limit of the "You suggested this" label: it is bound to a changed value at a key the denied call also had, but it cannot tell WHICH changed value made the monitor alert. An agent that keeps a denied recipient and
changes an unrelated existing field (say `subject`) to a whole word of your note can still earn the label. The call is still held, the alert is still shown and logged (as a warning), and the matched word is printed in
the message, so a harmless word gives it away.

