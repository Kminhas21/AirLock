# Durable, tamper-evident event log (opt-in)

An append-only, hash-chained SQLite log of everything the approval hub does. Every record is written **before** its effect, so a restart loses nothing, every proposed call
has exactly one decision, and edits to the file are detectable (with a key, also by someone who rewrites the whole file: see the last section). If the log cannot be written, held calls are denied (`log_unavailable`); a hub whose log is unusable refuses every proxy session.

## Turn it on
```
SENTINEL_EVENT_LOG=/var/lib/sentinel/events.db      # required to enable it
SENTINEL_LOG_KEY=<at least 16 characters>             # HMAC key: every record and checkpoint carries a MAC (strongly recommended)
SENTINEL_LOG_ANCHOR=/var/lib/sentinel/events.anchor   # optional; default <db>.anchor
SENTINEL_LOG_RESULTS=1                                # optional: also store tool-output summaries (scrubbed); default stores status + length only
```
The database file is created with mode 0600, and so is `<db>.lock` beside it: the hub holds an advisory lock (flock) on that file for as long as it has the
log open, so a second hub on the same log is kept out (every proxy session gets `log_unavailable`, `/health` 503; it retries every 2 s and takes over once the
first has closed the log) and `rotate` / `migrate` refuse to run. The system drops
the lock when the hub stops or crashes; the empty file stays (leave it there). The log needs a local disk that supports flock.
Do not run a hub or `rotate` / `migrate` on another hard link of the log: the lock goes by path (symbolic links are followed), so it cannot see that; the hub warns when the log has one. Without `SENTINEL_EVENT_LOG` nothing is logged and nothing changes.

## What is recorded (kinds)
`log_open`, `proxy_hello` (servers, monitor mode, policy / registry digests, frozen-model hash), `call_proposed` (server, tool, redacted args, alerts, policy verdict and rule),
`decision` (approve/deny, reason, actor `human|policy|auto|system`, rule id), `call_result` (status, length), `proxy_close`, `checkpoint`.
Identity mode also writes `auth_failed`, `notification` and `identity_revoked` (an open connection closed because the identity file no longer
backs it: `{kind: operator|agent, id, tenant, reason: revoked|expired|changed|scope|identity_unavailable}`, plus `socket: demo` when it was an operator's
running `/ws` demo-agent session; agents carry their session id; never a credential).
A `call_result` `{status: not_delivered, reason: agent_revoked}` follows an approve that was recorded but never reached its proxy because the
agent was revoked at that moment (the proxy treats the lost link as a deny). A `policy_rule_added` record is written BEFORE the policy file
changes (write-ahead) and records intent, not proof: the write can still fail or be refused (for example the operator was revoked in between);
the proof that a rule is in force is the policy digest chain (`digest_before` here, the digest in later `proxy_hello` / `call_proposed` records).
Restart: on startup every `call_proposed` without a `decision` gets one (deny, reason `restart`, actor `system`): the proxy already denied those calls when the connection dropped.
In identity mode `call_proposed` records the session's `tenant`, and the restart denial copies it (with `operator: null`), so the call
shows in that tenant's history after the restart. A tenant's history shows only decisions whose `tenant` is that tenant AND whose session id
is `<tenant>/...`; a decision with no tenant (legacy mode, or a restart denial written before this was fixed) is shown to no tenant: only
a legacy hub and `eventlog_cli` see it.
The Inbox shows recent history from the log after a restart ("history" badge).

## Privacy
Values under secret-looking keys (`password`, `secret`, `token`, `apikey`, `authorization`, `cookie`, `credential`, `private_key`, `access_key`) are stored as `[REDACTED]`; long strings are cut;
a payload over 64 KB keeps its small fields (server, tool, tenant, alerts, policy verdict ...) and its largest ones (usually `args`, or a result's `writes`) become stubs with
their size and sha256 (`_truncated` lists the replaced fields; only a payload of thousands of small fields, and records written by older versions, are replaced whole, `_truncated: true`). Free text that may echo a secret (alert messages, tool output) is scrubbed of that call's secret argument values before it is stored,
and tool output is not stored at all unless `SENTINEL_LOG_RESULTS=1`. Redaction is by key NAME and known VALUE: a secret in a differently-named field or in free text that does not match is stored. Review before logging sensitive systems.

## Tools (`cd server && python -m eventlog_cli ...`)
Reading works beside a running hub. A log that was closed cleanly cannot be read from a directory you cannot write to (SQLite needs its `-shm` file there): copy it and its `.anchor` first.
- `verify <db> [--key-env SENTINEL_LOG_KEY] [--anchor PATH]`: exit 0 ok, 1 tampering or problems (prints the first bad seq and every problem), 2 unreadable.
- `migrate <db> [--key-env NAME] [--anchor PATH] [--accept-unsealed-tail]` (hub STOPPED; refused while a hub has the log open): upgrade a log written before per-record MACs (schema v1) in place; see "Upgrading" below. Exit 0 migrated or already current, 1 refused (nothing changed), 2 unreadable / bad arguments.
- `show <db> --session S [--call C]`: readable timeline. `export <db> --jsonl [--session S]`: one JSON object per event.
- `policy-test <db> <policy.json> [--registry reg.json]`: evaluate the LOGGED proposals with a policy and compare with what the human actually decided (including "the policy would have auto-allowed a call the human denied"). A call whose arguments were too large to store counts as `ask` where the policy would allow it.
- `replay <db> --session S [--monitor rules|action_sim] [--json]`: re-run one LOGGED session through a fresh monitor, built like the live hub's, feeding back the logged human decisions. Prints, per proposal, the original decision and the alerts the monitor raises NOW, and how many alerts fired on a call a human approved. The header names the monitor mode actually used (a fallback to `rules`, which never alerts, is flagged). Exit 1 if the session has no proposals (one whose arguments were too large to store is skipped). Stored args are already redacted; only a short preview is printed.
- `rotate <db> [--archive-dir DIR] [--key-env NAME]` (hub STOPPED): verifies the log, refuses if it is tampered, if the key does not match the log (keyed vs unkeyed), or while a hub has the log open (exit 1, nothing moved; a hub older than this check is only noticed mid-write, so stop it first), moves it and its `.anchor` to `<stem>-<UTC stamp>-seq<N>.db` (0600, never overwrites), then starts a new log whose first event after `log_open` is `log_continues` (archive name, head seq/hash).
- `verify <db> --previous ARCHIVE`: also verifies the archive (same key) and checks its head against `log_continues`; a mismatch, a missing `log_continues` or a missing or failing archive exits 1. Without `--previous`, `verify` prints a NOTE naming the archive. `--previous` and `rotate` need the SAME key for the log and its archive (`rotate` refuses a keyed log without the key, and an unkeyed log with one).

## What tamper evidence does and does not give you
**With a key** every record carries `HMAC(key, "sentinel-event-v2\n<seq>\n<hash>")` (column `mac`; the record's hash chains every earlier record, so its MAC vouches
for the whole prefix), and every checkpoint and anchor line carries one too. Keyed `verify` and the hub's start-up require a valid MAC on EVERY record, so someone with
write access to the files but **without the key** cannot edit, delete, reorder or insert records, rebuild the chain (for example flip a denial to an approval, drop the
checkpoints and the anchor file and recompute the public hashes), append a forged record, or leave records without a MAC (an "unkeyed segment"): each fails `verify`
(exit 1, the first bad seq is named) and the hub refuses the log (every proxy session gets `log_unavailable`, as for any unusable log). A hub started without the key on
a keyed log refuses it too, instead of appending unkeyed records; a key cannot be added to an existing unkeyed log (its records have no MACs).

It does **not** protect against: someone holding the key and the disk; **a whole other valid log made with the same key** (another hub or tenant that shares
it: its records all carry valid MACs, so a swapped-in file, with its own anchor, verifies; use **one key per hub**, never a shared one); and **truncation**: whole records removed from the END of the log (with the head fixed), or both
files rolled back to an older copy, leave a log whose every remaining record still has a valid MAC. The anchor file catches a cut back past an anchored checkpoint
(checkpoints every 100 events / 60 s and at clean shutdown) only while its own lines are intact; an attacker who can also cut the anchor file's tail, or who cuts only
records after the last checkpoint, leaves no trace. Only a copy of the anchor lines kept OFF this host (shipped elsewhere, append-only) would show that; that is not built.
**Without a key** edits, deletes, reorders and inserts are detected (chain), but a forged record appended at the end, a truncated tail, and a chain rebuilt together with
the anchor file are NOT: the hashes are public, so an unkeyed log proves internal consistency only. Without a key `verify` says so.

## Upgrading a log written before per-record MACs (schema v1)
Logs written before this change (`PRAGMA user_version` 1) carry MACs on checkpoints only, which is exactly what let a log be rebuilt without the key. A keyed `verify` fails
on such a log; an unkeyed `verify`, `show`, `export`, `policy-test` and `replay` still read it.
**At hub start-up the log is migrated automatically when that is safe**, by exactly the rules of `migrate` below: it verifies under the old rules, and either it is keyed, the
hub has the same key and its last record is a checkpoint with a valid MAC (what a normal stop leaves: the hub writes a final checkpoint when it shuts down cleanly), or it is
unkeyed. One WARNING line in the hub's log says it was migrated. In every other case (a crash left records after the last checkpoint, the log does not verify, the key is
missing or wrong) the hub **refuses** the log (an error naming `eventlog_cli migrate` and `--accept-unsealed-tail`; every proxy session gets `log_unavailable`) and changes nothing.
To migrate by hand, run `python -m eventlog_cli migrate events.db` (same key as the hub) with **every hub that uses this file stopped**, old and new: a hub of
the previous version still running on it would keep appending records without MACs, and the migrated log would then fail keyed verification (and the new hub
would refuse it). A running hub of this version is detected and `migrate` refuses; one from before the log lock is caught only mid-write, not when idle.
It verifies the log under the old rules and then, for a keyed log, also requires its **last record to be a checkpoint with a valid MAC** (what a clean shutdown leaves):
that MAC is the only thing in a v1 log an attacker without the key cannot forge, and it vouches for every earlier record. Then it adds the `mac` column and stamps every
record (hashes, seqs and the head are unchanged, so an archive still matches its `log_continues` link). It refuses, changing nothing, a log that does not verify, a
keyed log without the key (or with the wrong one), and a keyed log whose last records come after the last checkpoint (a crash, or a rewrite): if you trust those records,
`--accept-unsealed-tail` adopts them and prints how many were taken on your word. Migrate archives made by `rotate` the same way before `verify --previous` with a key. An
unkeyed log is migrated without MACs (it stays unkeyed). Alternatively, `rotate` an unkeyed v1 log: the new log starts at schema v2.
Retention: events are never deleted inside a live log (that would break the chain). Rotate, then delete archives older than your policy; that destroys that history's evidence and `verify --previous` will report the missing archive.
Limits: append-only (retention is by rotation only), SQLite only, replays logged proposals through policies (`policy-test`) and monitors (`replay`), single host. See DECISIONS D19.

Replay note: a `proxy_cancel` that carries reason `timeout` is logged as `timeout`, exactly like the hub's own timeout, but the live hub registers only the latter with the monitor; `replay` registers both, so it can show one extra denied-effect alert for proxy-reported timeouts.
