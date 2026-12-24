# Identity, tenancy and escalation (opt-in; MCP proxy + Inbox)

Without `SENTINEL_IDENTITY_FILE` nothing changes: one shared `SENTINEL_WS_TOKEN`, one implicit tenant. With it, the hub knows WHO is asking (agents) and WHO is deciding (operators), keeps tenants apart, enforces roles, escalates unanswered approvals and records who did what.

## Set up
```
cd server
export SENTINEL_IDENTITY_FILE=/etc/sentinel/identity.json        # or pass --file <path> AFTER the subcommand
python -m identity_cli add-operator alice --tenant acme --role admin --create-tenant      # prints alice's token ONCE
python -m identity_cli add-operator bob --tenant acme --role approver --servers 'fs,git*'
python -m identity_cli add-operator vera --tenant acme --role viewer
python -m identity_cli add-agent ci-bot --tenant acme --servers fs                        # prints the agent token ONCE
python -m identity_cli list; python -m identity_cli lint
SENTINEL_IDENTITY_FILE=/etc/sentinel/identity.json uvicorn main:app --port 8080
```
The file stores only SHA-256 digests of tokens (0600, atomic writes, `.bak`). Lose a token => `rotate <id>`; leaver => `revoke <id>`; `lint` checks the file. Full schema: `docs/plans/IDENTITY.md`.
- **Agents (proxies)**: set `SENTINEL_AGENT_TOKEN` in the proxy's environment; it is sent as `Authorization: Bearer ...` (never in the URL).
- **Operators (Inbox)**: the Inbox shows a Sign in panel; paste your token (or a JWT from your SSO tooling). It is sent as the first frame of the websocket, kept in memory and `sessionStorage` only, cleared on Sign out.
- **JWT operators**: add `"jwt": {"issuer", "audience", "algorithms": ["RS256"], "public_key_file" | "jwks_file"}` and give the operator `"jwt_sub"`. Verified offline: algorithm allowlist (never `none`/HS*), `exp`, `iss`, `aud` required. Use short expiries: there is no revocation list for JWTs.

## Roles and tenants
`viewer` sees; `approver` approves/denies; `admin` also creates standing rules. A tenant's operators see ONLY their tenant's sessions, calls, alerts, history and rule results; a decision on another tenant's call is silently ignored. Operator `servers` globs limit which downstream servers they may decide for; agent `servers` globs limit what a proxy may declare (`forbidden_server`). Session ids are scoped per tenant. Per tenant you can set `policy_file` and `gate_timeout_s`.

**The server label of each call is checked.** Policy rules (`when.server`) and operator `servers` scopes trust the `server` a proxy names on
each call, so the hub accepts a call only if that label is non-empty, is one of the servers the proxy declared in its hello (exact match), and
is inside the agent's CURRENT `servers` allowlist. Anything else is denied `invalid` at once (a WARNING in the hub log naming the session
and agent): it is never held, shown to an operator, evaluated by the policy or written to the event log as a proposed call. An agent with no
`servers` allowlist is still bound to what its hello declared. The label is only as true as the proxy: an agent that runs its own proxy can
still call a downstream server by any name it is ALLOWED to use (the hub cannot see where a call really goes); keep agent allowlists tight.

**Standing rules and tenants.** A tenant without its own `policy_file` uses `SENTINEL_POLICY`. When one policy file is the effective
policy of more than one tenant (two or more tenants without `policy_file`, or tenants whose `policy_file` names the same file), a standing rule written by one tenant's admin would apply to the others, so the hub refuses standing
rules for every tenant on that file: `inbox_rule_result {ok: false, reason: "policy_shared"}`, the file is not touched, and the Inbox does
not offer "Always allow/deny/ask" (`policy_writable: false`). With `SENTINEL_POLICY_WRITABLE=1` and several tenants, give each tenant its
own `policy_file`. The hub decides "same file" when the rule is written, on the files themselves: another spelling (`..`, `//`), a
symlink or a hard link to the same file counts as shared. `identity_cli lint` only compares the paths as written after normalising
them (`..`, `//`): it warns about tenants without `policy_file` and about identical paths, but not about a symlink or hard link to
another tenant's file. A single tenant on `SENTINEL_POLICY`, or the one tenant
left on it when every other tenant has its own file, may still write it. The check runs when the request is handled (after the identity
re-read); rules written BEFORE a second tenant started sharing the file stay in it and apply to that tenant too: review the file when
you add a tenant without its own `policy_file`.
The built-in demo agent socket (`/ws`, the Session tab) is covered too: in identity mode it runs only for a signed-in operator with role `approver` or `admin` (viewer: refused with `auth_error` `forbidden`; agents: refused), credential in the `Authorization: Bearer` header or an `{"event":"auth"}` first frame, never `?token=`; the operator `servers` globs do not apply (it calls no MCP server). Same lockout and `auth_failed` audit as the Inbox (a viewer refusal is audited with reason `forbidden`). An OPEN session is stopped when its operator is revoked or changed (see hot reload below). DECISIONS D36, "D-NEXT ws-revocation".

## Escalation and notifications
`escalation.levels: [{"after_s": 60, "notify": ["oncall"]}, ...]`: when a held call is still unanswered at each level its card is marked Escalated and the named channels are notified (an empty `notify` only marks the card). The gate timeout (deny) still applies at the end.
Channels are webhooks (`json` or `slack` body), https only (plain http to loopback only with `allow_http_loopback: true`), optional `secret_env` for an HMAC signature header (an unavailable secret means the channel does not send, never unsigned), redirects off, private addresses refused unless `allow_private`, 5 s timeout, 2 retries, circuit breaker (one per tenant and channel configuration: 5 failures in a row pause that channel for 60 s, never another tenant's channel of the same name). Channels are checked with the notifier's own validator (`notify.validate_channel`): channel names `[A-Za-z0-9._-]{1,40}`, https (see above), no fragment, URL at most 2000 characters, no private / loopback / link-local IP literal unless `allow_private`, known keys only. A channel it refuses does **not** stop the file from loading (a webhook typo must not lock every operator out): the channel is recorded as refused and never used, `identity_cli lint` reports it as an `ERROR:` (exit 1) with the notifier's reason, and the hub logs a WARNING for each refused channel whenever it loads a new or changed identity file (so each identity change repeats them). `identity_cli lint` warns when a channel's `secret_env` variable is not set: nothing is sent on that channel until it is.
Notifications carry tenant, agent, server, tool, call id, age and a link, **never arguments** (unless the channel sets `include_args`, then a redacted preview). Set `SENTINEL_PUBLIC_URL` for the link.

## Audit
Decisions record `operator` and `tenant`; hellos record `agent_id` and `tenant`; failed sign-ins (`auth_failed`, no credential material, rate-limited) and notifications (`notification`) are logged when the event log is on (`docs/eventlog.md`). After 5 failed sign-ins from one address in 60 s that address is refused for 60 s, separately for operator and agent sign-ins (an agent fleet's failures never lock its operators out, nor the reverse). An address is an IPv4 address, or an IPv6 /64 (a client that rotates inside its /64 stays in one bucket; the IPv4-mapped `::ffff:a.b.c.d`, NAT64 `64:ff9b::a.b.c.d` and IPv4-compatible `::a.b.c.d` forms count as `a.b.c.d`). Everyone behind one IPv4 address or in one /64 (an office, an ISP customer) shares a bucket, so one user's failures briefly (60 s) lock out their neighbours of the same kind. The failed-sign-in audit is rate-limited per the same buckets and per reason (a typo does not hide a later `throttled` record). Limit: an attacker with many /64s (a /48 holds 65,536) or many IPv4 addresses gets 5 guesses per minute per bucket, and the throttle remembers at most 10,000 buckets (the oldest are forgotten first); credentials are long random tokens, so the throttle slows guessing and noise, it is not what makes guessing infeasible. Behind a reverse proxy every client has the proxy's address unless the hub is started with uvicorn's `--proxy-headers` and a trusted `--forwarded-allow-ips`.

## Changes take effect without a restart (hot reload)
The hub re-reads the identity file before EVERY sign-in (operator or agent), before EVERY decision or standing-rule request, and every
`SENTINEL_IDENTITY_RELOAD_S` seconds (default 2; any value outside (0, 60] falls back to 2). An unchanged file costs one read and one hash.
A credential is also re-checked between sign-in and the moment its connection is registered (an agent's hello, an operator's first snapshot),
so a revocation that lands while a client is still connecting is never let in.
- `add-operator` / `add-agent`: the new credential works on the next sign-in.
- `revoke` / `rotate`: the old token is refused on the next sign-in, and every OPEN socket that used it is closed within the interval (sooner
  if anyone signs in or decides meanwhile). The Inbox gets `auth_error` and close code 1008 and shows the Sign in panel; a proxy gets 1008, its
  pending calls are denied (`disconnected`), and its reconnect meets `hello_reject: unauthorized`.
- Any change to an operator's role, tenant or `servers` also closes that operator's open sockets (an upgrade too: sign in again to get it).
- This includes a RUNNING demo-agent session on `/ws` (the Session tab): a revoked, rotated or changed operator (a downgrade to viewer
  too), or an identity file still unusable after the ~1 s confirmation, stops the demo agent (within the re-check interval) and closes the socket the same way
  (`auth_error` `unauthorized`, then 1008); the Session tab says the session was stopped because the access was revoked or changed, and
  signing in again on the Inbox tab re-opens it. The same rule applies between sign-in and the start of the session.
  An agent stays connected while its id and tenant are unchanged and its `servers` still cover every server its hello declared; otherwise it is closed.
- A decision or standing rule is re-validated at the moment it is applied, so a revoked, rotated or downgraded operator, or a JWT past `exp`,
  cannot approve in the gap before the timer runs: the decision is not applied and the socket is closed.
- JWT sockets are closed at `exp` (+ `leeway_s`), within the interval. A changed `jwt` section (issuer, audience, algorithms, key file), a
  changed `jwt_sub`, or a changed key file CONTENT (a replaced compromised key; for a JWKS any edit, so a rotation that only ADDS a key also
  signs every JWT operator out: they sign in again) closes JWT sockets too. A key file that is unreadable or half-written is treated like an
  unusable identity file: JWT sign-ins and decisions are refused at once, open JWT sockets are closed only if it is still unusable ~1 s later.
  The key file is read in a worker thread, never on the hub's event loop.
- Latency: a revoked operator who only WATCHES keeps receiving broadcasts for up to one re-check interval (default 2 s, cap 60 s) unless
  someone signs in or decides sooner; they can never decide in that window (every decision re-checks first). A running `/ws` demo
  session is stopped within the same interval; its own approve/deny frames (they drive only the in-process mock environment) are not
  re-checked one by one.
- Every such disconnect is logged (`identity_revoked`, `{kind, id, tenant, reason}`, reason `revoked|expired|changed|scope|identity_unavailable`,
  plus `socket: demo` for a stopped `/ws` demo session; no credential material) when the event log is on.
- Notification channels: a changed, added or removed webhook applies to the next notification (one already being sent finishes, within 30 s). While
  the file is unusable the channels of the last usable one stay in use.
- The brute-force lockout survives a reload.

## Fail closed
An unusable identity file refuses EVERY inbox, proxy and demo-agent (`/ws`) connection (with an ERROR in the log) instead of falling back to open access. This holds
for a reload too: if the file becomes unusable (bad JSON, schema errors, unreadable, missing) every NEW connection and every decision is refused at
once (one ERROR per outage); open sockets are closed only if the file is still unusable on a re-read about 1 s later, so a half-written file from a
non-atomic editor or `cp` does not log everyone out. During that window a decision is refused with `inbox_forbidden {reason: identity_unavailable}` (the
call stays pending); only someone who can write the identity file can cause this (no outside party can), so the denial-of-service bound is the
file's own permissions. When the file is valid again the hub recovers by itself, no restart. (`identity_cli` writes
atomically; prefer it, or write a temp file and `mv` it into place.)

## Limits (read this)
No SSO login redirect, MFA, SCIM or JWT revocation lists (remove the `jwt_sub` instead); the identity file and the event log are plaintext on the host (admins of the host see everything); tokens are only as safe as the machines that hold them; approval scopes are per server, not per argument; one hub process (no clustering). The identity file is read with an ordinary blocking read: an identity or JWT key file on a hung network mount (or one swapped for a
FIFO between the regular-file check and the read) blocks the re-check thread: decisions and sign-ins stay refused (fail closed), but open sockets,
JWT ones included, are not cut off until the read returns (not covered by the hot-reload fix; keep the file on a local disk). See DECISIONS D22, D34.
