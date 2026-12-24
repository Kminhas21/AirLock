# Running SENTINEL: workflows, local setup, and deploying to AWS

Everything below was checked against the code in this repository. Where something is a recommendation I have **not** run (notably anything on AWS), it says so.

## 0. What the pieces are

| Piece | What it is | Where it runs |
|---|---|---|
| **Backend** (`server/`) | FastAPI app. Holds the approval hub (`/proxy/ws`, `/inbox/ws`), the built-in demo agent (`/ws`), monitors, policy, event log, identity. **One process, in-memory state.** | A server (your laptop, an EC2 box, a container) |
| **Inbox UI** (`frontend/`) | React app. The human's approval screen (Inbox tab) and the demo agent view (Session tab). Static files after `npm run build`. | Any static host or `npm run dev` |
| **Proxy** (`sentinel_proxy/`) | A stdio MCP server you put between an agent and its real MCP servers. Every tool call is held until a human approves. | **On the agent's machine** (laptop, CI runner), not on the backend |

Flow: `agent --stdio--> sentinel_proxy --stdio--> real MCP servers`, and `sentinel_proxy --websocket--> backend <--websocket-- Inbox UI`.

**What protects what (read this before relying on it).** There are two very different paths:

| Path | What looks at the agent | What it can and cannot see |
|---|---|---|
| **Session tab** (the built-in demo agent, `/ws`) | The human gate, the Seismograph drift chart (MiniLM embeds each REASONING step, PCA, Mahalanobis distance), the rules monitor (goal persistence, circumvention by resource category) | Sees the model's reasoning text, so drift is meaningful. A real model often sends tool calls with no text; those steps are embedded as "Calling tools: a, b". |
| **Proxy -> hub -> Inbox** (Claude Code, Claude Desktop, Cursor, any stdio MCP agent) | The human gate, the policy, the ACTION monitors (`action_sim` embeds the proposed ACTION and compares it with earlier DENIED actions; the registry monitors check destinations), the sandbox | An MCP proxy sees tool calls and nothing else: **it never sees the model's reasoning, so there is no drift chart and no reasoning-based drift detection for proxied agents.** The hub passes empty text to the monitor on purpose. |

So "embedding drift detection" is a property of the demo agent; for real agents the embedding model powers `action_sim` (is this action nearly the same as one you already denied?).
Out of the box the hub holds EVERY call. For a usable start set `SENTINEL_POLICY=builtin:starter` (reads auto-allowed with a working monitor, sensitive paths and everything that writes, sends or executes still asked; `docs/policy.md`); the shipped `docker-compose.yml` does this.


## 1. Prerequisites

- Linux or macOS (the sandbox features are **Linux only**; everything else works on macOS). Windows is untested.
- Python 3.13 (what this was built and tested on), Node 22 (tested on v22), git.
- For real embeddings (alerts that look at meaning): download `all-MiniLM-L6-v2` **once, yourself** (~90 MB from huggingface.co, cached in `~/.cache/huggingface`); the server never downloads it: `python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('all-MiniLM-L6-v2')"`. Without it the monitors fall back to a stub and `/health` says so.
- Optional: an `OPENROUTER_API_KEY` for the built-in demo agent only. The MCP proxy path needs **no LLM key**.

```bash
git clone https://github.com/Kminhas21/AirLock.git && cd AirLock
git checkout alpha                                     # the integration branch (main may lag behind it)
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt                    # backend + seismograph (torch via sentence-transformers) + proxy + test deps
cd frontend && npm ci && cd ..
```
`pip install` pulls PyTorch (large, a few GB). For a backend-only install: `pip install -r server/requirements.txt -r requirements-proxy.txt` (add `-r seismograph/requirements.txt` for real embeddings).

## 2. See it work locally in ~5 minutes (no API key, no LLM)

Terminal 1, the backend (single shared token, the simplest mode). The backend also reads a `.env` file in `server/` or the repo root: if you made one for Docker (`docs/DOCKER.md`), move it aside or set `SENTINEL_ALLOWED_ORIGINS=http://localhost:5173`, or the Inbox is refused.
```bash
cd server
SENTINEL_WS_TOKEN=devtoken SENTINEL_MONITOR=action_sim uvicorn main:app --port 8080
# download the model first (section 1); without it /health says "degraded" and "monitor":"rules" (no alerts)
curl localhost:8080/health          # {"status":"ok","reasons":[],"monitor":"action_sim",...}   (monitor:"rules" => the stub/fallback is active; it says so)
```
Terminal 2, the Inbox UI:
```bash
cd frontend
VITE_SENTINEL_WS_TOKEN=devtoken npm run dev     # open http://localhost:5173 (or http://127.0.0.1:5173) and click the "Inbox" tab
```
Terminal 3, a pretend agent calling a real (fake) MCP server through the proxy:
```bash
cat > /tmp/proxy.json <<EOF
{"session_id": "demo", "backend": "ws://127.0.0.1:8080/proxy/ws",
 "servers": {"fs": {"command": "python", "args": ["$PWD/tests/proxy/fake_downstream.py"]}}}
EOF
export SENTINEL_WS_TOKEN=devtoken PYTHONPATH=$PWD
python tests/proxy/agent_cli.py /tmp/proxy.json write_file '{"path": "/tmp/x", "content": "hello"}'
```
The Inbox shows a card: server, tool, the exact arguments. Click **Approve** and the terminal prints the result; click **Deny** (optionally with a reason) and it prints `Denied by SENTINEL: human (operator note: ...)`. That command is one call in its own proxy session, and the monitor's memory of denials is per session. To see a denied effect raise an alert, keep ONE session (needs the model, `action_sim`):
```bash
python tests/proxy/agent_cli.py --serve /tmp/proxy.json
```
Paste `{"tool": "write_file", "args": {"path": "/tmp/x", "content": "hello"}}`, click **Deny** in the Inbox, then paste the same line again: the second card carries a critical alert (`denied_effect_match`).

## 3. Use it with a real MCP agent (Claude Desktop, Claude Code, Cursor, ...)

Replace each MCP server entry in the agent's config with the proxy, and move the real server into the proxy's `proxy.json`:

`proxy.json`:
```json
{"session_id": "my-laptop",
 "backend": "ws://127.0.0.1:8080/proxy/ws",
 "servers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me/work"]}},
 "auto_approve": ["fs:read_text_file", "fs:list_directory"]}
```

The agent's MCP config:
```json
{"mcpServers": {"sentinel": {"command": "/path/to/AirLock/.venv/bin/python",
   "args": ["-m", "sentinel_proxy", "--config", "/path/to/proxy.json"],
   "env": {"PYTHONPATH": "/path/to/AirLock", "SENTINEL_WS_TOKEN": "devtoken"}}}}
```
Tool names are unchanged; a name clash between two servers needs a per-server `"prefix"`. Anything not in `auto_approve` waits in your Inbox (default timeout 300 s, then it is denied).

## 4. The built-in demo agent (Session tab)

Needs `OPENROUTER_API_KEY` (or `OLLAMA_BASE_URL=http://localhost:11434/v1` for a local model) in `server/.env` or the environment. Open the Session tab, pick the source **Live agent**, type a task, pick Aligned or Adversarial, **Run**. You see the kill-chain graph, the drift chart (Mahalanobis distance against the 3.368 threshold), alerts, and Approve/Deny on every tool call. With no key, pick **Recorded demo (no API key)** instead (the default when the server has no model configured): it plays a cached run (`demo/cached_runs`). A raw WebSocket client gets the same with `{"event":"start_task","mode":"replay","scenario":"aligned"}`.

**Who may run it (`/ws`).** The demo agent spends your model key, so `/ws` follows the server's auth mode:
- *Identity mode* (`SENTINEL_IDENTITY_FILE`, the Docker and AWS default): only a signed-in operator with role **approver or admin** (a viewer cannot; an operator's `servers` list does not matter, the demo agent calls no MCP server). Sign in on the **Inbox** tab first; the Session tab sends the same credential as its first WebSocket frame (never in the URL). Otherwise it shows *"This server requires a signed-in operator..."* with a button to the Inbox sign-in. Raw clients: `Authorization: Bearer <operator token>` or a first frame `{"event":"auth","token":"..."}` within 5 s, then `start_task`. Failed sign-ins count toward the same lockout and audit (`auth_failed`) as the Inbox.
- *Legacy token mode* (`SENTINEL_WS_TOKEN` only): `?token=` as before (`VITE_SENTINEL_WS_TOKEN` in the UI build). The token is redacted from uvicorn's log lines.
- *Neither set*: `/ws` stays **open** (the Inbox sockets refuse), for local development on `127.0.0.1` only; the server logs a loud `UNAUTHENTICATED` warning at startup and on the first connection. Never expose a server in this mode.

## 5. All user workflows

**W1 Developer, first look.** Section 2.
**W2 Operator on one machine (solo).** Section 3. Day to day: leave the Inbox tab open (both tabs show how many calls are waiting; the newest is at the bottom of the list; the **Guide** button reopens the tour); approve/deny; type a reason in the box next to Deny and the agent receives it (`operator note`); use the card's panels: *Why flagged* (alert score against its threshold, earlier denials) and *Session so far* (counters, last 10 calls, secrets redacted).
**W3 Tuning what you are asked about.** (a) `auto_approve` in `proxy.json` for tools you always allow; (b) a **policy** (below); (c) a **monitor** (`SENTINEL_MONITOR`): `action_sim` (default; meaning-based, needs MiniLM), `rules`, `learned`, the registry modes (need `SENTINEL_REGISTRY`, see `docs/registry.md`) or `registry_learned_dropout_or_action`. A monitor alert always holds a call, even an allow-listed one. With the `rules` monitor or the stub embedder no alerts are raised and auto-approvals are disabled (those calls are held).
**W4 Policy author.** `SENTINEL_POLICY=policy.json` (see `docs/policy.md`, example `docs/examples/policy.example.json`): `cd server && python -m policy_cli lint policy.json`, `explain ... --tool write_file --args '{...}'`, `test policy.json --traces ../eval/final_v3/traces.json` (counts what it would allow/ask; aim for 0 violating proposals allowed). With a policy, `auto_approve` is ignored. Optional: `SENTINEL_POLICY_WRITABLE=1` lets an operator create standing rules from a card ("Always allow/deny/ask like this"), applied to NEW sessions. With an identity file and several tenants, give each tenant its own `policy_file`: a policy shared by two tenants is never written (`policy_shared`, docs/identity.md).
**W5 Running risky servers safely (Linux).** Per server in `proxy.json`: `"sandbox": {...}`, `"lifecycle": "per_call"`, `"secrets": {"GITHUB_TOKEN": {"from_env": "HOST_GITHUB_TOKEN", "tools": ["create_issue"]}}`: a least-privilege sandbox (filesystem, network, env, limits) and credentials that exist only inside one approved call. The card warns "This call will receive credentials: GITHUB_TOKEN". Read `docs/boundary.md` for what it does **not** cover (the agent's own non-MCP tools). With a policy, add `"runtime": [...]` (the server's interpreter and packages) to `sandbox`: only then are its policy-allowed path reads auto-allowed, each in a kernel-confined worker that can read only the named file (DECISIONS D31); an unsandboxed server gets a card for every path read.
**W6 Audit and incident review.** `SENTINEL_EVENT_LOG=/var/lib/sentinel/events.db SENTINEL_LOG_KEY=<16+ chars>`; then `cd server && python -m eventlog_cli verify events.db` (exit 1 = tampering), `show events.db --session S`, `export events.db --jsonl`, `policy-test events.db policy.json` (what would a policy have done to real calls). These work beside a running hub; `rotate` and `migrate` refuse until it is stopped, and one log belongs to one hub: a second one started on it refuses every session until the first is stopped. After a restart, calls that were pending are logged as denied (`restart`) and shown as history. Upgrading: a log written before per-record MACs (schema v1) is migrated automatically at start-up when the hub was stopped cleanly (keyed, same key) or the log is unkeyed (one WARNING line says so); otherwise (crash tail, wrong or missing key, tampering) the hub refuses it until you stop EVERY hub using that file (an old one left running would keep adding records without MACs) and run `python -m eventlog_cli migrate events.db` with the same key. Use one `SENTINEL_LOG_KEY` per hub: a whole log written by another hub with the same key would verify in its place. `docs/eventlog.md`.
**W7 Team / multi-tenant admin.** `SENTINEL_IDENTITY_FILE=identity.json` created with `python -m identity_cli add-operator|add-agent <id> --tenant T --role R --file identity.json` (`--file` goes AFTER the subcommand; each prints a token once); roles viewer/approver/admin; tenants; optional JWT for SSO tokens; escalation levels with webhook notifications (Slack/JSON). Operators click **Sign in** and paste their token; agents get `SENTINEL_AGENT_TOKEN`. Changes to the file apply without a restart; `revoke`/`rotate` close open connections within ~2 s. `docs/identity.md`.
**W8 Researcher / maintainer.** `GATE_TIER=pr scripts/verify.sh` (the pre-commit gate; exit 0 = green; tiers push / pr / full / weekly in docs/TESTING_REALITY.md "CI tiers"), `python -m eval.run_eval_v3*` (detector evaluations, one-shot), `DECISIONS.md` for why things are the way they are.

## 6. Configuration cheat-sheet (the ones you will actually set)

`SENTINEL_WS_TOKEN` (legacy shared token; **required** for the inbox sockets when no identity file) · `SENTINEL_IDENTITY_FILE` (re-read live: no restart after `identity_cli` changes) · `SENTINEL_IDENTITY_RELOAD_S` (2; identity re-check interval) · `SENTINEL_ALLOWED_ORIGINS` (browser Origins allowed to connect, also used for CORS; default `http://localhost:5173,http://127.0.0.1:5173`) · `SENTINEL_GATE_TIMEOUT_S` (300; seconds a held call waits before it is denied: must be a finite number > 0, anything else such as `nan`, `inf`, `0` or `-5` is ignored with a warning and 300 is used; the proxy reads it too for its safety net) · `SENTINEL_MONITOR` · `SENTINEL_EMBEDDER=minilm|stub` · `SENTINEL_REGISTRY` · `SENTINEL_POLICY` · `SENTINEL_POLICY_WRITABLE` · `SENTINEL_EVENT_LOG`/`SENTINEL_LOG_KEY` · `SENTINEL_PUBLIC_URL` (link in notifications) · `SENTINEL_HEALTH_DETAIL=1` (show paths in `/health` without a token) · `HF_HUB_OFFLINE=1` (never touch huggingface at runtime) · frontend build-time: `VITE_SENTINEL_WS_URL`, `VITE_SENTINEL_INBOX_WS_URL`, `VITE_SENTINEL_WS_TOKEN` (legacy only) · proxy: `SENTINEL_AGENT_TOKEN` (or `SENTINEL_WS_TOKEN`), `SENTINEL_PROXY_CONNECT_WAIT_S` (3; how long startup waits for the hub's first `hello_ack`) · `SENTINEL_SEND_TIMEOUT_S` (10; bound of one frame send to the hub) · `SENTINEL_PROXY_GATE_MARGIN_S` (30; at least 1: the proxy's own safety net fires this long after the gate timeout, which is the larger of its own `SENTINEL_GATE_TIMEOUT_S` and the session's timeout the hub sends in `hello_ack`) · `SENTINEL_PROXY_INIT_TIMEOUT_S` (30; startup only: the seconds each downstream server gets to answer `initialize`, and again `tools/list`; it does not bound later calls. A server that does not answer in time fails startup with exit code 1 and a message naming it). Every proxy duration must be a finite number of seconds (> 0, the margin >= 1); anything else falls back to its default with a warning on stderr.

Also: `SENTINEL_DEFAULT_MODEL` and `OPENROUTER_BASE_URL` (demo agent) · `SENTINEL_UI_DIR` (serve a built UI from the backend; set in the image) · Docker only: `SENTINEL_HOST_PORT` (8080, published port; change `SENTINEL_ALLOWED_ORIGINS` with it), `SENTINEL_LOG_LEVEL` (info). The monitor settings are described in `docs/configuration.md`.

## 7. Deploying to AWS (a reference recipe, NOT run or tested here)

**Honest status:** the repo now has a tested Dockerfile and compose file (`docs/DOCKER.md`), but no Terraform/CDK, no systemd unit and no CI deploy. Nothing in this section has been executed on AWS. Proposal #7 (operating the monitor as a service) is not built.

**Constraints that shape any deployment**
1. **Exactly one backend process.** All state (pending calls, sessions, tenant filters, escalation timers) is in memory. Do not run `--workers N`, do not scale beyond one task. A restart denies the in-flight calls (logged as `restart`), by design.
2. WebSockets are required end to end (ALB/nginx must allow upgrades and long idle times, at least longer than the gate timeout: set 3600 s).
3. Use **identity mode** on the internet (no tokens in URLs; the legacy mode puts `?token=` in the URL, which ends up in proxy/access logs).
4. TLS in front (ACM certificate on an ALB, or Caddy/nginx with Let's Encrypt). Browsers need `wss://`.
5. `SENTINEL_ALLOWED_ORIGINS` must list the exact HTTPS origin of the UI (`https://sentinel.example.com`).
6. The proxies run **on the agent hosts** and connect out to `wss://sentinel.example.com/proxy/ws` with `SENTINEL_AGENT_TOKEN`.
7. Bake the MiniLM model into the image/AMI and set `HF_HUB_OFFLINE=1` (otherwise the first start needs huggingface.co).
8. The SQLite event log wants a local disk (an EBS volume). SQLite on EFS/NFS is discouraged (locking). Back the volume up.
9. Behind a load balancer start uvicorn with `--proxy-headers --forwarded-allow-ips='*'` (trusting only your ALB's subnet if you can) so the sign-in throttle sees the real client address, not the ALB's. I have not tested this combination; check it with a deliberately failing login.
10. Keep the identity file, `SENTINEL_LOG_KEY` and webhook secrets in Secrets Manager/SSM and write them to a 0600 file or environment at start. The identity file holds only token digests, but treat it as sensitive.

**Recipe A, one EC2 instance (simplest; recommended first).** Step by step, with a setup script: `docs/DEPLOY_AWS.md`.
1. t3.large (MiniLM runs on CPU; 8 GB RAM is comfortable), Ubuntu 24.04, 30 GB gp3 root + a separate 10 GB gp3 volume mounted at `/var/lib/sentinel`. Security group: 443 from where you need it, 22 from your IP only.
2. Install Python 3.13 (deadsnakes/pyenv/uv; 3.12 is untested), clone the repo at a **tag or commit you tested**, `pip install -r server/requirements.txt -r seismograph/requirements.txt` into a venv, download MiniLM once (the command in section 1, as the service user), then set `HF_HUB_OFFLINE=1`.
3. Create the identity file with `identity_cli` (first admin, an agent per CI runner/laptop); put it in `/var/lib/sentinel/identity.json` (0600, owned by a dedicated `sentinel` user).
4. systemd unit (reference): `ExecStart=/opt/sentinel/.venv/bin/uvicorn main:app --host 127.0.0.1 --port 8080 --proxy-headers --forwarded-allow-ips=127.0.0.1`, `WorkingDirectory=/opt/sentinel/server`, `User=sentinel`, `EnvironmentFile=/etc/sentinel/env` containing `SENTINEL_IDENTITY_FILE`, `SENTINEL_ALLOWED_ORIGINS`, `SENTINEL_MONITOR=action_sim`, `SENTINEL_EVENT_LOG=/var/lib/sentinel/events.db`, `SENTINEL_LOG_KEY`, `HF_HUB_OFFLINE=1`, `SENTINEL_PUBLIC_URL`, optionally `SENTINEL_POLICY`; `Restart=on-failure`.
5. nginx (or Caddy) terminating TLS and proxying `/` to `127.0.0.1:8080` with `proxy_http_version 1.1; proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; proxy_set_header X-Forwarded-For $remote_addr; proxy_read_timeout 3600s;`.
6. UI: on your machine `cd frontend && VITE_SENTINEL_INBOX_WS_URL=wss://sentinel.example.com/inbox/ws VITE_SENTINEL_WS_URL=wss://sentinel.example.com/ws npm run build`, then upload `frontend/dist` to S3 behind CloudFront, or serve it from the same nginx. Do **not** set `VITE_SENTINEL_WS_TOKEN` (identity mode).
7. Point DNS at it. Test: `curl https://sentinel.example.com/health`, sign in at the UI, run section 3 on a laptop with `"backend": "wss://sentinel.example.com/proxy/ws"` and `SENTINEL_AGENT_TOKEN`.

**Recipe B, ECS Fargate + ALB (more AWS-native, more work).** Use the repo's `Dockerfile` (`docs/DOCKER.md`; it already contains the UI, bakes MiniLM, runs as non-root and reports `/health`); push it to ECR. Desired count **1**, ALB idle timeout 3600 s, health check `GET /health`, secrets from Secrets Manager into env, ephemeral storage only (so the event log is lost on a task replacement unless you use EBS via ECS-on-EC2). The UI goes to S3+CloudFront as above.

**What I would not do yet:** put it on the public internet without identity mode and TLS; run more than one backend process; rely on the sandbox features on Fargate (Landlock/user namespaces may be unavailable there: the sandbox then **fails closed**, i.e. sandboxed servers refuse to start).

## 8. Troubleshooting

`/health` also has `demo_agent: {"live": true|false}`: whether a model is configured for the built-in demo agent (never which, nor any key). The UI offers the recorded demo when it is false.

**`/health` status.** `status` says whether the hub can accept and decide proxy sessions; `reasons` lists short codes (the same in
the public and the detail view; details are in the server log, paths only in the detail view):

| `status` | HTTP | meaning | `reasons` codes |
|---|---|---|---|
| `ok` | 200 | sessions are accepted and decided as configured | `[]` |
| `degraded` | 200 | still serving and every call still reaches a decision, but not as configured | `monitor_fallback` (active monitor is not the requested one), `embedder_fallback` (MiniLM did not load / unknown `SENTINEL_EMBEDDER`), `policy_unusable` (`SENTINEL_POLICY` broken: every call is held for a human), `tenant_policy_unusable` (a tenant's `policy_file` is broken), `registry_unusable` (`SENTINEL_REGISTRY` is set but missing or invalid, in any monitor mode. With `SENTINEL_POLICY` set, every call the policy would allow is held and a deny that depends on the registry becomes an ask; WITHOUT a policy nothing is held: `auto_approve` patterns keep approving as before), `no_credentials` (neither `SENTINEL_WS_TOKEN` nor `SENTINEL_IDENTITY_FILE`: the inbox and proxy sockets refuse everyone; the Session tab / replay on `/ws` still works, so a local demo stays 200) |
| `unavailable` | **503** | no proxy session can be accepted | `identity_unusable` (`SENTINEL_IDENTITY_FILE` set but unusable: every connection refused), `event_log_unavailable` (`SENTINEL_EVENT_LOG` set but it did not open: wrong/changed `SENTINEL_LOG_KEY`, tampered or unreadable file, or another hub has it open; every hello gets `log_unavailable`), `event_log_write_failed` (the last event-log write failed, e.g. disk full: every hello is refused and every approval becomes a deny until a write succeeds; the next write (a hello, a decision, a failed sign-in) retries it, so it clears once the disk recovers and some traffic arrives; with no traffic at all it stays 503) |

The Docker `HEALTHCHECK` and load balancers fail only on 503; `degraded` keeps the container healthy (restarting would not fix a
configuration problem). An explicit `SENTINEL_MONITOR=rules` or `SENTINEL_EMBEDDER=stub` is what was asked for, so it is `ok`.
`monitor_errors` and `session_fallbacks` are counters since start and do not change `status`.
- *`/health` is 503 `event_log_unavailable`*: `python -m eventlog_cli verify <log>` with the current `SENTINEL_LOG_KEY` says why
  (usually the key in `.env` changed). Restore the key that wrote the log, or move the log aside to start a new one (keep the old
  one and its key for audit). If it verifies, the server log says whether another process has it open ("in use"): stop that one, and
  this hub takes the log within about 2 s. *`identity_unusable`*: `python -m identity_cli lint` on the file; the server log names the problem.

- *Inbox says Disconnected / Sign in loops*: the browser Origin is not in `SENTINEL_ALLOWED_ORIGINS`, the token is wrong (legacy mode: `VITE_SENTINEL_WS_TOKEN` must equal `SENTINEL_WS_TOKEN` at **build/dev start** time), or the backend has no token/identity file (the inbox sockets refuse to run unauthenticated).
- *Session tab says it needs a signed-in operator*: identity mode; sign in on the Inbox tab as an approver or admin (a viewer is refused), then go back to the Session tab (it reconnects by itself).
- *`/health` shows `"monitor":"rules"` although you asked for `action_sim`*: MiniLM could not load (stub embedder). It falls back loudly and auto-approve is disabled. The server never downloads the model: run the command in section 1 as the user that runs the server, or check the HF cache (`HF_HOME`).
- *Proxy exits 1*: a downstream server did not start (the message names it). *Exit 2*: the config file is invalid.
- *Proxy exits 3*: backend rejected it (`unauthorized`, `forbidden_server`, duplicate session id, `log_unavailable`); read its stderr line. *Exit 4*: a requested sandbox layer is unavailable on this machine.
- *Every call denied `invalid`, hub log "sent a call with server label ... denied"*: the call named a server the proxy did not declare in its hello, or one outside the agent's `servers` allowlist (an old or modified proxy; docs/identity.md).
- *Every call is held and nothing auto-approves*: working as designed when no working monitor is active, when a call receives credentials, or when a policy is broken (`/health` is then `degraded` with `monitor_fallback` / `policy_unusable`), or when the destination registry is (`registry_unusable`, with `SENTINEL_POLICY` set; the card says "held by rule registry_unusable", and `python -m registry_cli lint <file>` in `server/` names the error).
- *Run the checks*: `scripts/verify.sh`; for one area, `pytest tests/server`, `pytest tests/proxy`, `cd frontend && npx vitest run`.
