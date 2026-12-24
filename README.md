# AirLock (SENTINEL): a human approval gate for AI agents

An AI agent asks to run a tool: write a file, send a message, run a command. AirLock holds that call until a person clicks **Approve** or **Deny** in a
web Inbox. Put its MCP proxy between any MCP agent (Claude Code, Claude Desktop, Cursor, ...) and the agent's tools; no change to the agent's code and no
LLM key are needed. Optional parts: allow/deny/ask policy rules, alerts when the agent retries something you denied, a tamper-evident log, sandboxed
tool servers, and named operators with roles.

```
agent --stdio--> sentinel_proxy --stdio--> the real MCP servers
                      |
                  backend (server/)  <---  Inbox in your browser (frontend/): you decide
```

The web page is titled SENTINEL and has two tabs. **Inbox** is where you approve calls from your own agents. **Session** is a built-in demo agent: pick
"Recorded demo (no API key)" to watch a run (the default when the server has no model configured), or "Live agent" with a model key. Both tabs show how
many calls are waiting, and the **Guide** button reopens the guided tour.

## First approval (no API key)

You need Linux or macOS, Python 3.13, Node 22 and git.

```bash
git clone https://github.com/Kminhas21/AirLock.git && cd AirLock
git checkout alpha                                  # the integration branch
python3.13 -m venv .venv && source .venv/bin/activate
pip install -r server/requirements.txt -r seismograph/requirements.txt -r requirements-proxy.txt   # includes PyTorch: a large download
python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('all-MiniLM-L6-v2')"   # ~90 MB, once; the server never downloads it
(cd frontend && npm ci)
```

Terminal 1, the backend (`devtoken` is a shared password for local use):
```bash
source .venv/bin/activate
cd server && SENTINEL_WS_TOKEN=devtoken uvicorn main:app --port 8080
```

Terminal 2, the web UI. Open http://localhost:5173 and click the **Inbox** tab:
```bash
cd frontend && VITE_SENTINEL_WS_TOKEN=devtoken npm run dev
```

Terminal 3, a pretend agent with one (fake) MCP server, behind the proxy:
```bash
source .venv/bin/activate
cat > /tmp/proxy.json <<EOF
{"session_id": "demo", "backend": "ws://127.0.0.1:8080/proxy/ws",
 "servers": {"fs": {"command": "python", "args": ["$PWD/tests/proxy/fake_downstream.py"]}}}
EOF
export SENTINEL_WS_TOKEN=devtoken PYTHONPATH=$PWD
python tests/proxy/agent_cli.py --serve /tmp/proxy.json
```
It waits for calls. Paste this line and press Enter:
```json
{"tool": "write_file", "args": {"path": "/tmp/x", "content": "hello"}}
```
A card appears in the Inbox with the server, the tool and the exact arguments. Click **Deny** and terminal 3 prints `Denied by SENTINEL: human`. Paste the
same line again: the new card now carries a critical alert, because it repeats what you just denied. Click **Approve** and the call runs. Newer calls are
added at the bottom of the list. Ctrl-D ends the pretend agent.

No card? `curl localhost:8080/health` says what is wrong (`"monitor":"rules"` means the model download above is missing: calls are still held, but there
are no alerts). More in `docs/RUNNING.md` section 8.

## Next

| To | Read |
|---|---|
| put it in front of your real agent, all workflows, all main settings | `docs/RUNNING.md` |
| run it in Docker / on one AWS machine | `docs/DOCKER.md` / `docs/DEPLOY_AWS.md` |
| be asked less often (allow/deny/ask rules) | `docs/policy.md` |
| understand the proxy | `docs/proxy.md` |
| know what a card shows | `docs/operator-ui.md` |
| add operators, agents, roles, tenants, webhooks | `docs/identity.md` |
| keep an audit log | `docs/eventlog.md` |
| sandbox the tool servers (Linux) | `docs/boundary.md` |
| tune monitors and read `/health` | `docs/configuration.md`, `docs/registry.md` |
| tour the code | `docs/COURSE.md` |

## Verify a change

Needs `pip install -r requirements-dev.txt`, `cd frontend && npm ci`, a Chromium (`npx playwright install chromium`, then set `CHROMIUM_PATH` to its
executable) and network access. `GATE_TIER=pr scripts/verify.sh` is the pre-commit gate (exit 0 = green). `GATE_TIER=push` is the quick check; the default
`full` (nightly) and `weekly` tiers run in CI: `docs/TESTING_REALITY.md` "CI tiers", `DECISIONS.md` D30.
