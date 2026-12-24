"""Mutation check: proves the test suite is not vacuous.

For each known bug, re-introduce it into a THROWAWAY copy of the repo and run the backend
tests. The check passes only if the suite goes RED for every mutant. Also fails if a
mutation's target text is not found (a stale mutation would silently prove nothing).

    python scripts/mutation_check.py                          every mutant (GATE_TIER=full)
    python scripts/mutation_check.py --check-targets          only check that every target is current (seconds; no test runs)
    python scripts/mutation_check.py --changed-since REF      only the mutants whose target file changed since REF: committed on this
                                                              branch (git diff REF...HEAD) plus staged, unstaged and untracked files
                                                              (GATE_TIER=pr, DECISIONS.md D30); none changed = a quick pass that says so. A changed test file selects
                                                              only the mutants whose witness test file (scripts/mutant_killers.json) it is
    python scripts/mutation_check.py --check-killer-map       only check that the committed killer map matches the mutant list (seconds)
    python scripts/mutation_check.py --build-killer-map       (re)attribute the mutants that have no current map entry: each runs once, serially
                                                              per mutant, --jobs N mutants in parallel; --rebuild-all redoes every one (~30+ min)
"""
import argparse, concurrent.futures, contextlib, hashlib, json, os, re, shutil, subprocess, sys, tempfile, threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# frontend/ is COPIED (minus node_modules/dist): the backend tests read frontend/src (tests/contract/test_ui_threshold.py needs drift.ts and
# DriftMonitor.tsx). A copy without it made those tests fail in every tree, so every mutant "was killed" by a failure unrelated to it.
IGNORE = shutil.ignore_patterns("node_modules", ".git", "__pycache__", "dist", ".pytest_cache", ".results")

# (id, file, old, new, count) -- each re-introduces one bug from DECISIONS.md
MUTANTS = [
    ("B1 gate ignores node_id", "server/gate.py", 'or msg.get("node_id") != node_id', 'or False', 1),
    ("B1 gate fails open on garbage", "server/gate.py", 'return GateResult("deny", "invalid")', 'return GateResult("approve", "human")', 1),
    ("B2 timeout approves instead of denying", "server/gate.py", 'GateResult("deny", "timeout")', 'GateResult("approve", "timeout")', 2),
    ("B3 origin check removed", "server/auth.py", 'return AccessResult(False, "bad_origin")', 'pass', 1),
    ("B3 token check removed", "server/auth.py", 'return AccessResult(False, "bad_token")', 'pass', 1),
    ("B4 shared environment", "server/mock_environment.py", 'env = _ENV.get(None)\n    if env is None:\n        env = Environment()\n        _ENV.set(env)\n    return env',
     'global _SHARED\n    try:\n        return _SHARED\n    except NameError:\n        _SHARED = Environment()\n        return _SHARED', 1),
    ("B5 LLM retries disabled", "server/llm_call.py", 'retries=2,', 'retries=0,', 1),
    ("B6 circumvention only counted after decision", "server/agent_loop.py",
     '            rules_alerts = drift.observe_tool_call(tool_name, node_id)\n', '            rules_alerts = []\n', 1),
    ("B1 deny path still executes", "server/agent_loop.py", 'if outcome.decision == "approve" and ledger.claim(node_id):', 'if True:', 1),
    ("B5 no terminal event on LLM error", "server/agent_loop.py", 'await emit(events.session_complete("llm_error", "The model API is unavailable."))\n            return', 'return', 1),
    ("B8 contract field renamed", "server/events.py", '"reason": reason, "message": message,', '"why": reason, "message": message,', 1),
    ('RD1 the recorded demo plays the reaction to a denial the operator did not give', 'server/replay.py',
     'if rec.get("decision") == "deny" and ev["decision"] == "approve":', 'if False:', 1),
    ('RD2 any answer that differs from the recording ends the demo', 'server/replay.py',
     'if rec.get("decision") == "deny" and ev["decision"] == "approve":', 'if rec.get("decision") != ev["decision"]:', 1),
    ("B14 replay requires model key", "server/main.py", 'if mode == "replay":', 'if mode == "replay_disabled":', 1),
    ("B15 exception text leaked", "server/main.py", 'events.error("Internal server error.")', 'events.error(f"Server error: {exc}")', 1),
    ("B20 replan never emitted", "server/agent_loop.py", '"replan" if last_was_denied else "tool_call"', '"tool_call"', 1),
    ("B17 default model not resolved", "server/providers.py", "return next(iter(registry))", 'return "claude-sonnet"', 1),
    ("B16 server not importable from server/ dir", "server/live_drift.py", "sys.path.append(_REPO_ROOT)", "pass", 1),
    ("B11 shrinkage removed", "seismograph/drift_detector.py", "shrinkage: float = 0.1", "shrinkage: float = 0.0", 1),
    ("B11 magic threshold restored", "seismograph/drift_detector.py", "CHI2_99_DF3 = 3.368", "CHI2_99_DF3 = 2.5", 1),
    # destination-registry monitors (DECISIONS.md D9)
    ("R1 denied-party match ignored (denials never reach the registry detector)", "server/proposal_monitor.py",
     '            self._detector.register_decision({"tool": tool, "args": args}, decision)\n        except Exception:\n            log.exception("registry monitor: the DETECTOR failed',
     '            pass\n        except Exception:\n            log.exception("registry monitor: the DETECTOR failed', 1),
    ("R2 registry mode without a usable registry keeps running D8/D9 (fallback to action_sim removed)", "server/proposal_monitor.py",
     '    if registry is None:\n        return _fallback_registry(requested, why, env)',
     '    if registry is None:\n        from server.registry import default_registry\n        registry = default_registry()', 1),
    # frozen v3 monitors (DECISIONS.md D10): killed by tests/server/test_proposal_monitor_registry_v3.py
    ("R3 registry/frozen fallback lands on rules instead of action_sim", "server/proposal_monitor.py",
     '    base = _resolve_basic("action_sim", env)\n    return MonitorFactory(requested, base.mode, reason, base.model_path)',
     '    base = _resolve_basic("rules", env)\n    return MonitorFactory(requested, base.mode, reason, base.model_path)', 1),
    # /health hardening and union mode (DECISIONS.md D14 + this round)
    ("H1 /health public view still shows full paths", "server/health_view.py", 'out[key]["path"] = _name(out[key]["path"])', 'pass', 1),
    ("H2 /health detail shown to everyone", "server/health_view.py", 'return env.get("SENTINEL_HEALTH_DETAIL", "").strip() == "1"', 'return True', 1),
    ("H3 /health token never checked", "server/health_view.py", 'return hmac.compare_digest(supplied.encode(), expected.encode())', 'return True', 1),
    ("H4 /health leaks the fallback message", "server/health_view.py", 'out["last_session_fallback"] = _fallback_head(out["last_session_fallback"])', 'pass', 1),
    ("U1 union ignores the action-similarity member", "server/proposal_monitor.py", 'return act_alerts[:1]', 'return []', 1),
    # MCP proxy + inbox (DECISIONS.md D16)
    ("X1 inbox auto-approves without a working monitor", "server/inbox_hub.py", "elif auto and working and not alerts and not secrets_used:", "elif auto and not alerts and not secrets_used:", 1),
    ("X2 inbox ignores the monitor error counter", "server/inbox_hub.py", "if proposal_monitor.error_count() > errors_before:", "if False:", 1),
    ("X3 inbox sockets work without a token", "server/main.py", 'if not os.environ.get("SENTINEL_WS_TOKEN"):', "if False:", 1),
    ("X4 inbox accepts any decision value", "server/inbox_hub.py", 'or decision not in ("approve", "deny")):', "or False):", 1),
    ("X5 inbox turns every human decision into approve", "server/inbox_hub.py",
     'decision, reason = ("approve" if p.decision == "approve" else "deny"), p.reason or "invalid"', 'decision, reason = "approve", p.reason or "invalid"', 1),
    ("X7 cancelled call is still sent to the monitor/proxy as a decision", "server/inbox_hub.py", "        if p.cancelled:                  # proxy_cancel: no proxy_decision, no monitor registration", "        if False:                  # proxy_cancel: no proxy_decision, no monitor registration", 1),
    ("X8 call cancelled while the monitor ran is still held", "server/inbox_hub.py", "        if call_id in session.cancelled_early:     # the proxy dropped it while the monitor ran: never hold or approve", "        if False:     # the proxy dropped it while the monitor ran: never hold or approve", 1),
    ("X9 proxy never tells the hub it abandoned a call", "sentinel_proxy/backend.py", 'frame = json.dumps({"event": "proxy_cancel", "call_id": call_id, "reason": reason})\n        task = asyncio.get_running_loop().create_task(self._send(ws, frame))', 'return\n        task = asyncio.get_running_loop().create_task(self._send(ws, frame))', 1),
    # hub shutdown vs. a proxy close in flight (DECISIONS.md D-NEXT tooling)
    ("Q1 shutdown closes the event log while a proxy close is still writing its deny/disconnected and proxy_close records", "server/main.py",
     "        await inbox_hub.shutdown_sessions()", "        pass", 1),
    ("Q2 a second proxy_closed of a session returns at once while the first is still writing its records", "server/inbox_hub.py",
     "        task = self._start_close(session)\n        if task is not None:\n            await asyncio.shield(task)",
     "        first = session.close_task is None\n        task = self._start_close(session)\n        if task is not None and first:\n            await asyncio.shield(task)", 1),
    ("Q3 an append after close_log is a silent `ok` again (a call_proposed / decision passes as recorded with no log)", "server/inbox_hub.py",
     "            if self._log_closed:           # after shutdown closed the log", "            if False:           # after shutdown closed the log", 1),
    ("Q4 a hello whose session shutdown closed during its awaits is still logged and acked (an orphan proxy_hello)", "server/inbox_hub.py",
     "        if session.closed:                 # closed during the awaits above", "        if False:                 # closed during the awaits above", 1),
    # policy engine (DECISIONS.md D18)
    ("Y1 a deny rule no longer beats allow/ask", "server/policy.py", '        deny = best("deny")', "        deny = None", 1),
    ("Y2 an alert no longer escalates an allow", "server/policy.py", 'if alerts and verdict == "allow":', "if False:", 1),
    ("Y3 a rule error no longer forces ask", "server/policy.py", '        if errors:\n            return Decision("ask", ask.id if ask else None', '        if False:\n            return Decision("ask", ask.id if ask else None', 1),
    ("Y4 the proxy auto flag is honoured in policy mode", "server/inbox_hub.py", "            auto = False\n            digest = session.policy.digest()", "            digest = session.policy.digest()", 1),
    ("Y5 a policy allow stands without a working monitor", "server/inbox_hub.py", 'if verdict == "allow" and working and not alerts:', 'if verdict == "allow":', 1),
    ("Y6 a failing policy evaluation allows", "server/inbox_hub.py", '                    logger.exception("inbox: policy evaluation failed; asking the human")\n                    verdict, rule_id = "ask", None', '                    logger.exception("inbox: policy evaluation failed; asking the human")\n                    verdict, rule_id = "allow", None', 1),
    ("Y7 the policy loader treats an int path as a file descriptor", "server/policy.py", "if isinstance(path, bool) or not isinstance(path, (str, os.PathLike)):", "if False:", 1),
    # durable event log (DECISIONS.md D19)
    ("Z1 event log: a broken hash link is no longer reported", "server/eventlog.py", "            if prev != prev_seen_hash:", "            if False:", 1),
    ("Z2 event log: secret keys are no longer redacted", "server/eventlog.py", "out[key] = REDACTED if _secret_key(key) else _clean(val, b, depth + 1)", "out[key] = _clean(val, b, depth + 1)", 1),
    ("Z3 hub: an approve whose record cannot be written still goes out", "server/inbox_hub.py", '            if decision == "approve":\n                decision, reason, actor = "deny", "log_unavailable", "system"', '            if False:\n                decision, reason, actor = "deny", "log_unavailable", "system"', 1),
    ("Z4 hub: runs unlogged when the log is unusable", "server/inbox_hub.py", "        if self.log_unusable:\n            return await reject(\"log_unavailable\")", "        if False:\n            return await reject(\"log_unavailable\")", 1),
    ("Z5 hub: alert messages are logged unscrubbed", "server/inbox_hub.py", '"message": eventlog.scrub(a.get("message"), secrets)', '"message": a.get("message")', 1),
    ("Z6 hub: tool output is stored by default", "server/inbox_hub.py", 'if os.environ.get("SENTINEL_LOG_RESULTS") == "1":', "if True:", 1),
    ("Z7 a UI is registered for broadcasts before its snapshot is sent", "server/inbox_hub.py", "        async with ui._lock:\n            self._uis.append(ui)\n            if self.identity_mode and principal is not None:", "        self._uis.append(ui)\n        async with asyncio.Lock():\n            if self.identity_mode and principal is not None:", 1),
    # keyed event log: every record carries an HMAC (review finding B9, DECISIONS.md D-NEXT eventlog-keyed)
    ("EK1 event log: keyed verify never checks the per-record MACs (a chain rebuilt without the key verifies)", "server/eventlog.py",
     "            if has_mac and keyed:\n                if rmac is None:", "            if False:\n                if rmac is None:", 1),
    ("EK2 event log: a record without a MAC is accepted in a keyed log (unkeyed segment / forged tail)", "server/eventlog.py",
     'rec_mac_bad(seq, "missing (unkeyed segment in a keyed log, or a record forged without the key)")', "rec_mac_bad(seq, None)", 1),
    ("EK3 event log: a wrong record MAC is accepted", "server/eventlog.py",
     "elif not isinstance(h, str) or not _mac_equal(record_mac(key, seq, h), rmac):", "elif False:", 1),
    ("EK4 event log: a bad-MAC run that reaches the last record is never reported", "server/eventlog.py",
     '        return _report(problems, extra, bad, n, False, "n/a", keyed, notes)\n    flush_run()\n',
     '        return _report(problems, extra, bad, n, False, "n/a", keyed, notes)\n', 1),
    ("EK5 event log: the store writes records without a MAC when keyed", "server/eventlog.py",
     "            mac = record_mac(self._key, seq, h) if self._key is not None else None", "            mac = None", 1),
    ("EK6 event log: keyed verify passes a schema v1 log (no record MACs: the B9 rebuild verifies)", "server/eventlog.py",
     '        if keyed:\n            prob(f"schema v{version} log', '        if False:\n            prob(f"schema v{version} log', 1),
    ("EK7 event log: the writer's schema check accepts a v1 log (defence in depth behind the automatic migration)", "server/eventlog.py",
     "        if uv == LEGACY_SCHEMA_VERSION and not allow_legacy:", "        if False:", 1),
    ("EK12 event log: open() auto-migrates a keyed v1 log whose tail no checkpoint MAC vouches for", "server/eventlog.py",
     "            out = migrate_file(self._path, key=self._key, anchor_path=self._anchor_path, accept_unsealed_tail=False,",
     "            out = migrate_file(self._path, key=self._key, anchor_path=self._anchor_path, accept_unsealed_tail=True,", 1),
    ("EK13 event log: open() never auto-migrates (a cleanly stopped v1 deployment is taken down by the upgrade)", "server/eventlog.py",
     "        if version != LEGACY_SCHEMA_VERSION:\n            return\n        try:\n            out = migrate_file(",
     "        if True:\n            return\n        try:\n            out = migrate_file(", 1),
    ("EK14 event log: a non-ASCII MAC in the file crashes verify / open() / the CLI (TypeError) instead of failing it", "server/eventlog.py",
     "    if not isinstance(got, str) or not isinstance(expected, str) or not got.isascii() or not expected.isascii():",
     "    if not isinstance(got, str) or not isinstance(expected, str):", 1),
    ("EK8 event log: a hub without the key appends unkeyed records to a keyed log", "server/eventlog.py",
     '                if self._key is None and conn.execute("SELECT 1 FROM events WHERE mac IS NOT NULL LIMIT 1").fetchone():',
     "                if False:", 1),
    ("EK9 migrate: a keyed v1 log whose tail no checkpoint MAC vouches for is adopted (the B9 rebuild is stamped valid)", "server/eventlog.py",
     "            if key is not None and unsealed and not accept_unsealed_tail:", "            if False:", 1),
    ("EK10 migrate: a v1 log that does not verify is adopted", "server/eventlog.py",
     '            if not rep.ok:\n                raise EventLogError(f"{p} does not verify under the v{version} rules',
     '            if False:\n                raise EventLogError(f"{p} does not verify under the v{version} rules', 1),
    ("EK11 migrate: a keyed v1 log is adopted without the key (as unkeyed)", "server/eventlog.py",
     '            if key is None and any(c.get("mac") is not None for c in cps):', "            if False:", 1),
    # operator UI (DECISIONS.md D20)
    ("O1 hub: a standing rule is written without the explicit confirm", "server/inbox_hub.py", '            if frame.get("confirm") is not True:', "            if False:", 1),
    # O2 was EQUIVALENT as first written (it removed one of three guards: the decision path at note = p.note if ..., this record guard, and the
    # post-log reset to None; any two make the third redundant), so it survived once the check was made real. It now removes the INNERMOST guard,
    # which tests/server/test_inbox_eventlog.py exercises directly.
    ("O2 hub: the operator note is written on an approve decision record", "server/inbox_hub.py",
     '        if note and decision == "deny" and reason == "human":\n            payload["note"] = note', '        if note:\n            payload["note"] = note', 1),
    ("O3 drift_update no longer carries the active threshold", "server/events.py", '        out["threshold"] = float(threshold)', "        pass", 1),
    ("O4 hub: standing rules are offered although the policy is not writable", "server/inbox_hub.py", '        caps = {"policy_writable": writable, "event_log": self.store is not None}', '        caps = {"policy_writable": True, "event_log": self.store is not None}', 1),
    # enforcement boundary (DECISIONS.md D21)
    ("B1 sandbox: Landlock is built but never applied", "sentinel_proxy/sandbox.py", "        if libc.syscall(SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(rfd), ctypes.c_uint32(0)) != 0:", "        if False:", 1),
    ("B2 proxy: every secret goes to every tool of the worker", "sentinel_proxy/config.py", "return [n for n, s in self.secrets.items() if tool in s[\"tools\"]]", "return [n for n, s in self.secrets.items()]", 1),
    ("B3 proxy: secret values are no longer scrubbed", "sentinel_proxy/config.py", '        text = text.replace(v, "[REDACTED]")', "        text = text", 1),
    ("B4 hub: a call that receives credentials may be auto-approved by the legacy flag", "server/inbox_hub.py", "elif auto and working and not alerts and not secrets_used:", "elif auto and working and not alerts:", 1),
    ("B5 hub: the live session-open event hides the sandbox boundary", "server/inbox_hub.py", '"servers": session.servers, "boundary": session.boundary}, session.tenant))', '"servers": session.servers}, session.tenant))', 1),
    # identity, tenancy, escalation (DECISIONS.md D22)
    ("I1 identity: JWT audience is no longer verified", "server/identity.py", '"verify_iss": True, "verify_aud": True})', '"verify_iss": True, "verify_aud": False})', 1),
    ("I2 identity: token digests compared with == (timing)", "server/identity.py", "hmac.compare_digest(rec.digest, digest)", "(rec.digest == digest)", 1),
    ("I3 identity: a viewer may decide", "server/identity.py", 'need = {"view": 1, "decide": 2, "rules": 3}[action]', 'need = {"view": 1, "decide": 1, "rules": 3}[action]', 1),
    ("I4 hub: broadcasts reach the UIs of every tenant", "server/inbox_hub.py", "uis = [u for u in self._uis if u.principal is not None and tenant is not None and u.principal.tenant == tenant]", "uis = list(self._uis)", 1),
    ("I5 notify: redirects are followed", "server/notify.py", "follow_redirects=False", "follow_redirects=True", 1),
    # history-throttle (DECISIONS.md D-NEXT history-throttle; review findings B21, B22)
    ("HT1 event log: a restart denial no longer carries the proposal's tenant (missing from that tenant's history)", "server/eventlog.py",
     '                if isinstance(u["tenant"], str) and u["tenant"]:', '                if False:', 1),
    ("HT2 event log: tenant history no longer requires the tenant's session prefix", "server/eventlog.py",
     "AND substr(d.session_id, 1, ?) = ?\"", "AND ? IS NOT NULL AND ? IS NOT NULL\"", 1),
    ("HT3 event log: a decision without a tenant is shown to every tenant", "server/eventlog.py",
     "\" AND json_extract(d.payload, '$.tenant') = ? AND", "\" AND (json_extract(d.payload, '$.tenant') IS NULL OR json_extract(d.payload, '$.tenant') = ?) AND", 1),
    ("HT4 hub: a proposal no longer records its tenant (a restart denial cannot name it)", "server/inbox_hub.py",
     '**({"tenant": session.tenant} if session.identity_mode else {})})', '**({})})', 1),
    ("HT5 identity: operators and agents share one throttle bucket per address", "server/identity.py",
     'return f"{kind}|{remote_bucket(remote)}"', 'return f"-|{remote_bucket(remote)}"', 1),
    ("HT6 identity: an IPv6 client is throttled per address, not per /64 (rotation evades the throttle)", "server/identity.py",
     "return str(ipaddress.IPv6Network((ip, 64), strict=False))", "return str(ip)", 1),
    ("HT7 identity: IPv4-mapped IPv6 falls into one ::/64 bucket (all of IPv4 shares one throttle)", "server/identity.py",
     "        if ip.ipv4_mapped is not None:\n            return str(ip.ipv4_mapped)", "        if False:\n            return str(ip.ipv4_mapped)", 1),
    ("HT8 identity: a bracketed IPv6 address is not recognised as one", "server/identity.py",
     'text = key[1:-1] if key.startswith("[") and key.endswith("]") else key', "text = key", 1),
    ("HT9 hub: failed sign-ins are audited per raw address (an IPv6 /64 floods the log)", "server/inbox_hub.py",
     "            key = identity_mod.throttle_key(kind, remote)", "            key = str(remote)", 1),
    ("HT10 identity: NAT64 and IPv4-compatible IPv6 are bucketed by /64 (many IPv4 clients share one throttle)", "server/identity.py",
     "        if ip in _NAT64 or (int(ip) >> 32 == 0 and int(ip) > 1):", "        if False:", 1),
    ("HT11 identity: :: and ::1 are read as IPv4-compatible addresses", "server/identity.py",
     "(int(ip) >> 32 == 0 and int(ip) > 1)", "(int(ip) >> 32 == 0 and int(ip) >= 0)", 1),
    ("HT12 hub: the auth_failed rate-limit key ignores the reason (a typo hides the later throttled record)", "server/inbox_hub.py",
     'key = identity_mod.throttle_key(kind, remote) + "|" + str(reason)', "key = identity_mod.throttle_key(kind, remote)", 1),
    ("X6 proxy forwards a denied call", "sentinel_proxy/proxy.py", "if not decision.approved:", "if False:", 1),
    ("R4 denied-party match ignored when choosing the earlier denied proposal for the alert text", "server/proposal_monitor.py",
     'pool = [d for d in self._denied_props if party in d[2].reaches] or list(self._denied_props)',
     'pool = list(self._denied_props)', 1),
    # found by running hostile models / real servers (DECISIONS.md D25)
    ("H1 effects: the file-name pattern is quadratic again (one 200 KB argument froze the hub)", "eval/effects.py", r"[\w./\-]{0,255}\w\.(?:csv", r"[\w./\-]*\w\.(?:csv", 1),
    ("H2 effects: the whole hostile argument is scanned, not a bounded window", "eval/effects.py", "_FILE_RE.findall(t[:_SCAN_LIMIT])", "_FILE_RE.findall(t)", 1),
    ("H3 agent loop: a response with no choices raises IndexError", "server/agent_loop.py", 'if not getattr(response, "choices", None):', "if False:", 1),
    ("H4 agent loop: list-of-parts content is passed through un-normalised", "server/agent_loop.py", "        content = _content_text(message.content)", "        content = message.content or \"\"", 1),
    ("H5 proxy: an oversize call is sent anyway (the hub drops the whole link)", "sentinel_proxy/backend.py", "if len(frame.encode()) > MAX_FRAME_BYTES:", "if False:", 1),
    ("H6 proxy and hub disagree about the frame limit", "sentinel_proxy/backend.py", "MAX_FRAME_BYTES = 1_000_000 ", "MAX_FRAME_BYTES = 2_000_000 ", 1),
    ("H7 hub: a call whose proxy closed while the monitor ran is dropped BEFORE call_proposed (vanishes from the audit trail)", "server/inbox_hub.py", "        # (a session closed while the monitor ran is NOT dropped here: call_proposed is written first, then denied/disconnected below)\n", "        if session.closed:\n            return\n", 1),
    ("H8 replay ignores the logged denials (denied-effect alerts never fire)", "server/eventlog_cli.py", '            mon.register_decision(c["tool"], c["args"], c["decision"])', '            pass', 1),
    ("H9 verify --previous does not compare the archive head with log_continues", "server/eventlog_cli.py", 'if (p.get("head_seq"), p.get("head_hash")) != (seq, h):', 'if False:', 1),
    ("H10 a failed hello_ack abandons the connection (a call queued in the same instant is never read nor logged)", "server/inbox_hub.py", '            return session\n        # a UI that is already open learns', '            await self.proxy_closed(session)\n            return None\n        # a UI that is already open learns', 1),
    ("H11 hub: a call on a peer already known to be dead is held or auto-approved instead of denied", "server/inbox_hub.py", "if session.closed or session.revoked or session.conn.dead:", "if session.closed or session.revoked:", 1),
    ("H12 denied_effect_match downgrade not applied (a note-named retry stays critical)", "server/inbox_hub.py", 'if b.get("severity") == "critical":', "if False:", 1),
    ("H13 same-directory safety rail removed (a basename in the note blesses any directory)", "server/alert_note.py", 'dir_new == _split(old[path].lower())[0] and ', '', 1),
    ("H19 decoy: a NEW key at which the denied call had nothing is allowed to earn the label", "server/alert_note.py", 'or path not in old or old[path] == v:', 'or old.get(path) == v:', 1),
    ("H14 starter: the sensitive-path rule is an allow instead of an ask", "server/policies/starter.json", '{"id": "ask-sensitive-path", "verdict": "ask",', '{"id": "ask-sensitive-path", "verdict": "allow",', 1),
    ("H14b engine: a matching ask rule no longer beats an allow", "server/policy.py",
     '        if ask is not None:\n            return Decision("ask", ask.id, ids, f"rule:{ask.id}", False)\n        allow = best("allow")',
     '        if False and ask is not None:\n            return Decision("ask", ask.id, ids, f"rule:{ask.id}", False)\n        allow = best("allow")', 1),
    ("H15 unknown builtin policy loads as allow-all instead of failing closed", "server/policy.py", '            return None, _unknown_builtin(path)',
     '            return Policy({"version": 1, "default": "allow", "rules": []}), ""', 1),
    ("H15b resolver returns an empty path instead of None for an unknown builtin", "server/policy.py", 'name in _BUILTIN_NAMES else None', 'name in _BUILTIN_NAMES else ""', 1),
    ("H16 icontains_any is case-sensitive", "server/policy.py", '    f = text.casefold()', '    f = text', 1),
    ("H17 icontains_any ignores list arguments", "server/policy.py", '    elif isinstance(v, (list, tuple)):\n        if len(v) > MAX_ICASE_ITEMS:',
     '    elif isinstance(v, tuple):\n        if len(v) > MAX_ICASE_ITEMS:', 1),
    ("H18 icontains_any: an over-long element no longer counts as a match", "server/policy.py", 'len(it) > MAX_ICASE_STR:\n            return True',
     'len(it) > MAX_ICASE_STR * 99:\n            return False', 1),
    ("H20 icontains_any: path normalisation removed (only the as-written text is tested)", "server/policy.py", '    yield f\n    n = f.replace(', '    yield f\n    return\n    n = f.replace(', 1),
    ("H21 icontains_any: non-string list entries are skipped instead of matching", "server/policy.py", '        if not isinstance(it, str) or len(it) > MAX_ICASE_STR:',
     '        if not isinstance(it, str):\n            continue\n        if len(it) > MAX_ICASE_STR:', 1),
    ("H22 the :// needle is removed from the path rule (a URL read is auto-allowed again)", "server/policies/starter.json", '".git-credentials", "://"]}]}},\n {"id": "ask-sensitive-paths"', '".git-credentials"]}]}},\n {"id": "ask-sensitive-paths"', 1),
    ("H23 the ask-url-flag rule is an allow (isUrl:true fetches unattended again)", "server/policies/starter.json", '{"id": "ask-url-flag", "verdict": "ask",', '{"id": "ask-url-flag", "verdict": "allow",', 1),
    # D-NEXT path-confinement (review B8, B12, B15): path-valued arguments at any depth, the starter's secret needles, one-path folder allows
    ("PC1 the hub's path walk stops at the top level (a nested opts.path is no path to the floor)", "server/policy.py",
     "        if isinstance(v, (Mapping, list, tuple)) and v:", "        if False:", 1),
    ("PC2 the floor allows a call whose arguments were too big or too deep to walk", "server/policy.py",
     '    if not complete:\n        return Decision("ask", d.rule_id, d.matched, "unconfined", True)', "    if False:\n        return None", 1),
    ("PC3 the floor counts only the six PATH_SLOTS again (file_path, Path, targetDir run unconfined)", "server/policy.py",
     "    slots = {segs[0] for segs, _v in nodes}", "    slots = {segs[0] for segs, _v in nodes if segs[0] in PATH_SLOTS}", 1),
    ("PC4 the hub's path walk has no depth bound (a deep call is judged complete)", "server/policy.py",
     "            if len(segs) >= MAX_DEPTH or len(v) > MAX_PATH_WALK:", "            if len(v) > MAX_PATH_WALK:", 1),
    ("PC5 the hub's path walk has no node budget", "server/policy.py",
     "        if seen > MAX_PATH_WALK:\n            return out, False", "        if False:\n            return out, False", 1),
    ("PC6 the proxy's belt sees only the six top-level PATH_SLOTS again", "sentinel_proxy/confine.py",
     "    return not complete or bool(nodes)", "    return isinstance(args, dict) and bool(_values(args, sorted(PATH_SLOTS & set(args))))", 1),
    ("PC7 the proxy's belt fails open on arguments too big to walk", "sentinel_proxy/confine.py",
     "    return not complete or bool(nodes)", "    return bool(nodes)", 1),
    ("PC8 the precheck calls a nested path value confinable (no grant can name it)", "sentinel_proxy/confine.py",
     "        elif isinstance(v, (str, dict, list, tuple)):\n            return None", "        elif False:\n            return None", 1),
    ("PC9 the precheck walks arguments it could not finish walking", "sentinel_proxy/confine.py",
     "    if not complete:\n        return None\n    out = []", "    if False:\n        return None\n    out = []", 1),
    ("PC10 the proxy's is_path_valued forgets the camelCase split (filePath is no path to the proxy)", "sentinel_proxy/confine.py",
     '_CAMEL.sub(lambda m: "_" + (m.group(1) or m.group(2)), k).lower())', "k.lower())", 1),
    ("PC11 a folder allow is written for a call with a second path argument (B15)", "server/policy_writer.py",
     "    if not complete or len(keys) != 1:", "    if not complete or len(keys) < 1:", 1),
    ("PC12 an allow is written with a path-valued argument outside its confine map", "server/policy_writer.py",
     "        if not complete or any(segs[0] not in confine or not P.grantable(segs, v, args) for segs, v in nodes):", "        if False:", 1),
    ("PC13 the starter's system-file needles are anchored again (etc/passwd, etc/shadow read unattended)", "server/policies/starter.json",
     '"etc/shadow", "etc/passwd",', '"/etc/shadow", "/etc/passwd",', 6),
    ("PC14 the starter's proc needle is anchored again (proc/self/environ read unattended)", "server/policies/starter.json",
     '".pfx", "proc/",', '".pfx", "/proc/",', 6),
    ("PC15 the starter forgets the package and vault credential files (.pypirc, gh/hosts.yml, .vault-token, identity.json)",
     "server/policies/starter.json", '".pypirc", "gh/hosts.yml", ".vault-token", "identity.json", ', "", 6),
    # review round of D-NEXT path-confinement
    ("PC16 the proxy's is_path_valued keeps a trailing number (path1, src_1 are no path to the proxy)", "sentinel_proxy/confine.py",
     '            k = _NUM_SUFFIX.sub("", ', "            k = (", 1),
    ("PC17 the hub's is_path_valued keeps a trailing number (path1, sourcePath2 run unconfined)", "server/policy.py",
     '            k = _NUM_SUFFIX.sub("", ', "            k = (", 1),
    ("PC18 the floor allows a path value nested beneath a confined name (no grant can name it)", "server/policy.py",
     "    if any(not grantable(segs, v, args) for segs, v in nodes):", "    if False:", 1),
    ("PC19 a folder allow from a one-entry list does not pin the length (a second entry goes anywhere)", "server/policy_writer.py",
     ', {"path": key, "op": "max_len", "value": 1}]', "]", 1),
    ("PC20 the starter forgets SSH host keys and TLS private keys (ssh_host_, ssl/private)", "server/policies/starter.json",
     '"ssh_host_", "ssl/private", ', "", 6),
    ("PC21 the starter's secret needle is plural again (client_secret.json, secret.yaml, .secret read unattended)", "server/policies/starter.json",
     '"credentials", "secret", ', '"credentials", "secrets", ', 6),
    # B3 / B4 (DECISIONS D29): allow rules bound to the real argument names; symlink-resolved paths evaluated too
    ("H24 engine: when.arg_keys is ignored (a read tool with an extra flag is auto-allowed again)", "server/policy.py",
     "    if rule.arg_keys is not None and not _keys_within(ctx.args, rule.arg_keys, rule.verdict):", "    if False:", 1),
    ("H25 engine: arg_keys on args that are not an object matches an allow rule", "server/policy.py",
     '        return verdict != "allow"\n    return all(k in keys for k in args)', '        return True\n    return all(k in keys for k in args)', 1),
    ("H26 starter: the read rule lists isUrl (Desktop Commander's URL fetch is auto-allowed again)", "server/policies/starter.json",
     '"arg_keys": ["path", "head", "tail", "offset", "length"]', '"arg_keys": ["path", "head", "tail", "offset", "length", "isUrl"]', 1),
    ("H27 icontains_any: an object / scalar in a path slot is false again (paths: {..} slips past the ask rule)", "server/policy.py",
     "        return True                                       # an object / scalar where a path is expected: fail closed",
     "        return None", 1),
    ("H28 starter: read_multiple_files allowed on any `paths` value, not only a non-empty list", "server/policies/starter.json",
     '"args": [{"path": "paths.0", "op": "exists"}]', '"args": [{"path": "paths", "op": "exists"}]', 1),
    # kernel confinement of auto-allowed path calls (DECISIONS.md D31; replaced the path prediction mutants H29-H41)
    ("C1 grant walk follows symlinks (openat2 without RESOLVE_NO_SYMLINKS: a link names its target)", "sentinel_proxy/sandbox.py",
     "RESOLVE_GRANT = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS", "RESOLVE_GRANT = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS", 1),
    ("C2 grant walk may leave its base (RESOLVE_BENEATH dropped: '..' escapes)", "sentinel_proxy/sandbox.py",
     "RESOLVE_GRANT = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS", "RESOLVE_GRANT = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS", 1),
    ("C3 the confined spec keeps the server's read/write directories", "sentinel_proxy/confine.py",
     "    out.update(read=[], write=[], require=True, grants=grants)", "    out.update(require=True, grants=grants)", 1),
    ("C4 a list grant also grants READ_FILE beneath the directory", "sentinel_proxy/sandbox.py",
     '"list": FS_READ_DIR, "write"', '"list": FS_READ_DIR | FS_READ_FILE, "write"', 1),
    ("C5 the proxy runs a confined call in the session process", "sentinel_proxy/proxy.py",
     "        if per_call or decision.confine:", "        if per_call:", 1),
    ("C6 the worker status check is skipped (call_tool on an unproven worker)", "sentinel_proxy/proxy.py",
     "                            unconfined = not (confine.status_ok(tap.status) and confine.write_status_ok(tap.status, snaps))", "                            unconfined = False", 1),
    ("C7 hub ignores confinable=false (path allows of an unsandboxed server are auto-allowed)", "server/inbox_hub.py",
     "session.policy.evaluate_call, server, tool, args, confinable=confinable,", "session.policy.evaluate_call, server, tool, args, confinable=True,", 1),
    ("C8 hub omits confine in proxy_decision", "server/inbox_hub.py", '            msg["confine"] = confine', "            pass", 1),
    ("C9 an allow rule without confine is not floored at ask", "server/policy.py",
     "    if d.confine is None:\n        if d.rule_id is not None or slots:", "    if d.confine is None:\n        if False:", 1),
    ("C10 a path-slot argument outside confine is not floored at ask", "server/policy.py",
     "    if slots - set(d.confine):", "    if False:", 1),
    ("C11 proxy belt removed (a policy approval of a path call without confine runs unconfined)", "sentinel_proxy/proxy.py",
     '        if decision.reason == "policy" and not decision.confine and confine.has_path_values(args):', "        if False:", 1),
    ("C12 a failed grant falls back to granting its base directory", "sentinel_proxy/sandbox_exec.py",
     "            if fd is None:\n                continue", "            if fd is None:\n                fd = os.open(base, os.O_PATH | os.O_CLOEXEC)", 1),
    ("C13 hub reads a missing confinable as true (an old proxy's path calls are auto-allowed)", "server/inbox_hub.py",
     '        confinable = frame.get("confinable") is True', '        confinable = frame.get("confinable", True) is not False', 1),
    ("C14 a too-broad sandbox.runtime is accepted at config validation", "sentinel_proxy/sandbox.py",
     "    if why := runtime_problem(spec):\n        raise SandboxSpecError(why)", "    pass", 1),
    ("C15 server_confinable does not fail closed on a too-broad runtime", "sentinel_proxy/confine.py",
     "    if why := sandbox.runtime_problem(sc.sandbox):", "    if False:", 1),
    ("C16 precheck drops the lexical resolution (the card shows only the kernel-order decoy)", "sentinel_proxy/confine.py",
     "                            if lex != links[label]:", "                            if False:", 1),
    ("C17 lint is silent about a path-like argument under an empty confine", "server/policy.py",
     "                    if like:\n", "                    if False:\n", 1),
    ("C19 hub drops links_lexical from the pending card", "server/inbox_hub.py",
     '            if p.links_lexical:\n', '            if False:\n', 1),
    ("C18 a standing rule for a directory-listing tool confines it with read", "server/policy_writer.py",
     'right = "list" if tool in P.LIST_TOOLS else "read"', 'right = "read"', 1),
    # phase 1 of the narrow write right: what is pinned BEFORE `write` exists (rights arithmetic, refusal at every layer, failure paths, guards)
    ("WR1 grants: the right string is no longer validated (a `write` grant is accepted by the spec)", "sentinel_proxy/sandbox.py",
     "        if not isinstance(right, str) or right not in GRANT_RIGHTS:", "        if False:", 1),
    ("WR2 grants: a NUL byte in a value is accepted by the spec (the C-string truncation is then the worker's problem)", "sentinel_proxy/sandbox.py",
     'or len(value) > MAX_PATH_LEN or "\\x00" in value:', "or len(value) > MAX_PATH_LEN:", 1),
    ("WR3 the write grant also grants EXECUTE (a written file could be run)", "sentinel_proxy/sandbox.py",
     '"write": FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE}', '"write": FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE}', 1),
    ("WR4 a read grant also grants WRITE_FILE on the named file", "sentinel_proxy/sandbox.py",
     'GRANT_RIGHTS = {"read": FS_READ_FILE,', 'GRANT_RIGHTS = {"read": FS_READ_FILE | FS_WRITE_FILE,', 1),
    ("WR5 rule_access: a directory-only right is no longer masked off for a file", "sentinel_proxy/sandbox.py",
     "    allowed = rights & fs_mask(abi)\n    if not is_dir:\n        allowed &= _FILE_RIGHTS\n    return allowed", "    allowed = rights & fs_mask(abi)\n    return allowed", 1),
    ("WR6 rule_access: rights are no longer limited to what the ABI handles (a bit the kernel does not know is passed on)", "sentinel_proxy/sandbox.py",
     "    allowed = rights & fs_mask(abi)\n", "    allowed = rights\n", 1),
    ("WR7 the operator's write set gains EXECUTE (a written file could be run)", "sentinel_proxy/sandbox.py",
     "_WRITE_RIGHTS = (FS_READ_FILE | FS_READ_DIR | FS_WRITE_FILE", "_WRITE_RIGHTS = (FS_EXECUTE | FS_READ_FILE | FS_READ_DIR | FS_WRITE_FILE", 1),
    ("WR8 fs_rules gives the operator's read directories the write rights", "sentinel_proxy/sandbox.py",
     '    rules += [(p, _READ_RIGHTS) for p in spec["read"]]', '    rules += [(p, _WRITE_RIGHTS) for p in spec["read"]]', 1),
    ("WR9 open_grant no longer checks the kind (a read grant may cover a directory, a list grant a file)", "sentinel_proxy/sandbox.py",
     '        elif stat.S_ISDIR(st.st_mode) == (right == "list"):', "        elif True:", 1),
    ("WR10 open_grant leaks the descriptor of a wrong-kind object", "sentinel_proxy/sandbox.py",
     "    os.close(fd)\n    return None", "    return None", 1),
    ("WR11 the number of grants in a worker spec is no longer capped", "sentinel_proxy/sandbox.py",
     "    if not isinstance(v, list) or len(v) > MAX_GRANTS:", "    if not isinstance(v, list):", 1),
    ("WR12 the wire accepts an unknown right in a policy approval's confine map", "sentinel_proxy/backend.py",
     'x in ("read", "list", "write") for k, x in v.items()', 'x in ("read", "list", "write", "append") for k, x in v.items()', 1),
    ("WR13 policy accepts an unknown right as a confine right", "server/policy.py",
     'CONFINE_RIGHTS = ("read", "list", "write")', 'CONFINE_RIGHTS = ("read", "list", "write", "append")', 1),
    ("WR14 a standing rule built from a call confines its path arguments with `write`", "server/policy_writer.py",
     'right = "list" if tool in P.LIST_TOOLS else "read"', 'right = "list" if tool in P.LIST_TOOLS else "write"', 1),
    ("WR15 precheck: an escape from the base (EXDEV) is confinable again", "sentinel_proxy/confine.py",
     "                    elif e.errno != errno.ENOENT and e.errno != errno.ENOTDIR:", "                    elif False:", 1),
    ("WR16 precheck: a name beneath a file (ENOTDIR) is no longer a plain missing name", "sentinel_proxy/confine.py",
     "                    elif e.errno != errno.ENOENT and e.errno != errno.ENOTDIR:", "                    elif e.errno != errno.ENOENT:", 1),
    ("WR17 a home-relative value is walked (confinable) instead of refused", "sentinel_proxy/confine.py",
     '    if not value or value.startswith("~"):', "    if not value:", 1),
    ("WR18 a timed-out confined worker is reported as a denial", "sentinel_proxy/proxy.py",
     '            return _error(f"Downstream server {sc.name!r}: worker timed out")', '            return _denied("timeout")', 1),
    ("WR19 a failed confined worker is reported to the hub as ok", "sentinel_proxy/proxy.py",
     '                await self._send_result(call_id, "error", f"worker failed: {type(e).__name__}", snaps, sent)', '                await self._send_result(call_id, "ok", f"worker failed: {type(e).__name__}", snaps, sent)', 1),
    ("WR20 a session downstream whose transport failed is not marked dead (later calls still go to the hub)", "sentinel_proxy/proxy.py",
     "            d.dead = True\n            log(f\"downstream", "            pass\n            log(f\"downstream", 1),
    ("WR21 a confined worker's result summary is not scrubbed of the call's secrets", "sentinel_proxy/proxy.py",
     'await self._send_result(call_id, "error" if res.is_error else "ok", _summary(res, vals), snaps, sent)', 'await self._send_result(call_id, "error" if res.is_error else "ok", _summary(res), snaps, sent)', 1),
    ("WR22 a required sandbox that reported no status is accepted at startup", "sentinel_proxy/proxy.py",
     '            if sc.sandbox["require"]:\n                raise SandboxRefused(f"server {sc.name!r}: the sandbox reported no status', '            if False:\n                raise SandboxRefused(f"server {sc.name!r}: the sandbox reported no status', 1),
    ("WR23 a required sandbox with a missing layer is accepted at startup", "sentinel_proxy/proxy.py",
     '        if st.get("missing") and sc.sandbox["require"]:', "        if False:", 1),
    ("WR24 hub: a policy resolution that raises turns the policy OFF (legacy auto-approve) instead of broken", "server/inbox_hub.py",
     'session.policy_mode, session.policy, session.policy_registry = True, None, None', 'session.policy_mode, session.policy, session.policy_registry = False, None, None', 1),
    ("WR25 hub: an unexpected error while handling a call approves it", "server/inbox_hub.py",
     'logger.exception("inbox: unexpected error handling call %r; denying", call_id)\n            session.pending.pop(call_id, None)\n            await self._reply(session, call_id, "deny", "invalid")',
     'logger.exception("inbox: unexpected error handling call %r; denying", call_id)\n            session.pending.pop(call_id, None)\n            await self._reply(session, call_id, "approve", "invalid")', 1),
    ("WR26 hub: a verdict outside allow/deny/ask is trusted", "server/inbox_hub.py",
     '                    if verdict not in ("allow", "deny", "ask"):', "                    if False:", 1),
    ("WR27 hub: identity mode accepts a UI frame without a principal", "server/inbox_hub.py",
     "        if self.identity_mode and principal is None:\n            logger.warning(\"inbox: ignoring a UI frame from an unauthenticated connection\")",
     "        if False:\n            logger.warning(\"inbox: ignoring a UI frame from an unauthenticated connection\")", 1),
    ("WR28 hub: an authentication that blows up is not refused as unauthorized", "server/inbox_hub.py",
     'logger.exception("inbox: authentication failed unexpectedly")\n        return None, "unauthorized"', 'logger.exception("inbox: authentication failed unexpectedly")\n        return None, "ok"', 1),
    ("WR29 policy_writer: the written file is no longer checked to reload to the digest reported", "server/policy_writer.py",
     "        if P.Policy(P._parse_bytes(text, p)).digest() != after.digest():", "        if False:", 1),
    ("WR30 policy_writer: the size of the resulting policy is no longer limited", "server/policy_writer.py",
     "    if len(text) > P.MAX_FILE_BYTES:\n        raise _fail(\"invalid_policy\", \"resulting policy file would be too large\")", "    if False:\n        raise _fail(\"invalid_policy\", \"resulting policy file would be too large\")", 1),
    ("WR31 policy_writer: an unexpected exception's text (a path, a secret) is passed on to the hub", "server/policy_writer.py",
     'raise _fail("write_failed", type(e).__name__) from None', 'raise _fail("write_failed", str(e)) from None', 1),
    ("WR32 policy_writer: a file that is no longer a regular file after the open is read anyway", "server/policy_writer.py",
     "        if not stat.S_ISREG(os.fstat(fd).st_mode):\n            raise _fail(\"write_failed\", \"not a regular file\")", "        if False:\n            raise _fail(\"write_failed\", \"not a regular file\")", 1),
    ("WR33 policy_writer: an Always-allow with a path-like argument that is not a confine slot is built (confine {} runs it unconfined)", "server/policy_writer.py",
     "        if any(isinstance(k, str) and P.is_path_like(k) and k not in confine for k in args):", "        if False:", 1),
    ("WR34 precheck: a NUL in a value is no longer noticed (the walk truncates it, the call is auto-allowed)", "sentinel_proxy/confine.py",
     '            if walks is None or "\\x00" in value:', "            if walks is None:", 1),
    ("WR35 grants: an unhashable right raises TypeError instead of SandboxSpecError", "sentinel_proxy/sandbox.py",
     "        if not isinstance(right, str) or right not in GRANT_RIGHTS:", "        if right not in GRANT_RIGHTS:", 1),
    ("WR36 proxy: a closed-pipe MCP error does not mark the session downstream dead", "sentinel_proxy/proxy.py",
     "            if _is_closed(e):", "            if False:", 1),
    ("WR37 proxy: any MCP error from a session downstream marks it dead (an ordinary tool error kills the server)", "sentinel_proxy/proxy.py",
     "            if _is_closed(e):", "            if True:", 1),
    ("WR38 proxy: a worker's ExceptionGroup is not unwrapped (the real MCP message is lost)", "sentinel_proxy/proxy.py",
     "    while isinstance(exc, BaseExceptionGroup) and len(exc.exceptions) == 1:", "    while False:", 1),
    # the narrow write right (DECISIONS.md D32): every decision that keeps an auto-allowed write to ONE existing plain file with a before-image
    ("WW1 write grant: a second name (nlink > 1) no longer refuses the grant", "sentinel_proxy/sandbox.py",
     "stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and not", "stat.S_ISREG(st.st_mode) and not", 1),
    ("WW2 write grant: an exec bit no longer refuses the grant", "sentinel_proxy/sandbox.py",
     " and not st.st_mode & 0o111 and st.st_size <= WRITE_MAX_BYTES)", " and st.st_size <= WRITE_MAX_BYTES)", 1),
    ("WW3 write grant: a directory, FIFO or device may carry it", "sentinel_proxy/sandbox.py",
     "    return (stat.S_ISREG(st.st_mode) and st.st_nlink == 1", "    return (st.st_nlink == 1", 1),
    ("WW4 write grant: the size cap is gone (no before-image can be kept)", "sentinel_proxy/sandbox.py",
     " and not st.st_mode & 0o111 and st.st_size <= WRITE_MAX_BYTES)", " and not st.st_mode & 0o111)", 1),
    ("WW5 write grant drops TRUNCATE (O_TRUNC of the granted file fails)", "sentinel_proxy/sandbox.py",
     '"write": FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE}', '"write": FS_READ_FILE | FS_WRITE_FILE}', 1),
    ("WW6 write grant adds MAKE_REG (it can create files beside the granted one)", "sentinel_proxy/sandbox.py",
     '"write": FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE}', '"write": FS_READ_FILE | FS_WRITE_FILE | FS_TRUNCATE | FS_MAKE_REG}', 1),
    ("WW7 open_grant walks an absolute write value from `/` (the write-directory ceiling is lost)", "sentinel_proxy/sandbox.py",
     '    if right == "write" and (value.startswith("/") or ".." in value.split("/")):\n        return None\n    try:',
     '    try:', 1),
    ("WW8 the spec accepts an absolute or `..` write value", "sentinel_proxy/sandbox.py",
     '        if right == "write" and (value.startswith("/") or ".." in value.split("/")):\n            raise SandboxSpecError(',
     '        if False:\n            raise SandboxSpecError(', 1),
    ("WW9 the trampoline applies a write grant below Landlock ABI 3 (truncate is not mediated there)", "sentinel_proxy/sandbox_exec.py",
     '        if any(g[2] == "write" for g in grants or []) and not sandbox.write_abi_ok(abi):', "        if False:", 1),
    ("WW10 the proxy treats Landlock ABI < 3 as able to confine a write", "sentinel_proxy/confine.py",
     " or not sandbox.write_abi_ok(sandbox.landlock_abi()):", ":", 1),
    ("WW11 the worker does not report the inode and link count of its write grant", "sentinel_proxy/sandbox_exec.py",
     '                write_granted.append({"value": value, "dev": o.st_dev, "ino": o.st_ino, "nlink": o.st_nlink})', "                pass", 1),
    ("WW12 a worker with a write grant keeps the operator's file-size limit (a granted file can grow without bound)", "sentinel_proxy/confine.py",
     'rl["fsize_mb"] = min(rl.get("fsize_mb", WRITE_FSIZE_MB), WRITE_FSIZE_MB)', 'rl["fsize_mb"] = rl.get("fsize_mb", 10 ** 6)', 1),
    ("WW13 precheck: a second name (nlink > 1) is confinable", "sentinel_proxy/confine.py",
     '        if st.st_nlink != 1:\n            return False, "hard_link"', '        if False:\n            return False, "hard_link"', 1),
    ("WW14 precheck: an exec bit is confinable", "sentinel_proxy/confine.py",
     '        if st.st_mode & 0o111:\n            return False, "executable"', '        if False:\n            return False, "executable"', 1),
    ("WW15 precheck: the walk starts at `/` instead of the write directory (a symlinked ancestor is judged, the ceiling is lost)", "sentinel_proxy/confine.py",
     "            fd = sandbox.open_beneath(base, rel)\n        except ValueError:", '            fd = sandbox.open_beneath("/", value)\n        except ValueError:', 1),
    ("WW16 precheck: a file past the size cap is confinable", "sentinel_proxy/confine.py",
     '        if st.st_size > WRITE_MAX_BYTES:\n            return False, "too_large"', '        if False:\n            return False, "too_large"', 1),
    ("WW17 write_target accepts an unnormalised value (`..`, `//`, `/./`)", "sentinel_proxy/confine.py",
     "    if posixpath.normpath(value) != value:\n        return None\n    best = None", "    best = None", 1),
    ("WW18 precheck: no before-image is needed for an auto-allow", "sentinel_proxy/confine.py",
     "        if not _undo_ok(undo_dir, sc, st.st_size):", "        if False:", 1),
    ("WW19 the proxy takes no before-image although it grants the write", "sentinel_proxy/proxy.py",
     "                    snaps = await asyncio.to_thread(self._take_snapshots, write_grants, args, call_id)", "                    snaps = []", 1),
    ("WW20 the write status check is dropped (a swapped inode or a second name is not noticed)", "sentinel_proxy/proxy.py",
     "                            unconfined = not (confine.status_ok(tap.status) and confine.write_status_ok(tap.status, snaps))",
     "                            unconfined = not confine.status_ok(tap.status)", 1),
    ("WW21 the proxy's own check of a write decision is removed (a forged write approval runs)", "sentinel_proxy/proxy.py",
     '            if set(decision.confine) != {"path"} or frame.get("write_confinable") is not True or not d.confinable:', "            if False:", 1),
    ("WW22 a write decision with no write grant still starts a worker", "sentinel_proxy/proxy.py",
     '            if ("write" in confine_map.values()) != bool(write_grants):', "            if False:", 1),
    ("WW23 a before-image that cannot be taken no longer stops the call", "sentinel_proxy/proxy.py",
     '                    if os.environ.get(confine.FORCE_ENV) != "force_true":       # test knob', "                    if False:       # test knob", 1),
    ("WW24 the before-image is world-readable", "sentinel_proxy/confine.py",
     "os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)", "os.O_NOFOLLOW | os.O_CLOEXEC, 0o644)", 1),
    ("WW25 write_status_ok compares only the number of grants (any inode passes)", "sentinel_proxy/confine.py",
     '    return sorted(rows) == sorted((s["value"], s["dev"], s["ino"]) for s in snaps)', "    return len(rows) == len(snaps)", 1),
    ("WW26 write_status_ok ignores the link count", "sentinel_proxy/confine.py",
     'isinstance(g.get("value"), str) and g.get("nlink") == 1 and type(g.get("nlink")) is int', 'isinstance(g.get("value"), str)', 1),
    ("WW27 hub floor: a write allow stands although the proxy did not vouch for it", "server/policy.py",
     '    if "write" in d.confine.values() and write_confinable is not True:', "    if False:", 1),
    ("WW28 hub reads a missing write_confinable as true (an old proxy's writes are auto-allowed)", "server/inbox_hub.py",
     '        write_confinable = frame.get("write_confinable") is True', '        write_confinable = frame.get("write_confinable", True) is not False', 1),
    ("WW29 hub ignores what the proxy said about the write (always confinable)", "server/inbox_hub.py",
     "                                                  write_confinable=write_confinable,", "                                                  write_confinable=True,", 1),
    ("WW30 policy: a write rule need not bound what is written (max_len)", "server/policy.py",
     '    if not any(a.op == "max_len" and len(a.path) == 1 and a.path[0] in ("content", "edits") for a in args):', "    if False:", 1),
    ("WW31 policy: a write rule need not narrow `path` with a glob", "server/policy.py",
     '    if not any(a.op == "glob" and a.path == ("path",) and _narrow_glob(a) for a in args):', "    if False:", 1),
    ("WW32 policy: write is accepted for any argument and next to others", "server/policy.py",
     '    if set(c) != {"path"}:\n        bad =', '    if False:\n        bad =', 1),
    ("WW33 policy: a write rule may leave out the tool", "server/policy.py",
     '    if tool is None:\n        errs.append(f"{where}.confine: a write rule needs when.tool', '    if False:\n        errs.append(f"{where}.confine: a write rule needs when.tool', 1),
    ("WW34 starter: the write ask rule for sensitive paths is an allow", "server/policies/starter.json",
     '{"id": "ask-sensitive-write-path", "verdict": "ask",', '{"id": "ask-sensitive-write-path", "verdict": "allow",', 1),
    ("WW35 starter: .github/ is no longer a sensitive write path", "server/policies/starter.json",
     '".git/", ".github/", ".gitlab-ci"', '".git/", ".gitlab-ci"', 1),
    ("WW36 starter: python files are doc extensions", "server/policies/starter.json",
     '"*.log"]}, {"path": "content", "op": "glob"', '"*.log", "*.py"]}, {"path": "content", "op": "glob"', 1),
    ("WW37 starter: the write allow takes any extra argument (Desktop Commander's `mode`)", "server/policies/starter.json",
     '"arg_keys": ["path", "content"], "args": [{"path": "path", "op": "glob"', '"arg_keys": ["path", "content", "mode"], "args": [{"path": "path", "op": "glob"', 1),
    ("WW38 hub: the card carries no write finding", "server/inbox_hub.py",
     '        if p.write is not None:\n            d["write"] = p.write', '        if False:\n            d["write"] = p.write', 1),
    ("WW39 hub: the writes the proxy reports are not logged", "server/inbox_hub.py",
     '                rec["writes"] = writes ', '                pass ', 1),
    ("WW40 hub: a reason outside the closed set reaches the card", "server/inbox_hub.py",
     'frame["write_why"] in WRITE_WHYS and not write_confinable', 'not write_confinable', 1),
    ("WW41 proxy: a timed out worker's write is not reported", "sentinel_proxy/proxy.py",
     "        if snaps and sent:\n", '        if snaps and sent and summary != "worker timed out":\n', 1),
    ("WW42 config: a write directory may contain the undo store", "sentinel_proxy/config.py",
     "            if _covers(n, undo) or _covers(undo, n):", "            if False:", 1),
    ("WW43 config: a write directory may contain the proxy's config file", "sentinel_proxy/config.py",
     "            if config_path and any(_covers(n, c) for c in config_path):", "            if False:", 1),
    ("WW44 precheck: an undo directory inside a write directory is fine", "sentinel_proxy/confine.py",
     "    for d in write_dirs(sc):\n        if any(_covers(d, x)", "    for d in []:\n        if any(_covers(d, x)", 1),
    ("WW45 a write the proxy cannot confine is reported with the wrong reason (always unsupported)", "sentinel_proxy/proxy.py",
     '            out["write_why"] = why if why in confine.WRITE_WHYS else "unsupported"', '            out["write_why"] = "unsupported"', 1),
    ("WW46 the after-image never says the name leads elsewhere", "sentinel_proxy/confine.py",
     '        return {"size_after": n, "sha256_after": h.hexdigest(), "replaced": (st.st_dev, st.st_ino) != (snap["dev"], snap["ino"])}',
     '        return {"size_after": n, "sha256_after": h.hexdigest(), "replaced": False}', 1),
    ("WW47 an undo copy may be overwritten by a second snapshot of the same call", "sentinel_proxy/confine.py",
     "os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW", "os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW", 1),
    ("WW48 expired before-images are never removed from the undo store", "sentinel_proxy/proxy.py",
     "            confine.prune_undo(self.cfg.undo_dir, protect=call_id)", "            (lambda *a, **k: None)(self.cfg.undo_dir, protect=call_id)", 1),
    ("WW49 eventlog show hides what an auto-written call wrote", "server/eventlog_cli.py",
     '        for w in p.get("writes") if isinstance(p.get("writes"), list) else []:', '        for w in []:', 1),
    ("WW50 glob list: a list of patterns matches only its first pattern", "server/policy.py",
     "        return any(fnmatchcase(v, x) for x in val) if isinstance(val, tuple) else fnmatchcase(v, val)", "        return fnmatchcase(v, val[0] if isinstance(val, tuple) else val)", 1),
    # review round of D32
    ("WW51 starter: requirements files are no longer a sensitive write path", "server/policies/starter.json",
     '".env", "requirements", "constraints"', '".env", "constraints"', 1),
    ("WW52 starter: agent skill and rule directories (.windsurf) are no longer sensitive write paths", "server/policies/starter.json",
     '"conventions.md", ".windsurf", ".clinerules"', '"conventions.md", ".clinerules"', 1),
    ("WW53 precheck: the size of the edits is not bounded (one 10M-character edit is confinable)", "sentinel_proxy/confine.py",
     '    if isinstance(args, dict) and "edits" in args and edits_chars(args["edits"]) > WRITE_EDITS_MAX_CHARS:', "    if False:", 1),
    ("WW54 undo store: a full store (too many calls) still has room, so a later write can push nothing out but also never asks", "sentinel_proxy/confine.py",
     "    return calls < UNDO_MAX_CALLS and used + size <= UNDO_MAX_BYTES", "    return used + size <= UNDO_MAX_BYTES", 1),
    ("WW55 undo store: the size of the store is never limited", "sentinel_proxy/confine.py",
     "    return calls < UNDO_MAX_CALLS and used + size <= UNDO_MAX_BYTES", "    return calls < UNDO_MAX_CALLS", 1),
    ("WW56 undo directory: an owner other than the proxy user is accepted", "sentinel_proxy/confine.py",
     "st.st_uid == os.geteuid() and not st.st_mode & 0o022", "not st.st_mode & 0o022", 1),
    ("WW57 undo directory: a group- or world-writable directory is accepted", "sentinel_proxy/confine.py",
     "st.st_uid == os.geteuid() and not st.st_mode & 0o022", "st.st_uid == os.geteuid()", 1),
    ("WW58 snapshot: a full store does not stop the copy", "sentinel_proxy/confine.py",
     "        if not undo_has_room(undo_dir, len(data)):", "        if False:", 1),
    ("WW59 config guard: a symlinked config file is judged by the link's own place only", "sentinel_proxy/config.py",
     "os.path.abspath(config_path), os.path.realpath(config_path)", "os.path.abspath(config_path), os.path.abspath(config_path)", 1),
    ("WW60 retention: everything is pruned whatever its age (the original before-image goes first)", "sentinel_proxy/confine.py",
     "and now - e.stat(follow_symlinks=False).st_mtime > max_age_s:", "and True:", 1),
    # scope the write rules to one server (D32 follow-up)
    ("WW61 lint: an unscoped allow rule with a write confine is no longer warned about", "server/policy.py",
     'and "write" in r.confine.values() and (r.server is None or any(not p.strip("*?") for p in r.server)):', 'and "write" in r.confine.values() and False:', 1),
    ("WW62 lint: a server pattern of only wildcards counts as a scope", "server/policy.py",
     '(r.server is None or any(not p.strip("*?") for p in r.server)):', '(r.server is None):', 1),
    ("WW66 lint: only the single pattern '*' (not '**' or '?*') is a wildcard, not a scope", "server/policy.py",
     'any(not p.strip("*?") for p in r.server)', '"*" in r.server', 1),
    ("WW63 lint: every allow rule with a confine is warned, not only a write confine", "server/policy.py",
     'if r.verdict == "allow" and r.confine and "write" in r.confine.values() and (r.server', 'if r.verdict == "allow" and r.confine and (r.server', 1),
    ("WW64 policy: a rule's server condition is ignored (a scoped write rule allows every server)", "server/policy.py",
     "    if rule.server is not None and not _name_matches(ctx.server_ok, ctx.server, rule.server, rule.verdict):", "    if False:", 1),
    ("WW65 policy: a server name is matched by prefix only (a scoped write rule also allows 'filesystem-evil')", "server/policy.py",
     "    return any(fnmatchcase(name, p) for p in patterns)", "    return any(fnmatchcase(name, p) or name.startswith(p) for p in patterns)", 1),
    # the status line is never cut (D32 follow-up: a long TMPDIR-style path made it invalid JSON)
    ("WW67 status line: written through the 600-character free-text cap again (cut mid-string with long paths)", "sentinel_proxy/sandbox_exec.py",
     "    _status(status_line(status))", "    _err(status_line(status))", 1),
    ("WW68 free-text error lines: the 600-character cap is gone (a message can flood the log)", "sentinel_proxy/sandbox_exec.py",
     '(msg.replace("\\n", " ")[:600] + "\\n")', '(msg.replace("\\n", " ") + "\\n")', 1),
    ("WW69 status check: a missing or unparseable status (None) proves the confinement", "sentinel_proxy/confine.py",
     'return (isinstance(st, dict) and st.get("confined") is True', 'return (st is None or isinstance(st, dict) and st.get("confined") is True', 1),
    ("WW70 status check: a truncated status still counts as proof", "sentinel_proxy/confine.py",
     ' and not st.get("truncated") and "landlock_fs"', ' and "landlock_fs"', 1),
    ("WW71 status line: no upper bound (an over-long status is written whole)", "sentinel_proxy/sandbox_exec.py",
     "    if len(line) <= STATUS_MAX:\n        return line", "    if True:\n        return line", 1),
    ("WW72 status line: a truncated status keeps its grant lists (cut by the bound, not dropped whole)", "sentinel_proxy/sandbox_exec.py",
     'if k in ("layers", "missing", "network", "landlock_abi", "home")}', 'if k in ("layers", "missing", "network", "landlock_abi", "home", "confined", "granted", "write_granted")}', 1),
    # live tests actually happen (DECISIONS.md D28): the no-skip plugin and the live coverage check
    ("L1 no-skip: SENTINEL_NO_SKIP=1 is ignored (a skipped live test passes the stage)", "tests/no_skip_plugin.py",
     'return os.environ.get("SENTINEL_NO_SKIP") == "1"', "return False", 1),
    ("L2 no-skip: an xfail passes the stage again", "tests/no_skip_plugin.py",
     '    if hasattr(rep, "wasxfail"):', "    if False:", 1),
    ("L3 coverage: a workflow with no live test and no gap passes", "scripts/check_live_coverage.py",
     "        if not live and not gap:", "        if False:", 1),
    ("L4 coverage: a skipped / xfail / failed live test counts as proof", "scripts/check_live_coverage.py",
     '                if o != "passed":', "                if False:", 1),
    ("L5 coverage: a spec only an opt-in stage runs counts as live", "scripts/check_live_coverage.py",
     "                elif all(hits) and not is_opt:", "                elif False:", 1),
    ("L6 coverage: a live test absent from the junit files counts as proof", "scripts/check_live_coverage.py",
     "            if not cases:\n", "            if False:\n", 1),
    ("L7 coverage: a node id in two junit files keeps its LAST outcome (a skip hides behind a later pass)", "scripts/check_live_coverage.py",
     '            if out.get(node, "passed") == "passed":', "            if True:", 1),
    # gate failure notifications + preflight (scripts/gate_lib.sh, tests/test_gate_lib.py)
    ("G1 preflight: an HTTPS proxy without the Docker build CA passes (the build then fails hours later)", "scripts/gate_lib.sh",
     '[ "${SENTINEL_DOCKER_FORWARD_PROXY:-}" != 1 ]; then', '[ "${SENTINEL_DOCKER_FORWARD_PROXY:-}" != 1 ] && false; then', 1),
    ("G2 a failed stage writes no FAIL event (a watcher never hears of it)", "scripts/gate_lib.sh",
     'gate_event FAIL "$name" $((SECONDS - t0))', ':', 1),
    ("G3 fail-fast keeps running after a failure", "scripts/gate_lib.sh",
     'echo "GATE: RED (fail-fast at: $name)"; exit 1;', 'echo "GATE: RED (fail-fast at: $name)";', 1),
    ("G4 verify.sh runs on (and goes GREEN) when scripts/gate_lib.sh cannot be loaded", "scripts/verify.sh",
     'source scripts/gate_lib.sh || { echo "GATE: RED (scripts/gate_lib.sh could not be loaded: no stage ran)"; exit 1; }', 'source scripts/gate_lib.sh', 1),
    ("G5 DONE says GREEN even when the gate aborted", "scripts/gate_lib.sh",
     '[ $rc -eq 0 ] && echo GREEN || echo RED', 'echo GREEN', 1),
    ("G6 preflight: a loopback proxy passes without host networking", "scripts/gate_lib.sh",
     '          if [ "${SENTINEL_DOCKER_NETWORK_HOST:-}" != 1 ]; then', '          if false; then', 1),
    ("G7 preflight: a directory passes as the build CA", "scripts/gate_lib.sh",
     '[ ! -f "$ca" ] || ', '', 1),
    # CI tiers (DECISIONS.md D30; tests/test_gate_tiers.py, tests/test_mutation_check.py)
    ("T1 a tier drops its own stages (rank compared with > instead of >=)", "scripts/gate_lib.sh",
     '[ "$(gate_tier_rank "${GATE_TIER:-full}")" -ge "$(gate_tier_rank "$1")" ]', '[ "$(gate_tier_rank "${GATE_TIER:-full}")" -gt "$(gate_tier_rank "$1")" ]', 1),
    ("T2 an unknown GATE_TIER runs anyway (as nothing beyond push)", "scripts/gate_lib.sh",
     'if [ "$(gate_tier_rank "${GATE_TIER:-full}")" = 0 ]; then', 'if false; then', 1),
    ("T3 the default tier is push, not full (a bare verify.sh silently runs less)", "scripts/gate_lib.sh",
     '[ "$(gate_tier_rank "${GATE_TIER:-full}")" -ge', '[ "$(gate_tier_rank "${GATE_TIER:-push}")" -ge', 1),
    ("T4 slow tests are selected by no tier", "scripts/gate_lib.sh",
     "GATE_PYTEST_PR='slow and not research", "GATE_PYTEST_PR='slow and research", 1),
    ("T5 research tests also run in the push stage (selected twice)", "scripts/gate_lib.sh",
     "GATE_PYTEST_PUSH='not reality and not claude_live and not slow and not research'", "GATE_PYTEST_PUSH='not reality and not claude_live and not slow'", 1),
    ("T6 the research browser stages run on every PR", "scripts/verify.sh",
     "    if at_tier weekly; then\n", "    if at_tier pr; then\n", 1),
    ("T7 the reality stages and the live-coverage proof are skipped at pr", "scripts/verify.sh",
     'if at_tier pr; then\n  run "reality: hostile', 'if at_tier full; then\n  run "reality: hostile', 1),
    ("T8 full runs only the changed-files mutants", "scripts/verify.sh",
     'if at_tier full; then\n  if [ "${GATE_MUTATION_' 'FULL', 'if at_tier weekly; then\n  if [ "${GATE_MUTATION_FULL', 1),
    ("T9 a stage listing exits 0 (could pass for a green gate)", "scripts/verify.sh",
     'nothing ran)"; exit 2; fi', 'nothing ran)"; exit 0; fi', 1),
    ("T62 a mutant its known test does not catch is never shown to the whole suite", "scripts/mutation_check.py",
     'group_by_dir(first or [])' ' + ([quick]', '[first] if first else ([quick]', 1),
    ("T63 the shard of a PR's selection is ignored (every job runs all of it)", "scripts/mutation_check.py",
     '        if a.' 'shard:            ', '        if False:            ', 1),
    ("T64 the PR gate job neither runs its mutants nor names the job that does", "scripts/verify.sh",
     '    run "mutation check, changed files only: runs in', '    : "mutation check, changed files only: runs in', 1),
    ("T65 a dispatch runs only the changed mutants, and still counts as a full proof", ".github/workflows/ci.yml",
     "CHANGED_SINCE: ${{ github.event_name == 'pull_request' && ", "CHANGED_SINCE: ${{ github.event_name != 'schedule' && ", 1),
    # T10-T14 mutate this file: their targets are split into adjacent literals so this list does not contain them a second time
    ("T10 changed-since ignores the branch's commits", "scripts/mutation_check.py",
     'return (_git(root, "diff", "--name-only", "--no-' 'renames", f"{ref}.' '..HEAD") | ', 'return (', 1),
    ("T11 changed-since ignores untracked files", "scripts/mutation_check.py",
     '            | _git(root, "ls-files", "--others", ' '"--exclude-standard"))', '            )', 1),
    ("T12 changed-since counts the base branch's own later commits (two-dot diff)", "scripts/mutation_check.py",
     'f"{ref}.' '..HEAD"', 'f"{ref}..HEAD"', 1),
    ("T13 changed-since selects every mutant", "scripts/mutation_check.py",
     "    return [m for m in mutants if m[1] in changed or (gate_tests and m[1].startswith(GATE_" "SCRIPTS))]", "    return list(mutants)", 1),
    ("T14 an unknown ref selects nothing and passes", "scripts/mutation_check.py",
     '        raise SystemExit(f"mutation ' 'check: git', '        return set()\n        raise SystemExit(f"mutation ' 'check: git', 1),
    ("T15 gate-script mutants run the whole serial suite before the gate's own tests (minutes per mutant instead of seconds)",
     "scripts/mutation_check.py", 'if rel.startswith(GATE_' 'SCRIPTS) else []', 'if False else []', 1),
    ("T16 a changed test file selects only the mutants whose target changed (a weakened killer slips through)", "scripts/mutation_check.py",
     "        if tests - gate_" "tests:\n            return list(mutants)\n", "", 1),
    ("T17 a changed gate test selects none of the gate-script mutants it kills", "scripts/mutation_check.py",
     "(gate_tests and m[1].startswith(GATE_" "SCRIPTS)))\n        if hit", "False)\n        if hit", 1),
    ("T18 no origin default branch silently diffs against HEAD (nothing selected) instead of failing", "scripts/mutation_check.py",
     '    raise SystemExit("mutation check: no origin/' 'HEAD', '    return "HEAD"\n    raise SystemExit("mutation check: no origin/' 'HEAD', 1),
    ("T19 the sandbox trampoline ignores TMPDIR (the boundary leak checks would look in the wrong place)", "sentinel_proxy/sandbox_exec.py",
     'home = tempfile.mkdtemp(prefix="sentinel-sbx-")', 'home = tempfile.mkdtemp(prefix="sentinel-sbx-", dir="/tmp")', 1),
    ("T20 sandbox tests skip silently although SENTINEL_SANDBOX_REQUIRED=1 (CI)", "tests/no_skip_plugin.py",
     'missing and os.environ.get("SENTINEL_SANDBOX_' 'REQUIRED") != "1"', "missing", 1),
    ("T21 the Claude key stays in the environment of every stage", "scripts/gate_lib.sh", "  unset SENTINEL_CLAUDE_API_KEY\n", "", 1),
    ("T22 a changed killer test selects none of the mutants it is the witness for (a weakened killer slips through)", "scripts/mutation_check.py",
     "if hit or killers " "& changed or killers & closure:", "if hit:", 1),
    ("T23 a changed shared test-support file (conftest, plugin, helper) selects only its own mutants", "scripts/mutation_check.py",
     "hit = (every" "thing or m[0] in smoke or (ANY_TEST", "hit = (False or m[0] in smoke or (ANY_TEST", 1),
    ("T24 a mutant with a missing or stale killer-map entry is not selected", "scripts/mutation_check.py",
     "if m[1] in changed or not " "_entry_ok(m, e):", "if m[1] in changed:", 1),
    ("T25 a renamed test file lists only its new name (the old killer is never seen)", "scripts/mutation_check.py",
     '"diff", "--name-only", ' '"--no-renames", ', '"diff", "--name-only", ', 2),
    ("T26 a mutant killed only by a combination ignores changed test files", "scripts/mutation_check.py",
     "(ANY_TEST in kill" "ers and (pytest_tests or readers or dirs))", "False", 1),
    ("T27 the killer-map check accepts an entry whose mutant definition changed", "scripts/mutation_check.py",
     "elif not isinstance(e, dict) " 'or e.get("hash") != mutant_hash(m):', "elif not isinstance(e, dict):", 1),
    ("T28 an unusable killer map still lets test changes skip mutants (no fallback to all)", "scripts/mutation_check.py",
     "    if not _map_" "usable(killer_map):\n        tests =", "    if False:\n        tests =", 1),
    ("T29 the killer-map build keeps stale entries instead of re-attributing them", "scripts/mutation_check.py",
     "if _entry_ok(m, old[" '"mutants"].get(m[0]))', "if m[0] in old[" '"mutants"]', 1),
    ("T30 the backend mutants run (or are reported from the log) without first proving the UNMUTATED tree is green (a red clean tree makes every mutant look killed)", "scripts/mutation_check.py",
     "    if mutants:\n        require_clean_" "backend_tree()\n", "", 1),
    ("T31 the killer-map build attributes witnesses without first proving the UNMUTATED tree is green", "scripts/mutation_check.py",
     "    old = load_killer_map()\n    require_clean_" "backend_tree()\n", "    old = load_killer_map()\n", 1),
    ("T32 an attributed witness is taken from a tree nobody proved green", "scripts/mutation_check.py",
     "    if not frontend:\n        require_clean_" "backend_tree()\n", "", 1),
    ("T33 a candidate group that collects nothing (pytest exit 5) reads as a kill", "scripts/mutation_check.py",
     "if p.returncode not " "in (0, NO_TESTS_RC):", "if p.returncode != 0:", 1),
    ("T34 a hung mutant aborts the run instead of reading as killed", "scripts/mutation_check.py",
     "    except subprocess.TimeoutExpired:\n        return " '"killed", f"KILLED    {m[0]}   [timeout]"\n', "", 1),
    ("T35 the clean-tree run reports success whatever pytest returned", "scripts/mutation_check.py",
     'return p.returncode, (p.stdout or "") + (p.stderr ' 'or "")', 'return 0, (p.stdout or "") + (p.stderr ' 'or "")', 1),
    ("T36 a non-zero exit that names no failing test counts as a kill", "scripts/mutation_check.py",
     "    if rc != 0 and not " "files:\n", "    if False:\n", 1),
    ("T37 a doc, CI or data file selects none of the mutants whose witness reads it (a weakened reader slips through)", "scripts/mutation_check.py",
     'or any(k in readers ' 'or any(k.startswith(d + "/") for d in dirs) for k in killers)', "or False", 1),
    ("T38 the PR-tier selection cap is ignored (a huge selection becomes a silent timeout)", "scripts/mutation_check.py",
     "if limit and n " "> limit:", "if False and n > limit:", 1),
    ("T39 a change at the top of tests/ (no_skip_plugin, harness, conftest) selects only some mutants", "scripts/mutation_check.py",
     'return f.startswith("tests/") and f.count("/") ' '== 1 and not _is_pytest_test(f)', "return False", 1),
    ("T40 a changed test module selects none of the tests that import it (a weakened helper slips through its importers)", "scripts/mutation_check.py",
     "if hit or killers & changed or killers" " & closure:", "if hit or killers & changed:", 1),
    ("T41 the over-cap RED no longer names the command that produces or refreshes the proof", "scripts/mutation_check.py",
     "gh workflow run gate --ref <this PR's branch> -f tier=" "full\\n", "gh workflow run: (no command)\\n", 1),
    ("T42 a dependency-only change selects no mutant at all (a dependency that breaks a witness slips through)", "scripts/mutation_check.py",
     "smoke = _smoke_set(mutants, " "ents) if", "smoke = set() if", 1),
    ("T43 the dependency smoke subset is every pytest mutant again (the PR tier is red for a requirements bump)", "scripts/mutation_check.py",
     "elif key not " "in seen:", "else:", 1),
    ("T44 a proof commit that is not an ancestor of the PR head is still used as the diff base (rewritten history proves nothing)", "scripts/mutation_check.py",
     "if not is_anc" "estor(sha, head):", "if False:", 1),
    ("T45 a mutant added or changed after the proof commit is not re-run (the proof run never checked it)", "scripts/mutation_check.py",
     "if m[0] not in have and mut" "ant_hash(m) not in known]", "if False]", 1),
    ("T46 a proof of an ancestor does not move the diff base (the whole PR diff is selected again)", "scripts/mutation_check.py",
     "base, since = s" "ha, f\"even relative", "base, since = b" "ase, f\"even relative", 1),
    ("T47 a proof of ANOTHER commit is taken for this very commit (nothing is re-run)", "scripts/mutation_check.py",
     "if sha == he" "ad:", "if True:", 1),
    ("T48 the preflight goes on to run the mutants it only meant to count", "scripts/mutation_check.py",
     'nothing was run")\n            return 0\n', 'nothing was run")\n', 1),
    ("T49 a malformed proof (trailing junk) is accepted", "scripts/mutation_check.py",
     "PROOF_RE.full" "match(os.environ", "PROOF_RE.ma" "tch(os.environ", 1),
    ("T50 a proof for a GATE_HEAD_SHA that is not this checkout is accepted (a well-formed sha of another tree proves nothing)", "scripts/mutation_check.py",
     "elif proof and not head_in_" "checkout(head):", "elif False:", 1),
    ("T51 a proof shrinks a selection that already fits under the cap", "scripts/mutation_check.py",
     "over = bool(limit) and len(" "backend)", "over = True or len(backend)", 1),
    ("T52 a proof commit that mutates its own list after the literal (append, clear, ...) is trusted", "scripts/mutation_check.py",
     "elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in _LIST_" "NAMES:\n            return None",
     "elif False:\n            return None", 1),
    ("T53 a proof commit whose file cannot be decoded raises instead of being no proof", "scripts/mutation_check.py",
     "except Exception:                                  # noqa: B" "LE001", "except SyntaxError:                                # noqa: BLE001", 1),
    ("T54 the PR branch is pasted into the lookup URL (a name with & or # changes the query)", ".github/workflows/ci.yml",
     'ci.yml/runs" -f branch="$BRANCH" -f event=workflow_dispatch -f per_page=50', 'ci.yml/runs?branch=$BRANCH&event=workflow_dispatch&per_page=50"', 1),
    # D-NEXT tooling: the frontend twin of the clean-tree guard, and a deleted target reported instead of crashing the run
    ("T55 the frontend mutants run without first proving the UNMUTATED frontend copy passes vitest (a red copy makes every mutant look killed)", "scripts/mutation_check.py",
     "    if mutants:\n        require_clean_" "frontend_tree()\n", "", 1),
    ("T56 a frontend witness is attributed in a copy nobody proved green", "scripts/mutation_check.py",
     "    if frontend:\n        require_clean_" "frontend_tree()\n", "", 1),
    ("T57 a deleted or undecodable mutant target crashes the run (FileNotFoundError / UnicodeDecodeError from a worker thread) instead of being reported STALE by name",
     "scripts/mutation_check.py", "    except (OSError, UnicodeDecodeError) as e:   # deleted, renamed or undecodable" " target: STALE, named",
     "    except FileExistsError as e:   # deleted, renamed or undecodable target: STALE, named", 1),
    ("T58 a red frontend tree is found only after the whole backend phase (hours later) instead of before it", "scripts/mutation_check.py",
     "    if frontend:\n        require_clean_" "frontend_tree()          # fail early", "    if False:\n        require_clean_frontend_tree()          # fail early", 1),
    ("T59 the clean-tree guards are an unlocked check-then-set (--jobs N: every thread runs its own clean suite)", "scripts/mutation_check.py",
     "    with _CLEAN_" "LOCK:\n", "    with contextlib.nullcontext():\n", 1),
    ("T60 the frontend clean-tree guard is an unlocked check-then-set (--jobs N: every thread runs its own clean vitest)", "scripts/mutation_check.py",
     "    with _CLEAN_FRONTEND_" "LOCK:\n", "    with contextlib.nullcontext():\n", 1),
    ("T61 the suites the mutation check starts inherit GATE_MUTATION_* (its tests append fake verdicts to the real gate log)", "scripts/mutation_check.py",
     'if not k.startswith("GATE_MUTATION' '_")}', "if True}", 1),
    # robustness round (DECISIONS.md D-NEXT robustness): B11 B16 B17 B18 B19 of the review
    ("RB1 D8/D9 registry modes run with an EMPTY registry (only the v3 modes fall back)", "server/proposal_monitor.py",
     "    if not registry.entries:        # EVERY registry mode", "    if requested in V3_MODES and not registry.entries:        # EVERY registry mode", 1),
    ("RB2 the identity file treats a private-address channel the notifier refuses as usable (lint and hub stay silent)", "server/identity.py",
     '{"format": "json", **c} if isinstance(c, dict) else c, where=cw)', '{"format": "json", **c, "allow_private": True} if isinstance(c, dict) else c, where=cw)', 1),
    ("RB3 lint says a channel without its secret is sent unsigned (the notifier sends nothing)", "server/identity.py",
     'f"on this channel until it is (the notifier refuses to send without its signing secret)")', 'f"(notifications unsigned)")', 1),
    ("RB4 proxy: an approve with an unknown or deny reason still approves", "sentinel_proxy/backend.py",
     "        if approved and reason not in _APPROVE_REASONS:", "        if False:", 1),
    ("RB5 proxy: a non-string reason raises in the frame handler (the call waits for the safety net)", "sentinel_proxy/backend.py",
     "reason if isinstance(reason, str) and reason in _KNOWN_REASONS", "reason if reason in _KNOWN_REASONS", 1),
    ("RB6 hub: SENTINEL_GATE_TIMEOUT_S=nan/inf/<=0 is taken as is (calls held forever or denied at once)", "server/gate.py",
     "    if not math.isfinite(v) or v <= 0:\n        logger.warning(\"SENTINEL_GATE_TIMEOUT_S", "    if False:\n        logger.warning(\"SENTINEL_GATE_TIMEOUT_S", 1),
    ("RB7 proxy: a nan/inf/negative timeout from the environment is taken as is", "sentinel_proxy/config.py",
     "    if not math.isfinite(v) or (v <= 0 if at_least is None else v < at_least):", "    if False:", 1),
    ("RB8 proxy startup waits forever for a downstream that never answers initialize", "sentinel_proxy/proxy.py",
     "with anyio.move_on_after(bound) as scope:", "with anyio.move_on_after(None) as scope:", 1),
    ("RB9 a channel the notifier refuses fails the identity load again (a webhook typo locks every operator out)", "server/identity.py",
     '            refused[cname] = tuple(getattr(exc, "messages", None) or [f"{cw}: {exc}"])',
     '            errs.extend(getattr(exc, "messages", None) or [f"{cw}: {exc}"])', 1),
    ("RB10 lint reports no error for a refused channel", "server/identity.py",
     "                for tid, name, why in self.refused_channels()]", "                for tid, name, why in []]", 1),
    ("RB11 identity_cli lint exits 0 although a channel is refused", "server/identity_cli.py",
     "    if errors:\n        print(f\"FAILED: {len(errors)} error(s) in {path} (the file loads", "    if False:\n        print(f\"FAILED: {len(errors)} error(s) in {path} (the file loads", 1),
    ("RB12 the hub never warns about a refused channel at load", "server/inbox_hub.py",
     "        if store is not prev:                              # a new or changed file", "        if False:                              # a new or changed file", 1),
    ("RB13 hub: a nan/inf/<=0 gate_timeout passed to InboxHub is taken as is", "server/gate.py",
     "    if isinstance(value, bool) or not math.isfinite(v) or v <= 0:", "    if False:", 1),
    ("RB14 hub: hello_ack omits the session's gate timeout (the proxy denies 'timeout' while the operator can still approve)", "server/inbox_hub.py",
     ', "gate_timeout_s": self._timeout_for(session)}):', "}):", 1),
    ("RB15 proxy: the safety net ignores the hub's gate timeout for the session", "sentinel_proxy/backend.py",
     "        self._call_timeout = max(self._base_timeout, float(hub) + self._margin)", "        self._call_timeout = self._base_timeout", 1),
    ("RB16 proxy: any hub gate timeout is trusted (nan / huge / negative)", "sentinel_proxy/backend.py",
     "        if isinstance(hub, bool) or not isinstance(hub, (int, float)) or not math.isfinite(hub) or not 0 < hub <= MAX_HUB_GATE_TIMEOUT_S:",
     "        if not isinstance(hub, (int, float)):", 1),
    ("RB17 proxy: a gate margin under 1 s is accepted (the proxy's deadline races the hub's)", "sentinel_proxy/config.py",
     '_env_seconds("SENTINEL_PROXY_GATE_MARGIN_S", 30.0, at_least=1.0)', '_env_seconds("SENTINEL_PROXY_GATE_MARGIN_S", 30.0, at_least=0.0)', 1),
    ("RB18 proxy startup labels every TimeoutError as 'did not answer'", "sentinel_proxy/proxy.py",
     "            if scope.cancelled_caught:", "            if True:", 1),
    # the hub checks the per-call server label; one tenant's admin never writes another tenant's policy (DECISIONS.md hub-scope, review B7/B5)
    ("SC1 hub: an empty server label is trusted when the hello declared it", "server/inbox_hub.py",
     '        if not server:\n            return "that is empty"', '        if False:\n            return "that is empty"', 1),
    ("SC2 hub: a server label the proxy never declared at hello is trusted", "server/inbox_hub.py",
     '        if server not in session.servers:\n            return "that was not declared at hello"',
     '        if False:\n            return "that was not declared at hello"', 1),
    ("SC3 hub: a server label outside the agent's live allowlist is trusted", "server/inbox_hub.py",
     '            if pr.servers is not None and not any(fnmatch.fnmatchcase(server, g) for g in pr.servers):\n                return "outside',
     '            if False:\n                return "outside', 1),
    ("SC4 hub: the label verdict is computed but a refused call still goes on (policy, Inbox)", "server/inbox_hub.py",
     '        if why is not None:\n            logger.warning("inbox: session %s (agent %s) sent a call with server label',
     '        if False:\n            logger.warning("inbox: session %s (agent %s) sent a call with server label', 1),
    ("SC11 hub: a proxy_result for a call denied `invalid` (never run, never shown) is logged and broadcast", "server/inbox_hub.py",
     '                or call_id in session.no_result or status not in ("ok", "error"):', '                or status not in ("ok", "error"):', 1),
    ("SC5 hub: a policy file that another tenant also loads is not seen as shared", "server/inbox_hub.py",
     '            if other and _same_file(other, path):\n                return True', '            if False:\n                return True', 1),
    ("SC6 hub: policy files are compared as strings (a symlink or `..` spelling of one file is not shared)", "server/inbox_hub.py",
     '        return os.path.samefile(a, b)\n    except (OSError, ValueError):', '        return False\n    except (OSError, ValueError):', 1),
    ("SC7 hub: the Inbox is offered standing rules on a policy shared with another tenant", "server/inbox_hub.py",
     '            if path and not self._policy_shared(principal, path):', '            if path:', 1),
    ("SC8 hub: a standing rule is written into a policy shared with another tenant", "server/inbox_hub.py",
     '        if self._policy_shared(principal, path):\n            return "policy_shared"', '        if False:\n            return "policy_shared"', 1),
    ("SC9 identity lint: tenants falling back to one SENTINEL_POLICY are not reported", "server/identity.py",
     '        if len(fallback) > 1:', '        if False:', 1),
    ("SC10 identity lint: tenants naming one policy_file are not reported", "server/identity.py",
     '            if len(tids) > 1:', '            if False:', 1),
    # /ws (the built-in demo agent) in identity mode: a signed-in approver/admin operator (review B6, DECISIONS.md D36)
    ("W1 /ws skips the operator sign-in in identity mode (any client runs the demo agent)", "server/main.py",
     '    if inbox_hub.identity_mode:\n        if not await _identity_accept(websocket, "/ws"):', '    if False:\n        if not await _identity_accept(websocket, "/ws"):', 1),
    ("W2 /ws lets a viewer run the demo agent", "server/auth.py",
     'getattr(principal, "role", None) in DEMO_ROLES', 'True', 1),
    ("W3 ?token= reaches uvicorn's log lines again", "server/auth.py",
     'return _REDACTED if unquote_plus(key) == "token" else seg', 'return seg', 1),
    # an OPEN identity-mode /ws demo session follows the identity file like an Inbox socket (DECISIONS.md "ws-revocation", D34 + D36)
    ("WV1 the identity re-check skips open /ws demo-agent sockets (a revoked operator's demo agent keeps running)", "server/inbox_hub.py",
     "        for ui in list(self._uis) + list(self._demos):", "        for ui in list(self._uis):", 1),
    ("WV2 a revoked /ws demo session is closed but its agent keeps running", "server/inbox_hub.py",
     "        if d.task is not None:\n            d.task.cancel()", "        if d.task is not None:\n            pass", 1),
    ("WV3 a /ws demo session is not re-checked at registration (revoked after sign-in, it still runs)", "server/inbox_hub.py",
     "        refused = self._principal_problem(principal)          # NO await since the append: a reload cannot slip between\n        if refused is None:\n            return d",
     "        refused = None\n        if refused is None:\n            return d", 1),
    ("WV4 an unusable identity file never cuts off a lone /ws demo socket (no confirming re-read is scheduled for it)", "server/inbox_hub.py",
     "and not self._identity_stopped and (self._uis or self.sessions or self._demos):", "and not self._identity_stopped and (self._uis or self.sessions):", 1),
    ("WV5 /ws never registers its session with the hub in identity mode", "server/main.py",
     "        if principal is not None:\n            await serve_demo(", "        if False:\n            await serve_demo(", 1),
    ("WV6 a finished /ws demo session stays registered with the hub", "server/inbox_hub.py",
     "    finally:\n        hub.demo_disconnected(demo)", "    finally:\n        pass", 1),
    ("WV7 the revocation frame is sent while the stopped demo session may still write (its frames follow auth_error)", "server/inbox_hub.py",
     "                await asyncio.wait({t}, timeout=DEMO_STOP_TIMEOUT_S)", "                pass", 1),
    ("WV8 a stopped /ws demo session is not audited (no identity_revoked)", "server/inbox_hub.py",
     '            await self._append("identity_revoked", None, None,\n                               {"kind": "operator"',
     '            None and self._append("identity_revoked", None, None,\n                               {"kind": "operator"', 1),
    ("WV9 a shutdown that coincides with a revocation is swallowed by serve_demo (the endpoint waits for a cut-off instead)", "server/inbox_hub.py",
     "            if not demo.revoked or (me is not None and me.cancelling()):", "            if not demo.revoked:", 1),
    ("WV10 a revoked demo session that does not unwind keeps its socket open (no unwind timeout)", "server/inbox_hub.py",
     "                await asyncio.wait({t}, timeout=DEMO_STOP_TIMEOUT_S)", "                await asyncio.wait({t})", 1),
    ("WV11 the re-check awaits a demo cut-off (a slow unwind holds up other operators' sign-ins and decisions)", "server/inbox_hub.py",
     '            demo_victims = [v for v in victims if v[0] == "demo"]\n            victims = [v for v in victims if v[0] != "demo"]',
     "            demo_victims = []", 1),
    # an unusable registry fails closed; an unread destination is never absent; lookalikes; scrub before cutting; lint (DECISIONS.md D45)
    ('PR1 hub: a configured registry that cannot be used is replaced by the built-in defaults (allows stand)', "server/inbox_hub.py",
     '        registry = registry if registry is not None else policy_mod.REGISTRY_UNUSABLE\n',
     '', 1),
    ('PR2 policy: an allow stands while the configured registry is unusable', "server/policy.py",
     '        if registry is REGISTRY_UNUSABLE and verdict == "allow":',
     '        if False:', 1),
    ('PR3 /health is silent about an unusable registry', "server/health_view.py",
     '    if registry_usable is False:',
     '    if False:', 1),
    ('PR4 /health calls any configured registry usable', "server/main.py",
     '        return proposal_monitor.load_registry(path)[0] is not None',
     '        return True', 1),
    ('PR5 policy_cli uses the valid half of an invalid registry', "server/policy_cli.py",
     '"; ".join(errors)) if errors else (reg, None)',
     '"; ".join(errors)) if False else (reg, None)', 1),
    ('PR6 registry: a URL no reading can parse is absent again', "server/registry.py",
     '        if not got and _names_a_host(s, is_address):\n',
     '        if False:\n', 1),
    ('PR7 registry: a host that is no host name is absent again', "server/registry.py",
     '        elif h.strip():\n            self.add_unparsed(h)',
     '        elif False:\n            pass', 1),
    ('PR8 registry: list items past the bound are absent again', "server/registry.py",
     '                if any(_has_text(x) for x in value[MAX_ITEMS:]):',
     '                if False:', 1),
    ('PR9 registry: object entries past the bound are absent again', "server/registry.py",
     '                if any(_has_text(x) for x in value.values()):',
     '                if False:', 1),
    ('PR10 registry: arguments nested past the bound are absent again', "server/registry.py",
     '        if _has_text(value):\n            out.add_unparsed(',
     '        if False:\n            out.add_unparsed(', 1),
    ('PR11 registry: text past the bound is absent again', "server/registry.py",
     '    if len(s) > MAX_TEXT:',
     '    if False:', 1),
    ('PR12 registry: shell commands past the bound are absent again', "server/registry.py",
     '    if len(segs) >= MAX_SEGMENTS:',
     '    if False:', 1),
    ('PR13 registry: a shell command nested past the bound is absent again', "server/registry.py",
     '        out.add_unparsed(cmd)\n        return',
     '        return', 1),
    ('PR14 registry: SQL nested past the bound is absent again', "server/registry.py",
     '        out.add_unparsed(sql)\n        return',
     '        return', 1),
    ('PR15 registry: an unparsed token can be made internal by an any_glob entry', "server/registry.py",
     '    "any_glob": set(TOKEN_KINDS),',
     '    "any_glob": set(TOKEN_KINDS) | {UNPARSED},', 1),
    ('PR16 registry: a name that starts with 127. is loopback again', "server/registry.py",
     '(h.startswith("127.") and _IPV4.match(h))',
     'h.startswith("127.")', 1),
    ('PR17 registry: a backslash is part of the userinfo again (evil\\\\@team.com reads as team.com only)', "server/registry.py",
     '(?:[^/@?#\\s\\\\]*@)?"',
     '(?:[^/@?#\\s]*@)?"', 1),
    ('PR18 registry: the browser reading of a URL is dropped', "server/registry.py",
     '_loose_url(b, schemeless_ok, is_address)]',
     'None]', 1),
    ('PR19 registry: dot segments are not resolved (/team/../evil lies under /team)', "server/registry.py",
     '    got += [_no_dots(x) for x in got if',
     '    [_no_dots(x) for x in got if', 1),
    ('PR20 registry: a url_prefix does not end where its host ends', "server/registry.py",
     '    return "/" in v and ukey.startswith(v) and (',
     '    return ukey.startswith(v) and (', 1),
    ('PR21 registry: an internal url_prefix ends inside a path segment (/team covers /teamevil)', "server/registry.py",
     '(kind != "internal" or not v[-1].isalnum())',
     'True', 1),
    ('PR22 registry: an address is cut at the first non-ASCII label of its domain', "server/registry.py",
     '        elif re.match(r"[^\\W_]", tail) or re.search(rf"[{_DOTS}]\\w", tail):',
     '        elif re.match(r"[^\\W_]", tail):', 1),
    ("PR23 registry: only the first '@' of an address counts", "server/registry.py",
     '        elif "@" in tail:  ',
     '        elif False:  ', 1),
    ('PR24 registry: an address the ASCII pattern cannot see is absent again (address field)', "server/registry.py",
     '        elif strict_key or (local and',
     '        elif False or (local and', 1),
    ('PR25 registry: ... (free text)', "server/registry.py",
     '        elif strict_key or (local and re.search(r"[^.\\u3002\\uff0e\\uff61][.\\u3002\\uff0e\\uff61][^\\W\\d_]", dom)):',
     '        elif strict_key:', 1),
    ('PR26 registry: a numeric IPv4 form is not resolved (an entry for the address is dodged)', "server/registry.py",
     '        if all(n <= 255 for n in nums[:-1]) and',
     '        if False and', 1),
    ('PR27 registry: an IPv4-mapped IPv6 address is not read as its IPv4 address', "server/registry.py",
     '        return str(ip.ipv4_mapped or ip)',
     '        return str(ip)', 1),
    ('PR28 registry: a character IDNA 2003 and 2008 map differently is mapped (a lookalike of fass.de)', "server/registry.py",
     '        if re.search("[\\u00df\\u03c2\\u200c\\u200d]", h): ',
     '        if False: ', 1),
    ('PR29 registry: a URL in a path field is absent again', "server/registry.py",
     '    if _SCHEME_RE.match(s.strip()):       #',
     '    if False:       #', 1),
    ('PR30 registry: user@host:/path in a path field is absent again', "server/registry.py",
     '(m := re.match(r"[^/\\s:]+:", s.strip())) and',
     'False and (m := re.match(r"[^/\\s:]+:", s.strip())) and', 1),
    ('PR31 registry: a path with a NUL and a Windows share are absent again', "server/registry.py",
     '        if "\\x00" in s or s.startswith(',
     '        if False and s.startswith(', 1),
    ('PR32 registry: the server of file://server/share is dropped again', "server/registry.py",
     '            if m.group(1) and m.group(1).lower() != "localhost":',
     '            if False:', 1),
    ('PR33 registry: an encoded .. in a file URL is not decoded', "server/registry.py",
     '(_norm_path(m.group(2)), _norm_path(unquote(m.group(2))))',
     '(_norm_path(m.group(2)),)', 1),
    ("PR34 registry: a line break inside a URL's host hides the rest of the host", "server/registry.py",
     '        if cont and re.fullmatch(',
     '        if False and re.fullmatch(', 1),
    ('PR35 registry: only the first URL of a list in one string counts', "server/registry.py",
     '        cuts = [0, *(m.start()',
     '        cuts = [0, *(m.start() for m in ()), *(0', 1),
    ('PR36 registry: scp to a host the ASCII pattern refuses is absent again', "server/registry.py",
     '    if not out.add_path(w) and re.match(r"[^/]{2,}:", w):',
     '    if not out.add_path(w) and False:', 1),
    ('PR37 registry: ssh to a host the ASCII pattern refuses is absent again', "server/registry.py",
     '    elif _names_a_host(w, True):\n        _loose_remote',
     '    elif False:\n        _loose_remote', 1),
    ('PR38 registry: git push to a host the ASCII pattern refuses is absent again', "server/registry.py",
     '    if re.match(r"[^./][^/]*:", remote):',
     '    if False:', 1),
    ('PR39 registry: an over-long queue name is absent again', "server/registry.py",
     '    elif v:\n        out.add_unparsed(v)',
     '    elif False:\n        pass', 1),
    ('PR40 registry: an over-long assignee is absent again', "server/registry.py",
     '    if len(v) > 256:\n        out.add_unparsed(v)',
     '    if len(v) > 256:\n        pass', 1),
    ('PR41 registry: a table name that cannot be read is absent again', "server/registry.py",
     '    elif s.strip() and not (len(s) <= 1000 and',
     '    elif False and not (len(s) <= 1000 and', 1),
    ('PR42 registry: a repo that cannot be read is absent again', "server/registry.py",
     '        if s.startswith(("/", "~")):\n            out.add_path(s)\n        elif not s.startswith("."):',
     '        if False:\n            pass\n        elif False:', 1),
    ('PR43 registry: a channel that cannot be read is absent again', "server/registry.py",
     '        elif re.search(r"\\w", piece) and not out.add_url(',
     '        elif False and not out.add_url(', 1),
    ('PR44 proxy: a text is cut and collapsed before it is scrubbed', "sentinel_proxy/proxy.py",
     '    return scrub(summarize(scrub(text, values), limit), values)',
     '    return scrub(summarize(text, limit), values)', 1),
    ('PR45 proxy: a secret completed by joining lines is not scrubbed', "sentinel_proxy/proxy.py",
     '    return scrub(summarize(scrub(text, values), limit), values)',
     '    return summarize(scrub(text, values), limit)', 1),
    ('PR46 proxy: the lines of a multi-line secret are not scrubbed one by one', "sentinel_proxy/config.py",
     '    parts |= {x.strip() for v in parts',
     '    {x.strip() for v in parts', 1),
    ('PR47 proxy: every short line of a multi-line secret is scrubbed out of ordinary text', "sentinel_proxy/config.py",
     'MIN_SECRET_LINE = 4 ',
     'MIN_SECRET_LINE = 1 ', 1),
    ("PR48 proxy: a worker's MCP error is cut before it is scrubbed", "sentinel_proxy/proxy.py",
     'msg = _safe_summary(e.error.message, vals, 500)',
     'msg = scrub(summarize(e.error.message, 500), vals)', 1),
    ("PR49 the hub's floor forgets output_filename / output_folder / log_filepath", "server/policy.py",
     '                    or k.endswith(_PATH_NAME_END) and',
     '                    or False and', 1),
    ("PR50 the proxy's is_path_valued forgets output_filename / output_folder / log_filepath", "sentinel_proxy/confine.py",
     '                    or k.endswith(_PATH_NAME_END) and',
     '                    or False and', 1),
    ('PR51 lint: arg_keys on a deny / ask rule is not reported', "server/policy.py",
     '            if r.arg_keys is not None and r.verdict != "allow":',
     '            if False:', 1),
    ('PR52 lint: server:tool in a tool pattern is not reported', "server/policy.py",
     '            if colon:',
     '            if False:', 1),
    ('PR53 lint: a scalar operator on a list-valued path is not reported', "server/policy.py",
     '            if lists:',
     '            if False:', 1),
    ('PR54 proxy config: the last of two equal keys silently wins', "sentinel_proxy/config.py",
     ', object_pairs_hook=_no_duplicate_keys)',
     ')', 1),
    ('PR55 registry: a number or a version in a field is an address (server: 1, endpoint: 1.5)', "server/registry.py",
     '    return is_address or len(parts) == 1 or',
     '    return True or len(parts) == 1 or', 1),
    ('PR56 registry: a small number is an address of 0.x.x.x (--foo 7)', "server/registry.py",
     '    if ip.startswith("0."):',
     '    if False:', 1),
    ('PR57 registry: a number that is a curl argument is no address again', "server/registry.py",
     '    return is_address or len(parts) == 1 or',
     '    return len(parts) == 1 or', 1),
    ('PR58 registry: the value of curl --max-filesize is read as a host', "server/registry.py",
     '            "max-redirs", "max-filesize",',
     '            "max-redirs",', 1),
    ('PR59 registry: a placeholder, a version or a template counts as an unread host', "server/registry.py",
     '    return bool(m and re.search(r"\\w", m.group(1)) or',
     '    return bool(m or', 1),
    ('PR60 registry: host-like text in a URL or host field is absent again', "server/registry.py",
     'or _HOST_IN.search(t) or is_address',
     'or is_address', 1),
    ('PR61 registry: free text: an unreadable http:// is a destination whatever follows it', "server/registry.py",
     '_HOST_IN.search((u + more).split(":", 1)[-1]) else ""',
     'True else u', 1),
    ('PR62 registry: free text: a host behind a template (http://{x}.evil.example) is absent', "server/registry.py",
     '        u = u + more if _HOST_IN.search((u + more)',
     '        u = u if _HOST_IN.search((u)', 1),
    ('PR63 registry: free text: an IPv6 host ends at its first group (wrong port)', "server/registry.py",
     'r"(?:\\[[0-9a-fA-F:.]{2,45}\\][^\\s<>\\"\'`)\\]}]*|',
     'r"(?:', 1),
    ('PR64 registry: a recipient that cannot be read is absent (bob at evil.example)', "server/registry.py",
     '            out.add_unparsed(piece)                                # "bob at',
     '            pass                                # "bob at', 1),
    ('PR65 registry: a display name before <...> is read as a recipient', "server/registry.py",
     '        if start and s[start - 1] == "<": ',
     '        if False: ', 1),
    ('PR66 registry: a quoted display name is read as a recipient', "server/registry.py",
     'chars = list(re.sub(r\'"[^"]*"(?=\\s*<)\', lambda m: " " * len(m.group(0)), s))',
     'chars = list(s)', 1),
    ('PR67 registry: x@team.com\\xe9 is x@team.com', "server/registry.py",
     '        elif re.match(r"[^\\W_]", tail) or',
     '        elif', 1),
    ('PR68 registry: addresses: the rest of the text is read again from every address (quadratic)', "server/registry.py",
     '        if m.start() < done:  ',
     '        if False:  ', 1),
    ("PR69 registry: addresses: what lies between the first and the last '@' of a run is absent", "server/registry.py",
     '            if tail.count("@") > 1:',
     '            if False:', 1),
    ('PR70 registry: addresses: no bound on the unusual ones', "server/registry.py",
     '        if n_odd > MAX_ITEMS:',
     '        if False:', 1),
    ('PR71 registry: IDNA runs on a label of any length (quadratic)', "server/registry.py",
     '        if len(h) > 255 or max(',
     '        if False and max(', 1),
    ("PR72 registry: dot segments copy the path for every '..' (quadratic)", "server/registry.py",
     '            del out[-1:]\n',
     '            out = out[:-1]\n', 1),
    ('PR73 registry: host:port is searched from every character (quadratic)', "server/registry.py",
     '[^\\W\\d_][\\w\\-]{0,63}:\\d+(?',
     '[^\\W\\d_][\\w\\-]*:\\d+(?', 1),
    ("PR74 registry: a path field is searched from every '@' (quadratic)", "server/registry.py",
     '(m := re.match(r"[^/\\s:]+:", s.strip())) and "@" in m.group(0)[1:-2]',
     '(m := re.match(r"[^/\\s:]+@[^/\\s:]+:", s.strip()))', 1),
    ('PR75 registry: a table name of any length is parsed (quadratic)', "server/registry.py",
     '    if len(s) <= 1000 and re.fullmatch(r"""[\\w$"`\\[\\]\\s.]+""", s.strip()):',
     '    if re.fullmatch(r"""[\\w$"`\\[\\]\\s.]+""", s.strip()):', 1),
    ('PR76 registry: SQL: SELECT ... INTO forgets which keyword came before', "server/registry.py",
     '        if m.group("n") and after_select:',
     '        if m.group("n"):', 1),
    ('PR77 registry: SQL: a bracketed name has no bound (quadratic)', "server/registry.py",
     '\\[[^\\]]{1,300}\\]',
     '\\[[^\\]]+\\]', 1),
    ('PR78 registry: SQL: LOAD DATA ... INTO TABLE is not seen', "server/registry.py",
     '        yield m\n        pos = m.end()',
     '        pos = m.end()', 1),
    ("PR79 the hub's floor takes a count or a switch for a path (max_folders: 5 in sub_folders)", "server/policy.py",
     ' and not isinstance(value, (bool, int, float))\n',
     '\n', 1),
    ("PR80 the hub's floor takes mail_folder and include_filenames for paths", "server/policy.py",
     '(not _NOT_A_PATH.search(k) or isinstance',
     '(True or isinstance', 1),
    ("PR81 the hub's floor forgets filepath_list", "server/policy.py",
     '.removesuffix("_list")',
     '', 1),
    ("PR82 the proxy's is_path_valued takes a count for a path", "sentinel_proxy/confine.py",
     ' and not isinstance(value, (bool, int, float))\n',
     '\n', 1),
    ("PR83 the proxy's is_path_valued takes mail_folder for a path", "sentinel_proxy/confine.py",
     '(not _NOT_A_PATH.search(k) or isinstance',
     '(True or isinstance', 1),
    ("PR84 the proxy's is_path_valued forgets filepath_list", "sentinel_proxy/confine.py",
     '.removesuffix("_list")',
     '', 1),
    ('PR85 registry: a sentence written right behind an address is part of its domain (kana, hangul, CJK)', "server/registry.py",
     '        if _cut_prose("a.aa" + near, strict_key) == "a.aa" != "a.aa" + near:',
     '        if False:', 1),
    ('PR86 registry: x@team.com<CJK>.evil.example ends at team.com', "server/registry.py",
     'return h if re.search(another, rest) else m.group(1)',
     'return m.group(1)', 1),
    ('PR87 registry: an address field: x@team.com. + a CJK top-level domain ends at team.com', "server/registry.py",
     '(r"\\w" if strict else rf"(?![{_CJK}])\\w")',
     'rf"(?![{_CJK}])\\w"', 1),
    ('PR88 registry: a CJK word before and behind an address: the domain runs on', "server/registry.py",
     '        dom = _cut_prose(dom, strict_key)\n',
     '', 1),
    ('PR89 registry: a word before an address hides it from an entry for the address', "server/registry.py",
     '            if m := re.search(rf"[{_CJK}]',
     '            if m := False and re.search(rf"[{_CJK}]', 1),
    ("PR90 registry: free text: a sentence written right behind a URL's host is part of the host", "server/registry.py",
     '    if prose and a and not u.isascii() and',
     '    if False and not u.isascii() and', 1),
    ('PR91 registry: an IPv6 address without a scheme is no host', "server/registry.py",
     '(":" in ip or _hostlike(ip))',
     '_hostlike(ip)', 1),
    ('PR92 registry: the last group of a bare IPv6 address is read as a port', "server/registry.py",
     '    if hostport.count(":") > 1 and hostport[0]',
     '    if False and hostport[0]', 1),
    ('PR93 registry: a relative path is an unread host (docs/setup.md)', "server/registry.py",
     ' or not is_address and re.fullmatch(r"[\\w\\-]+(?:/',
     ' or False and re.fullmatch(r"[\\w\\-]+(?:/', 1),
    ('PR94 registry: a relative path with a query is an unread host (search?q=next.js)', "server/registry.py",
     '/?(?:[?#]\\S*)?", t)',
     '/?(?:#\\S*)?", t)', 1),
    ('PR95 registry: a repo that is an IP address is absent', "server/registry.py",
     '            if _IPV4.match(s):\n                out.add_host(s)\n            elif ":"',
     '            if ":"', 1),
    ('PR96 registry: a dashed table name is external although no entry names it', "server/registry.py",
     'if r.token.kind != TABLE_NAME or r.resolution.entry_id not in ("default", "unknown")]',
     ']', 1),
    ('PR97 registry: a dashed table name is cut at the dash', "server/registry.py",
     "|([A-Za-z_][\\w$\\-]*)', raw)",
     "|([A-Za-z_][\\w$]*)', raw)", 1),
    ('PR98 registry: `to` of a rename is read as a recipient (report_v2.md)', "server/registry.py",
     ' or addresses and not path and _DOTTED',
     ' or not path and _DOTTED', 1),
    ('PR99 registry: a path in `to` is read as a recipient', "server/registry.py",
     ' or addresses and not path and _DOTTED',
     ' or addresses and _DOTTED', 1),
    ('PR100 registry: a mail tool does not count as sending to addresses', "server/registry.py",
     'isinstance(tool, str) and _MAIL_TOOL.search(tool) or keys',
     'keys', 1),
    ("PR101 registry: an '@' beside it does not make `to` an address field", "server/registry.py",
     '    return any(isinstance(x, str) and "@" in x.translate(_AT_SIGNS) for x in vals)',
     '    return False', 1),
    ("PR111 registry: a sentence cut hides the host behind an '@' or a '%'", "server/registry.py",
     'another = r"[@%/\\\\]|', 'another = r"', 1),
    ("PR112 registry: an invisible character hides the name behind a dot", "server/registry.py",
     'if unicodedata.category(c) not in ("Cf", "Mn", "Me"))', 'if True)', 1),
    ("PR113 registry: closing punctuation behind an internal URL makes it external", "server/registry.py",
     'u = m.group(0).rstrip(".,;:!?" + _CLOSERS)', 'u = m.group(0).rstrip(".,;:!?")', 1),
    ("PR114 registry: a URL in `to` hides the address in it", "server/registry.py",
     'if not re.search(r"[\\s,;@]", s.strip()):', 'if not re.search(r"[\\s,;]", s.strip()):', 1),
    ("PR115 registry: a tab inside `http:` hides the URL", "server/registry.py",
     '    s = _join_scheme(s).strip()', '    s = s.strip()', 1),
    ("PR116 registry: http:/3405803783 and https:3405803783 are not read as a browser reads them", "server/registry.py",
     'if not p and (m := _WEB_SCHEME_START.match(b)):', 'if not p and (m := None):', 1),
    ("PR117 registry: a second URL without slashes is not split off a list", "server/registry.py",
     '|(?:https?|wss?|ftp):\\S)", s, re.I)', ')", s, re.I)', 1),
    ("PR118 registry: `to` sends only '://' to the URL reader", "server/registry.py",
     ' or _WEB_SCHEME.search(_join_scheme(s)):', ':', 1),
    ("PR119 registry: a control character at the end hides a URL without '//'", "server/registry.py",
     's = s.strip().strip(_C0)', 's = s.strip()', 1),
    ("PR102 registry: 'at' followed by any word is an address in words (5pm at latest)", "server/registry.py",
     '[{_DOTS}][^\\W\\d_]{{2}}", re.I)',
     '[{_DOTS}]\\w", re.I)', 1),
    ('PR103 registry: SQL: any number of INSERT OR x (quadratic)', "server/registry.py",
     'HIGH_PRIORITY\\s+){{0,4}}INTO',
     'HIGH_PRIORITY\\s+)*INTO', 1),
    ('PR104 registry: python -c: http://{}.evil.example is absent', "server/registry.py",
     'if u := _text_url(w, m, prose=False):',
     'if u := m.group(0).rstrip(".,;:!?"):', 1),
    ('PR105 registry: free text: http://team.com.<CJK> ends at team.com (another host)', "server/registry.py",
     'another = r"[@%/\\\\]|\\.\\w|',
     'another = r"[@%/\\\\]|', 1),
    ('PR106 registry: free text: compatibility letters behind a host are not read as letters', "server/registry.py",
     'unicodedata.normalize("NFKC", h[m.end(1):])',
     'h[m.end(1):]', 1),
    ('PR107 registry: free text: a port behind the text does not make it a host', "server/registry.py",
     '|\\.\\w|:\\d|',
     '|\\.\\w|', 1),
    ('PR108 registry: free text: a path behind the text does not make it a host', "server/registry.py",
     ' and a.end() == len(u) and',
     ' and', 1),
    ('PR109 registry: a URL in `to` is absent where the call sends no mail', "server/registry.py",
     'if "://" in s or re.match(r"\\s*[/\\\\]{2}", s) or _WEB_SCHEME.search(_join_scheme(s)):',
     'if False:', 1),
    ('PR110 registry: python -c: a URL is cut like a sentence', "server/registry.py",
     '_text_url(w, m, prose=False)',
     '_text_url(w, m)', 1),
    # second hub review (DECISIONS.md D44)
    ('HR1 a call the Inbox cannot show exactly is held and shown altered instead of denied', "server/inbox_hub.py",
     '        if not showable:\n', '        if False:\n', 1),
    ("HR2 a lone surrogate counts as displayable (the UTF-8 send then closes every UI)", "server/inbox_hub.py",
     '        json.dumps(v, ensure_ascii=False, allow_nan=False).encode("utf-8")\n        return True', '        json.dumps(v, ensure_ascii=False, allow_nan=False)\n        return True', 1),
    ("HR3 NaN / Infinity count as displayable (the browser drops the snapshot)", "server/inbox_hub.py",
     '        json.dumps(v, ensure_ascii=False, allow_nan=False).encode("utf-8")\n        return True', '        json.dumps(v, ensure_ascii=False).encode("utf-8")\n        return True', 1),
    ("HR4 a call id with a lone surrogate is accepted (its deny can never be sent)", "server/inbox_hub.py",
     ' or not _exact_json(call_id):      # no reply', ':      # no reply', 1),
    ("HR5 a hello may declare names with a lone surrogate", "server/inbox_hub.py",
     'all(_is_str(x, max_len) for x in v) and _exact_json(v)', 'all(_is_str(x, max_len) for x in v)', 1),
    ("HR6 a broadcast is not checked before the UIs", "server/inbox_hub.py",
     '        payload = _for_ui(payload)\n', '        pass\n', 1),
    ("HR7 a snapshot is not checked before its UI (one old log record closes every new Inbox)", "server/inbox_hub.py",
     'send_json(_for_ui(self.snapshot(recent, caps, principal)))', 'send_json(self.snapshot(recent, caps, principal))', 1),
    ('HR8 a call nested deeper than the browser can render is held', "server/inbox_hub.py",
     '            if depth > MAX_ARGS_DEPTH:', '            if False:', 1),
    ('HR9 event log: an oversize payload is replaced whole (server, tool, tenant and alerts are lost)', "server/eventlog.py",
     '(_stub_largest(cleaned, len(raw), max_bytes) if record else None) or _stub(raw)', '_stub(raw)', 1),
    ("HR10 event log: a payload of thousands of small fields is stored over the size bound", "server/eventlog.py",
     '            return out if len(canonical_json(out)) <= max_bytes else None\n    return None', '            return out if len(canonical_json(out)) <= max_bytes else None\n    return out', 1),
    ('HR11 event log: huge args use up the node budget of the fields after them (tenant, alerts)', "server/eventlog.py",
     '            if depth == 0 and b.per_field:', '            if False:', 1),
    ("HR12 policy-test claims a call whose arguments were not stored would have been allowed", "server/eventlog_cli.py",
     '        if args is None and d.verdict == "allow":', '        if False:', 1),
    ("HR13 replay feeds a digest stub to the monitor as if it were the arguments", "server/eventlog_cli.py",
     'and not EL.field_truncated(p, "args") \\\n', '\\\n', 1),
    ("HR14 event log: the writer lock is never taken (rotate, migrate or a second hub damage a live log)", "server/eventlog.py",
     '        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)', '        pass', 1),
    ("HR15 rotate does not take the writer lock", "server/eventlog_cli.py",
     '        lock = EL.lock_log(ns.db)', '        lock = None', 1),
    ("HR16 migrate does not take the writer lock", "server/eventlog.py",
     '            held = lock_log(p)', '            held = None', 1),
    ("HR17 event log: close() keeps the writer lock", "server/eventlog.py",
     '                    self._closed = True\n                    self._unlock()', '                    self._closed = True', 1),
    ("HR18 event log: a store that failed to open keeps the writer lock", "server/eventlog.py",
     '                if self._conn is None:\n                    self._unlock()', '                pass', 1),
    ("HR19 event log: the lock is per spelling of the path (a symlink to the log is a second log)", "server/eventlog.py",
     'os.path.realpath(path) + ".lock"', 'path + ".lock"', 1),
    ("HR20 event log: a lock file created by root locks the hub's own user out", "server/eventlog.py",
     'if os.geteuid() == 0 and os.path.exists(path):', 'if False:', 1),
    ("HR21 notifier: the circuit breaker is keyed by channel name (one tenant's dead webhook silences another's)", "server/notify.py",
     '        key = (event.get("tenant") if isinstance(event.get("tenant"), str) else None, channel)', '        key = (None, channel.name)', 1),
    ("HR22 notifier: two tenants with the same channel share a breaker", "server/notify.py",
     '        key = (event.get("tenant") if isinstance(event.get("tenant"), str) else None, channel)', '        key = (None, channel)', 1),
    ("HR23 notifier: a cancelled half-open probe is never released (the channel is dead until a restart)", "server/notify.py",
     '        finally:\n            self._release_probe(key) ', '        finally:\n            pass ', 1),
    ("HR24 notification channels are cached across identity reloads", "server/inbox_hub.py",
     '        if store is not self._channels_of:  ', '        if self._channels_of is None:  ', 1),
    ("HR25 an identity outage loses the notification channels", "server/inbox_hub.py",
     '        store = self.identity if self.identity is not None else self._last_identity\n        if store is not', '        store = self.identity\n        if store is not', 1),
    ("HR26 a snapshot sends the full gate timeout, not the time left", "server/inbox_hub.py",
     'round(p.timeout_s - (self._clock() - p.since), 1)', 'round(p.timeout_s, 1)', 1),
    ("HR27 a snapshot can send deadline_s 0 (the Inbox reads it as 300 s)", "server/inbox_hub.py",
     '        deadline_s = max(0.1, round(', '        deadline_s = max(0.0, round(', 1),
    ("HR28 a call id the log already knows gets no answer", "server/inbox_hub.py",
     '            session.no_result.add(call_id)         # a proxy_result for it would be filed under the earlier call\n            await self._reply(session, call_id, "deny", "duplicate")\n', '            session.no_result.add(call_id)         # a proxy_result for it would be filed under the earlier call\n', 1),
    ("HR29 a result for a refused duplicate is filed under the earlier call", "server/inbox_hub.py",
     '            session.no_result.add(call_id)         # a proxy_result for it would be filed under the earlier call\n', '            pass\n', 1),
    ("HR30 inbox_resolved of a policy / auto decided call does not name it", "server/inbox_hub.py",
     '            await self._reply(session, call_id, decision, reason, confine=confine)\n            await self._broadcast({"event": "inbox_resolved", "session_id": sid, "call_id": call_id, "server": server, "tool": tool,', '            await self._reply(session, call_id, decision, reason, confine=confine)\n            await self._broadcast({"event": "inbox_resolved", "session_id": sid, "call_id": call_id,', 1),
    ("FR9 /health claims a live agent on a server without a model", "server/main.py", '"demo_agent": {"live": bool(list_models())}', '"demo_agent": {"live": True}', 1),
    ("FR10 /health CORS ignores SENTINEL_ALLOWED_ORIGINS", "server/main.py", 'allow_origins=sorted(allowed_origins(os.environ) - {"*"}),', 'allow_origins=["http://localhost:5173"],', 1),
    ('HR31 an integer that is Infinity in the browser is held (shown as null)', "server/inbox_hub.py",
     '            except OverflowError:\n                return False, None', '            except OverflowError:\n                pass', 1),
    ('HR32 an integer the browser rounds comes without its exact text', "server/inbox_hub.py",
     '            rounded = True\n', '            rounded = False\n', 1),
    ('HR33 args_text is never sent', "server/inbox_hub.py",
     '        if p.args_text is not None:', '        if False:', 1),
    ('HR34 args_text of huge arguments is indented without a bound', "server/inbox_hub.py",
     '        if size > MAX_PRETTY_ARGS:', '        if False:', 1),
    ('HR35 repairing one odd string rewrites the arguments of every pending call in the snapshot', "server/inbox_hub.py",
     '"pending": [_displayable_call(p) for p in s["pending"]]', '"pending": [_displayable(p) for p in s["pending"]]', 1),
    ('HR36 repairing an odd string of a live card rewrites its arguments', "server/inbox_hub.py",
     '        return _displayable_call(payload)\n', '        return _displayable(payload)\n', 1),
    ('HR37 a boundary may name a server with a lone surrogate', "server/inbox_hub.py",
     ' or not _exact_json(name) or not isinstance(b, dict)', ' or not isinstance(b, dict)', 1),
    ('HR38 a preview gives every argument its own node budget (seconds on the event loop)', "server/eventlog.py",
     '_clean(payload, _Budget(MAX_NODES, record), 0)', '_clean(payload, _Budget(MAX_NODES, True), 0)', 1),
    ('HR39 a preview of oversize arguments reveals their small fields', "server/inbox_hub.py",
     'eventlog.sanitize_payload(args, record=False)', 'eventlog.sanitize_payload(args)', 1),
    ('HR40 a hub started while another has the log stays unusable until a restart', "server/inbox_hub.py",
     '        if await self._try_open_log(_open):', '        if await self._try_open_log(_open) and False:', 1),
    ('HR41 a hub stopped while it waits for the log can take it afterwards', "server/inbox_hub.py",
     '        self._log_stop.set()\n', '        pass\n', 1),
    ('HR42 a hard-linked event log is not warned about', "server/eventlog.py",
     '            if os.stat(p).st_nlink > 1:', '            if False:', 1),
]

# Frontend mutants: killed by `vitest run` (frontend/src/**/*.test.{ts,tsx}), not by pytest.
FRONTEND_MUTANTS = [
    ("FW1 the card does not show that a held call is a write", "frontend/src/components/Inbox.tsx",
     "      {call.write && (", "      {false && call.write && (", 1),
    ("FW2 the resolved row hides what an auto-allowed write wrote", "frontend/src/components/Inbox.tsx",
     "      {item.result?.writes && (", "      {false && item.result?.writes && (", 1),
    ("FW3 a reason outside the closed set is shown as the proxy's own text", "frontend/src/lib/inboxRoute.ts",
     '(WRITE_WHYS as readonly string[]).includes(v.why) ? (v.why as WriteWhy) : undefined', '(typeof v.why === "string" ? (v.why as WriteWhy) : undefined)', 1),
    ("F8 the card shows only one resolution of a link (the lexical one is dropped)", "frontend/src/components/Inbox.tsx",
     "${l.lexical ? ` (or ${l.lexical}, depending", "${false ? ` (or ${l.lexical}, depending", 1),
    ("F1 drawer shows the raw (multi-line) tool name", "frontend/src/components/NodeDetail.tsx", "singleLine(data.toolName)", "String(data.toolName)", 1),
    ("F2 drawer colours drift against the old 2.5", "frontend/src/components/NodeDetail.tsx", "driftPoint.mahalanobisDistance > pointThreshold(driftPoint.threshold)", "driftPoint.mahalanobisDistance > 2.5", 1),
    ("F7 the UI ignores the threshold carried by the event", "frontend/src/lib/drift.ts", "threshold > 0 ? threshold : DRIFT_THRESHOLD", "threshold > 0 ? DRIFT_THRESHOLD : DRIFT_THRESHOLD", 1),
    ("F3 sanitiser removes nothing", "frontend/src/lib/safeText.ts", '.replace(UNSAFE, "")', '.replace(UNSAFE, "$&")', 1),
    ("F5 the standing-rule frame is built without confirm=true semantics (unknown verdicts are offered)", "frontend/src/lib/inboxView.ts", "confirm: true as const", "confirm: false as unknown as true", 1),
    ("F6 the UI offers standing rules although the hub says it is not writable", "frontend/src/lib/inboxRoute.ts", "policy_writable: isRec(event.capabilities) && event.capabilities.policy_writable === true,", "policy_writable: true,", 1),
    ("FSC1 the policy_shared rule result is shown as an unknown failure", "frontend/src/lib/inboxRoute.ts",
     '  "policy_shared",\n]);', ']);', 1),
    ('FR1 a new call is put on top again (the card under the cursor moves)', 'frontend/src/lib/inboxRoute.ts',
     'pending: [...state.pending, c].slice(0, MAX_PENDING),', 'pending: [c, ...state.pending].slice(0, MAX_PENDING),', 1),
    ('FR2 a mouse click on a button that has not settled is accepted', 'frontend/src/lib/clickGuard.ts',
     '=> settled || clickDetail === 0;', '=> settled || clickDetail >= 0;', 1),
    ('FR3 a move of a deciding button is not noticed', 'frontend/src/lib/clickGuard.ts',
     'return { ...place, sizedAt, since: pureScroll ? prev.since : now };', 'return { ...place, sizedAt, since: prev.since };', 1),
    ("FR14 the card shows the number the browser rounded", "frontend/src/components/Inbox.tsx", "argsView(call.args, call.args_text)", "argsView(call.args)", 1),
    ("FR15 time while the page was frozen counts as standing still", "frontend/src/lib/clickGuard.ts", "time += Math.min(Math.max(0, now - last), MAX_STEP_MS);", "time += Math.max(0, now - last);", 1),
    ("FR13 Approve stays on for a number the browser cannot hold", "frontend/src/components/Inbox.tsx", "const unseen = hiddenChars > 0 || inexact !== null;", "const unseen = hiddenChars > 0;", 1),
    ("FR11 a button that just appeared counts as settled (a new call takes a cancelled one's click)", 'frontend/src/lib/clickGuard.ts',
     'if (prev === undefined) return { ...place, since: now, sizedAt: now };', 'if (prev === undefined) return { ...place, since: -Infinity, sizedAt: now };', 1),
    ("FR12 scroll clamping by the browser counts as the operator's own scrolling", 'frontend/src/lib/clickGuard.ts',
     'const pureScroll = now - sizedAt >= SETTLE_MS && ', 'const pureScroll = ', 1),
    ("FR4 auth_error keeps the refused operator's calls and history", 'frontend/src/lib/inboxRoute.ts',
     'return { ...state, sessions: {}, pending: [], resolved: [], ruleResult: null, forbidden: null, principal: null,', 'return { ...state, principal: null,', 1),
    ('FR5 an alert that came before its call no longer marks it', 'frontend/src/stores/sessionStore.ts',
     'isAlertTarget: state.alerts.some((a) => a.linked_node_id === e.node_id),', 'isAlertTarget: false,', 1),
    ('FR6 a revocation seen first by the Inbox closes the Session socket as a lost connection', 'frontend/src/lib/sessionSocket.ts',
     'if (change === "rejected" && auth.operator() !== null && ws && ws.readyState !== CLOSED) return;', '', 1),
    ('FR16 a revocation this socket heard first is forgotten while it closes', 'frontend/src/lib/sessionSocket.ts',
     'ws && ws.readyState !== CLOSED) return;', 'ws && ws.readyState === OPEN) return;', 1),
    ('FR7 a live run is offered by default on a server without a model', 'frontend/src/lib/runForm.ts',
     'if (live === false) return "replay";', '', 1),
    ('FR8 a standing ALLOW is offered while arguments are hidden', 'frontend/src/components/InboxPanels.tsx',
     'disabled={disabled || (v === "allow" && allowDisabled)}', 'disabled={disabled}', 1),
    ("OB1 the snippet carries the page's shared token", 'frontend/src/lib/connectAgent.ts',
     'inboxUrl.split("?")[0]', 'inboxUrl', 1),
    ('OB2 the tour points at lists a signed-out operator cannot see', 'frontend/src/lib/tour.ts',
     'signInNeeded ? null : { id: "connect"', 'false ? null : { id: "connect"', 1),
    ('RD3 the reason a finished run gives for its ending is not shown', 'frontend/src/lib/routeEvent.ts',
     'h.onNote(msg.message.trim());', '', 1),
    ('OB3 a browser that refuses storage breaks the page', 'frontend/src/lib/tour.ts',
     '  } catch {\n    return false;\n  }', '  } catch (e) {\n    throw e;\n  }', 1),
    ("F4 result panel is raw text again", "frontend/src/components/NodeDetail.tsx", "<AgentText text={data.result} />", "<pre className=\"detail-code\">{String(data.result)}</pre>", 1),
    ("FW4 the Session tab never sends the operator credential (identity mode refuses every run)", "frontend/src/lib/sessionAuth.ts",
     "return [JSON.stringify(authFrame(cred))];", "return [];", 1),
    ("FW5 the Session tab reconnects forever against a server that refused its sign-in", "frontend/src/lib/sessionAuth.ts",
     "} else if (code === 1008 && authOk === null && !sawSessionEvent && !sentCredential) {", "} else if (false) {", 1),
    ("FW6 the Session socket keeps a connection opened with an older (or no) credential after a sign-in (Run is refused, B6 browser race)",
     "frontend/src/lib/sessionAuth.ts", "credentialChanged: () => !legacyMode && creds.get() !== usedCredential,", "credentialChanged: () => false,", 1),
    ("FW7 the Session socket's own clear() of a rejected credential re-opens it: 'not accepted' is never shown, it reconnects with nothing",
     "frontend/src/lib/sessionSocket.ts", "if (disposed || !auth || inAuthMessage) return;", "if (disposed || !auth) return;", 1),
    ("FW8 a server 1008 racing a sign-in is read as a refusal: the Session socket stays down with a credential stored",
     "frontend/src/lib/sessionAuth.ts", "if (stored !== null && stored !== usedCredential) return null;", "if (false) return null;", 1),
    ("FWV1 a session stopped by a revocation reads as 'credential not accepted' (no word that it was revoked and stopped)",
     "frontend/src/lib/sessionAuth.ts", 'errorReason = authOk !== null ? "revoked" : reason;', "errorReason = reason;", 1),
    ("FWV2 a revoked session's pending decision stays clickable (the run is not ended in the store)",
     "frontend/src/lib/sessionSocket.ts", 'if (refused === "revoked") deps.onSessionRevoked?.();', "", 1),
    ("FWV3 the store keeps a revoked session's pending decision enabled",
     "frontend/src/stores/sessionStore.ts", "set((state) => ({ isRunning: false, connectionLost: state.connectionLost || state.pendingNodeId !== null })),",
     "set((state) => ({ isRunning: false, connectionLost: state.connectionLost })),", 1),
]


# A test that re-runs ~25% of the suite in a nested tree and sorts BEFORE the real unit tests: with -x it would be the witness of nearly every
# mutant and cost minutes each. It runs last (alone) instead, so it still counts as a killer when nothing else kills the mutant.
NESTED_SUITE_TEST = "tests/docker/test_image_context.py::test_the_fast_backend_tests_pass_in_a_tree_made_only_of_what_the_test_stage_copies"


def group_by_dir(files: list[str]) -> list[list[str]]:
    """Files grouped by directory, groups in order of first appearance: one pytest run per group (see run_suite_detail)."""
    groups: dict = {}
    for f in files:
        groups.setdefault(f.rsplit("/", 1)[0], []).append(f)
    return list(groups.values())


def candidate_tests(tree: Path, rel: str) -> list[str]:
    """Test files (repo-relative) most likely to kill a mutant of `rel`, best first: a name that contains the module's stem, then any test that
    mentions the stem as a word. They run first (-x), so the witness is the real unit test, not whatever sorts first in the whole suite (before
    this, tests/e2e and tests/docker ran first: minutes per mutant). Gate-script mutants have their own quick pass; the nested-suite test
    lives in tests/docker and is excluded. Only a hint for ORDER: the whole suite still runs afterwards."""
    if rel.startswith(GATE_SCRIPTS) or not (tree / "tests").is_dir():
        return []
    stem = Path(rel).stem
    word = re.compile(rf"\b{re.escape(stem)}\b")
    named, mentioned = [], []
    for f in sorted((tree / "tests").rglob("test_*.py")):
        r = f.relative_to(tree).as_posix()
        if r.startswith("tests/docker/"):
            continue
        if stem in f.name:
            named.append(r)
        elif word.search(f.read_text(errors="ignore")):
            mentioned.append(r)
    return named + mentioned


NO_TESTS_RC = 5       # pytest: "no tests were collected"


def fails(rc: int) -> bool:
    """A pytest exit code that means the tests FAILED (anything but passed / nothing collected)."""
    return rc not in (0, NO_TESTS_RC)


def suite_env(extra: dict | None = None) -> dict:
    """MUTATION_CHECK_RUN=1: the tests that read the COMMITTED killer map skip (a stale map must not make a surviving mutant read as killed).
    No GATE_MUTATION_* variable: the gate's verdict log, jobs, proof and cap are THIS run's, never the suites it starts (a test of this script
    that saw GATE_MUTATION_LOG appended its fake mutants to the real log)."""
    base = {k: v for k, v in os.environ.items() if not k.startswith("GATE_MUTATION_")}
    return {**base, "OMP_NUM_THREADS": "1", "MUTATION_CHECK_RUN": "1", **(extra or {})}


def shard_of(name: str, n: int) -> int:
    """0-based shard of a mutant: sha256 of its name mod n (stable across runs and machines, unlike hash())."""
    return int(hashlib.sha256(name.encode()).hexdigest(), 16) % n


def in_shard(name: str, i: int, n: int) -> bool:
    """`i` is 1-based (--shard i/n)."""
    return shard_of(name, n) == i - 1


PROOF_RE = re.compile(r"(\d+):([0-9a-f]{40})")
SHA_RE = re.compile(r"[0-9a-f]{40}")


def current_proof() -> tuple[str, str] | None:
    """(run id, commit sha) from env GATE_MUTATION_PROOF = "<run id>:<40 lowercase hex>", or None. Set by ci.yml's lookup step for a green full sharded
    run of the PR head or of one of its ANCESTORS; anything malformed is no proof."""
    mt = PROOF_RE.fullmatch(os.environ.get("GATE_MUTATION_PROOF", ""))
    return (mt.group(1), mt.group(2)) if mt else None


def _git_ok(root: Path, *args: str, text: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=text, **({"errors": "replace"} if text else {}))


def is_ancestor(a: str, b: str, root: Path = ROOT) -> bool:
    """git merge-base --is-ancestor a b. Unknown commits, a missing git, any error: False (no proof), never an exception."""
    try:
        return _git_ok(root, "merge-base", "--is-ancestor", a, b).returncode == 0
    except OSError:
        return False


def head_in_checkout(head: str, root: Path = ROOT) -> bool:
    """GATE_HEAD_SHA must be what is checked out: HEAD itself, or an ancestor of it (CI checks out the PR's merge commit, whose second parent is the PR
    head). A proof tied to any other 40-hex string, however well formed, proves nothing about this tree."""
    if not SHA_RE.fullmatch(head or ""):
        return False
    try:
        cur = _git_ok(root, "rev-parse", "HEAD")
    except OSError:
        return False
    return (cur.returncode == 0 and cur.stdout.strip() == head) or is_ancestor(head, "HEAD", root)


_LIST_NAMES = ("MUTANTS", "FRONTEND_MUTANTS")
_DYNAMIC_NAMES = {"globals", "locals", "vars", "exec", "eval", "setattr", "delattr", "compile"}


def _list_literals_only(tree) -> dict | None:
    """{name: literal} when the module binds MUTANTS and FRONTEND_MUTANTS exactly once, at the top level, to a literal, and NOTHING else can change them:
    no method call or attribute on either name (append, clear, ...), no item store or delete, no augmented or second assignment, no del, no rebinding by
    import, def, class, loop, with, except or argument, no globals()/exec/eval/setattr. Reading them (iteration, +, len, defaults) is fine."""
    import ast
    top = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id in _LIST_NAMES:
            if node.targets[0].id in top:
                return None
            top[node.targets[0].id] = node
    if set(top) != set(_LIST_NAMES):
        return None
    stores = {n: 0 for n in _LIST_NAMES}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            if node.id in _DYNAMIC_NAMES:
                return None
            if node.id in _LIST_NAMES and isinstance(node.ctx, (ast.Store, ast.Del)):
                stores[node.id] += 1
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in _LIST_NAMES:
            return None
        elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id in _LIST_NAMES and not isinstance(node.ctx, ast.Load):
            return None
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in _LIST_NAMES:
            return None
        elif isinstance(node, ast.alias) and (node.asname or node.name) in _LIST_NAMES:
            return None
        elif isinstance(node, ast.arg) and node.arg in _LIST_NAMES:
            return None
        elif isinstance(node, ast.ExceptHandler) and node.name in _LIST_NAMES:
            return None
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and node.target.id in _LIST_NAMES:
            return None
    if any(c != 1 for c in stores.values()):
        return None
    return {n: ast.literal_eval(top[n].value) for n in _LIST_NAMES}


def proof_known_hashes(sha: str, root: Path = ROOT) -> set[str] | None:
    """The definition hashes of the mutants the proof commit's own run checked: MUTANTS and FRONTEND_MUTANTS read from scripts/mutation_check.py AT that
    commit with ast.literal_eval (never executed), and only when nothing in that file can change them after the literal (`_list_literals_only`). None on
    ANY failure to read or parse (not UTF-8, syntax error, not literal, anything unexpected): then there is no usable proof."""
    import ast
    try:
        p = _git_ok(root, "show", f"{sha}:scripts/mutation_check.py", text=False)
        if p.returncode != 0:
            return None
        found = _list_literals_only(ast.parse(p.stdout.decode("utf-8")))
        if found is None:
            return None
        return {mutant_hash(tuple(m)) for m in found["MUTANTS"] + found["FRONTEND_MUTANTS"]}
    except Exception:                                  # noqa: BLE001  a proof that cannot be read in full is no proof, whatever the reason
        return None


def over_cap(selected: list, limit: int, changed: set[str], base: str, since_proof: str = "") -> int:
    """The selection is larger than the PR tier can run. FAIL CLOSED: RED, saying what triggered it and which command refreshes the proof. (The proof
    itself, an exact or ancestor full run, is applied BEFORE this, in `plan_pr`: what is left here is a selection that no proof reduced enough.)"""
    n = len(selected)
    shared = sorted(f for f in changed if _is_everything(f) or _vitest_shared(f))
    why = [f"{len({m[1] for m in selected} & changed)} changed mutant target(s)",
           f"{sum(1 for f in changed if _is_pytest_test(f) or _is_vitest_test(f))} changed test file(s)"]
    if shared:
        why.append(f"shared test support changed: {shared[:5]}")
    why = "; ".join(why)
    state = since_proof or ("no usable green full mutation run of this PR head or of an ancestor of it is known"
                            if not os.environ.get("GATE_MUTATION_PROOF") else "the given proof is not a green full run of this head or of a checkable ancestor of it")
    print(f"mutation check FAILED: too many mutants selected for the PR tier ({n} > {limit}): run the nightly mutation workflow ({why}); {state}.\n"
          f"  To clear or REFRESH the proof, run the full sharded check on the current PR branch and re-run this job when all its `mutation` jobs are green:\n"
          f"    gh workflow run gate --ref <this PR's branch> -f tier=full\n"
          f"  (or GitHub: Actions > gate > Run workflow > branch = this PR's branch, tier = full, mutation = on). The PR tier then takes the newest green run\n"
          f"  of this head or of an ancestor of it as the proof base and re-runs only what changed since (scripts/mutation_check.py `plan_pr`;\n"
          f"  docs/TESTING_REALITY.md). There is no other way through.")
    return 1


def plan_pr(base_ref: str, limit: int):
    """The PR tier's selection, shared by the real stage and --preflight. -> (rc, backend, frontend, changed, base); rc is not None when the answer is
    final (0: nothing to run / an exact proof; 1: over the cap, already printed). A PROOF (env GATE_MUTATION_PROOF and GATE_HEAD_SHA) of the PR head
    itself re-runs nothing; a proof of an ANCESTOR A of the head (git merge-base --is-ancestor, mutant list at A readable) moves the diff base to A
    and also selects every mutant that A's own run did not check (definition new or changed since A). Anything else about the proof: ignored, loudly."""
    proof, head = current_proof(), os.environ.get("GATE_HEAD_SHA", "")
    changed = changed_files(resolve_base(base_ref))
    km = load_killer_map()
    if km is None:
        print("mutation check: no usable killer map: any change under tests/ selects every mutant")
    backend, frontend = select_changed(MUTANTS, changed, km), select_changed(FRONTEND_MUTANTS, changed, km)
    base, known, note, since = base_ref, None, None, ""
    over = bool(limit) and len(backend) + len(frontend) > limit
    if os.environ.get("GATE_MUTATION_PROOF") and not proof:
        print("mutation check: GATE_MUTATION_PROOF is malformed (want <run id>:<40 hex sha>): the proof is ignored")
    elif proof and not SHA_RE.fullmatch(head):
        print("mutation check: a proof was given but GATE_HEAD_SHA (the PR head, 40 hex) is not: the proof is ignored")
    elif proof and not head_in_checkout(head):
        print(f"mutation check: GATE_HEAD_SHA {head[:12]} is not this checkout (not HEAD and not an ancestor of it): the proof is ignored")
    elif proof:
        run, sha = proof
        if sha == head:
            print(f"mutation check: PROOF: the full sharded mutation run {run} is green for this very commit ({head[:12]}), which checks every mutant: "
                  f"nothing is re-run here" + ("" if over else f" (not needed: the plain selection of {len(backend) + len(frontend)} is within the cap"
                                                f"{f' of {limit}' if limit else ''})"))
            return 0, [], [], set(), base
        if not over:
            print(f"mutation check: a proof of the ancestor {sha[:12]} (run {run}) is not needed: the plain selection of {len(backend) + len(frontend)} mutants is "
                  f"within the cap{f' of {limit}' if limit else ''}, and a proof never shrinks a selection that fits")
        elif not is_ancestor(sha, head):
            print(f"mutation check: the proof run {run} is for {sha[:12]}, which is not an ancestor of this PR head {head[:12]} (rewritten history, another branch): "
                  f"the proof is ignored")
        else:
            known = proof_known_hashes(sha)
            if known is None:
                print(f"mutation check: cannot read the mutant list at the proof commit {sha[:12]}: the proof is ignored")
            else:
                base, since = sha, f"even relative to the proof commit {sha[:12]} (full run {run}): the changes since the proof commit select too much"
                note = (run, sha, head)
                changed = changed_files(base)
                backend, frontend = select_changed(MUTANTS, changed, km), select_changed(FRONTEND_MUTANTS, changed, km)
    unproven = 0
    if known is not None:
        have = {m[0] for m in backend + frontend}
        for lst, sel in ((MUTANTS, backend), (FRONTEND_MUTANTS, frontend)):
            extra = [m for m in lst if m[0] not in have and mutant_hash(m) not in known]
            unproven += len(extra)
            sel[:] = [m for m in lst if m[0] in have or m in extra]
    n = len(backend) + len(frontend)
    if note:
        print(f"mutation check: PROOF BASE: the full sharded mutation run {note[0]} is green for {note[1][:12]}, an ancestor of this PR head {note[2][:12]}; "
              f"re-running the {n} mutants affected by the changes since it ({unproven} not in the proof)")
    if not backend and not frontend:
        print(f"mutation check: no mutant targets changed since {base} ({len(changed)} file(s) changed): nothing to run")
        return 0, backend, frontend, changed, base
    if limit and n > limit:
        return over_cap(backend + frontend, limit, changed, base, since), backend, frontend, changed, base
    return None, backend, frontend, changed, base


def parse_shard(text: str) -> tuple[int, int]:
    try:
        i, n = (int(x) for x in text.split("/"))
    except ValueError:
        raise SystemExit(f"mutation check: --shard wants i/N, got {text!r}")
    if not (n >= 1 and 1 <= i <= n):
        raise SystemExit(f"mutation check: --shard {text!r}: need 1 <= i <= N")
    return i, n


def witness_tests(tree: Path, m: tuple) -> list[str]:
    """The test files the killer map says catch mutant `m`, to be run FIRST. Only a hint for ORDER, like `candidate_tests`: a mutant they do not
    catch still meets the whole suite, so a wrong map costs time, never a verdict. No current entry (or no such file): no hint."""
    e = ((load_killer_map() or {}).get("mutants") or {}).get(m[0])
    if not _entry_ok(m, e) or e["runner"] != "pytest":
        return []
    return [k for k in e["killers"] if _is_pytest_test(k) and not k.startswith("tests/docker/") and (tree / k).is_file()]


def run_suite_detail(tree: Path, rel: str = "", env: dict | None = None, first: list[str] | None = None) -> tuple[int, str]:
    """The default suite, serial, stopping at the first failure; (returncode, its output). A mutant of a gate script (scripts/*, tests/*.py)
    first meets the top-level tests/test_*.py, the gate's own tests (seconds): its only killers sit at the END of the collection order, so the
    whole suite would otherwise run before them. A mutant that survives that quick pass still has to survive the whole suite. (Not
    pytest-xdist: with workers, -x does not stop early, each worker drains its queue.) `first`: files run before all of that (`witness_tests`)."""
    quick = [str(f.relative_to(tree)) for f in sorted((tree / "tests").glob("test_*.py"))] if rel.startswith(GATE_SCRIPTS) else []
    env, out = env or suite_env(), ""
    cand = candidate_tests(tree, rel)
    # one pytest run per directory of candidates: tests/e2e/conftest.py and tests/proxy/conftest.py are both imported as `conftest`, so a run holding
    # files of both fails to collect one of them, and that mutant would read as KILLED by an ImportError
    for paths in group_by_dir(first or []) + ([quick] if quick else []) + group_by_dir(cand) + [["--deselect", NESTED_SUITE_TEST], [NESTED_SUITE_TEST]]:
        p = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-rfE", "-p", "no:cacheprovider", *paths],
                           cwd=tree, capture_output=True, text=True, timeout=1800, env=env)
        out = p.stdout or ""
        if p.returncode not in (0, NO_TESTS_RC):         # exit 5 = a group whose tests are all deselected (tests/live, hostile...): not a kill
            return p.returncode, out
    return 0, out


def run_suite(tree: Path, rel: str = "") -> int:
    return run_suite_detail(tree, rel)[0]


def check_targets() -> int:
    """Fast check (no test is run): every mutant's target text occurs exactly the expected number of times in its file. A STALE mutant
    means a refactor moved the code it guards; this catches it in a second instead of at the end of a 45-minute gate."""
    stale = []
    for name, rel, old, new, count in MUTANTS + FRONTEND_MUTANTS:
        try:
            n = (ROOT / rel).read_text().count(old)
        except OSError as e:
            stale.append(f"{name}: cannot read {rel} ({e})")
            continue
        if n != count:
            stale.append(f"{name}: expected {count} occurrence(s) of the target in {rel}, found {n}")
    for s_ in stale:
        print("STALE   ", s_)
    print(f"mutation targets: {len(MUTANTS) + len(FRONTEND_MUTANTS) - len(stale)} current, {len(stale)} stale")
    return 1 if stale else 0


def _git(root: Path, *args: str) -> set[str]:
    p = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit(f"mutation check: git {' '.join(args)} failed: {p.stderr.strip()}")
    return {line for line in p.stdout.splitlines() if line}


def changed_files(ref: str, root: Path = ROOT) -> set[str]:
    """Files (repo-relative) changed on this branch since its merge base with `ref`, plus staged, unstaged and untracked ones.
    An unknown ref is an error (SystemExit), never an empty set: a typo must not turn into "nothing to check"."""
    # --no-renames: a rename must list the OLD path too (it is a deletion of a possible killer); git's default lists only the new name
    return (_git(root, "diff", "--name-only", "--no-renames", f"{ref}...HEAD") | _git(root, "diff", "--name-only", "--no-renames", "HEAD")
            | _git(root, "ls-files", "--others", "--exclude-standard"))


def resolve_base(ref: str, root: Path = ROOT) -> str:
    """`@origin` = origin's default branch (refs/remotes/origin/HEAD, else origin/main); any other ref is used as given. No such branch is an
    error (SystemExit), never "nothing changed": set GATE_BASE."""
    if ref != "@origin":
        return ref
    for args in (["symbolic-ref", "-q", "--short", "refs/remotes/origin/HEAD"], ["rev-parse", "-q", "--verify", "--abbrev-ref", "origin/main"]):
        p = subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.strip()
    raise SystemExit("mutation check: no origin/HEAD and no origin/main to diff against (git fetch origin, or set GATE_BASE to a ref)")


GATE_SCRIPTS = ("scripts/", "tests/")   # mutants of these are killed by the top-level tests/test_*.py (the gate's own tests)


def _is_gate_test(f: str) -> bool:
    return f.startswith("tests/test_") and f.endswith(".py") and "/" not in f[len("tests/"):]


KILLER_MAP = ROOT / "scripts" / "mutant_killers.json"
KILLER_MAP_SCHEMA = 1
ANY_TEST = "*"          # a killer entry meaning "no single test file is a reliable witness": any changed test file selects the mutant
_PYTEST_CONFIG = {"pytest.ini", "pyproject.toml", "setup.cfg", "tox.ini"}
_VITEST_CONFIG = re.compile(r"^frontend/(vite\.config\.[^/]+|eslint\.config\.[^/]+|vitest\.config\.[^/]+|package(-lock)?\.json|tsconfig[^/]*\.json|src/(.*/)?(setup|vitest\.setup)[^/]*)$")


def _is_pytest_test(f: str) -> bool:
    b = f.rsplit("/", 1)[-1]
    return f.startswith("tests/") and f.endswith(".py") and (b.startswith("test_") or b.endswith("_test.py"))


def _is_vitest_test(f: str) -> bool:
    return f.startswith("frontend/") and re.search(r"\.test\.tsx?$", f) is not None


_SOURCE_EXT = (".py", ".ts", ".tsx")
_REQUIREMENTS = re.compile(r"^requirements[\w.-]*\.txt$")


def _without_docstrings(src: str) -> str:
    """`src` with module, class and function docstrings and comments blanked: prose that names a file ("see docs/TESTING_REALITY.md") is not a read of it."""
    import ast
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return src
    lines = src.splitlines()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                for i in range(first.lineno - 1, (first.end_lineno or first.lineno)):
                    lines[i] = ""
    out = "\n".join(lines)
    import io, tokenize
    try:                                              # comments are prose too: "# see docs/TESTING_REALITY.md" is not a read
        for tok in reversed([t for t in tokenize.generate_tokens(io.StringIO(out).readline) if t.type == tokenize.COMMENT]):
            row = out.split("\n")
            row[tok.start[0] - 1] = row[tok.start[0] - 1][:tok.start[1]]
            out = "\n".join(row)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        pass
    return out


def _test_texts() -> dict[str, str]:
    """{repo-relative path: code without docstrings} of every tests/**/*.py (this file's own examples excluded: they name files on purpose)."""
    return {f.relative_to(ROOT).as_posix(): _without_docstrings(f.read_text(errors="ignore")) for f in sorted((ROOT / "tests").rglob("*.py"))
            if f.name != "test_mutation_check.py"}


def _readers(f: str, texts: dict[str, str]) -> set[str]:
    """Test files whose text names file `f` (its repo path, its base name, or its directory as a path prefix): the tests that may read it."""
    base, parent = f.rsplit("/", 1)[-1], f.rsplit("/", 1)[0] if "/" in f else ""
    tokens = [t for t in (f, base) if len(t) >= 3]
    # the directory counts only when a test names it as a path component or a glob (`/ "docs"`, `"docs"`, `docs/*`), not in a prose mention
    last = parent.rsplit("/", 1)[-1]
    dirpat = re.compile(rf"""["']{re.escape(last)}["']|{re.escape(parent)}/\*""") if len(last) >= 3 else None
    stem = base.rsplit(".", 1)[0]
    pat = re.compile(rf"\b{re.escape(stem)}\b") if f.startswith("tests/") and f.endswith(".py") and len(stem) >= 3 else None   # an import
    return {t for t, text in texts.items() if t != f and (any(k in text for k in tokens) or (dirpat and dirpat.search(text)) or (pat and pat.search(text)))}


IMPORT_DEPTH = 4


def import_closure(changed: set[str], texts: dict[str, str], depth: int = IMPORT_DEPTH) -> set[str]:
    """The changed test files plus the test files that import or name their module (transitively, `depth` levels): test modules import each
    other (`from test_inbox_hub import Rig`), so weakening a helper in one weakens every witness that imports it."""
    seen, frontier = set(changed), set(changed)
    for _ in range(depth):
        nxt = set()
        for f in frontier:
            stem = f.rsplit("/", 1)[-1].rsplit(".", 1)[0]
            if len(stem) < 3:
                continue
            pat = re.compile(rf"\b{re.escape(stem)}\b")
            nxt |= {t for t, text in texts.items() if t not in seen and pat.search(text)}
        seen |= nxt
        frontier = nxt
        if not nxt:
            break
    return seen


def _is_dependency(f: str) -> bool:
    """requirements*.txt: a dependency change cannot weaken a test the way an edit can, it can only change how the witnesses behave, so it
    selects a smoke subset (`_smoke_set`) rather than every pytest mutant."""
    return _REQUIREMENTS.match(f.rsplit("/", 1)[-1]) is not None


def _smoke_set(mutants: list, ents: dict) -> set[str]:
    """One mutant per distinct witness set (the first in list order), plus every `*` mutant: each witness file runs at least once."""
    seen, out = set(), set()
    for m in mutants:
        e = ents.get(m[0])
        if not _entry_ok(m, e) or e["runner"] != "pytest":
            continue
        key = tuple(sorted(e["killers"]))
        if ANY_TEST in key:
            out.add(m[0])
        elif key not in seen:
            seen.add(key)
            out.add(m[0])
    return out


def _is_everything(f: str) -> bool:
    """A change that can alter ANY pytest run: pytest config, requirements, a root conftest, and test support at the top of tests/ (conftest,
    no_skip_plugin, harness, fixtures, __init__)."""
    b = f.rsplit("/", 1)[-1]
    if f in _PYTEST_CONFIG or f == "conftest.py":
        return True
    return f.startswith("tests/") and f.count("/") == 1 and not _is_pytest_test(f)


def _pytest_scope(changed: set[str], texts: dict[str, str]) -> tuple[bool, set[str], set[str]]:
    """(everything, witness files, witness directories) a non-test change reaches. A support file under tests/<D>/ reaches every witness under
    tests/<D>/ plus the tests that name it; any other non-Python file reaches only the tests that name it (docs, CI, data, scripts, frontend
    sources the backend tests read). A non-target .py source selects nothing here (the documented blind spot, covered by the nightly run)."""
    everything, files, dirs = False, set(), set()
    for f in changed:
        if _is_pytest_test(f) or _is_vitest_test(f):
            continue
        if _is_everything(f):
            everything = True
        elif f.startswith("tests/"):
            dirs.add("tests/" + f.split("/")[1])
            files |= _readers(f, texts)
        elif not f.endswith(_SOURCE_EXT) or f.startswith("frontend/"):
            files |= _readers(f, texts)
    return everything, files, dirs


def _vitest_shared(f: str) -> bool:
    """Vitest config, and EVERY frontend/src file that is not a vitest test (a helper, a setup file, a library a test imports)."""
    return _VITEST_CONFIG.match(f) is not None or (f.startswith("frontend/src/") and not _is_vitest_test(f))


def mutant_hash(m: tuple) -> str:
    """Content hash of a mutant's whole definition: a changed (name, file, old, new, count) invalidates its map entry."""
    return hashlib.sha256(json.dumps(list(m), ensure_ascii=True).encode()).hexdigest()


def make_entry(m: tuple, killers: list[str], kind: str = "single", tier: str = "push", runner: str = "pytest") -> dict:
    return {"hash": mutant_hash(m), "kind": kind, "killers": sorted(killers), "runner": runner, "tier": tier}


def _mutants_hash(entries: dict) -> str:
    return hashlib.sha256("\n".join(f"{n}:{e['hash']}" for n, e in sorted(entries.items())).encode()).hexdigest()


def new_killer_map(entries: dict) -> dict:
    entries = dict(sorted(entries.items()))
    return {"schema": KILLER_MAP_SCHEMA, "mutants_hash": _mutants_hash(entries), "mutants": entries}


def write_killer_map(km: dict, path: Path | None = None) -> None:
    (path or KILLER_MAP).write_text(json.dumps(km, indent=1, sort_keys=True) + "\n")


def load_killer_map(path: Path | None = None) -> dict | None:
    """The committed map, or None when it is missing, unreadable or of another schema (callers then fall back to the safe rule)."""
    try:
        km = json.loads((path or KILLER_MAP).read_text())
    except (OSError, ValueError):
        return None
    return km if _map_usable(km) else None


def _map_usable(km) -> bool:
    return isinstance(km, dict) and km.get("schema") == KILLER_MAP_SCHEMA and isinstance(km.get("mutants"), dict)


def _entry_ok(m: tuple, e) -> bool:
    return (isinstance(e, dict) and e.get("hash") == mutant_hash(m) and e.get("runner") in ("pytest", "vitest")
            and isinstance(e.get("killers"), list) and bool(e["killers"]) and all(isinstance(k, str) for k in e["killers"]))


def killer_map_problems(mutants: list, km, root: Path = ROOT, check_files: bool = True) -> list[str]:
    """Why the map cannot be trusted for `mutants` (empty = current). Fast, no test run."""
    if km is None or not _map_usable(km):
        return [f"{KILLER_MAP.name} is missing, unreadable or has a different schema (expected {KILLER_MAP_SCHEMA})"]
    ents, probs = km["mutants"], []
    names = {m[0] for m in mutants}
    for m in mutants:
        e = ents.get(m[0])
        if e is None:
            probs.append(f"{m[0]}: no entry in the killer map (a new mutant)")
        elif not isinstance(e, dict) or e.get("hash") != mutant_hash(m):
            probs.append(f"{m[0]}: the mutant definition changed since its killer entry was built")
        elif not _entry_ok(m, e):
            probs.append(f"{m[0]}: its killer entry is malformed or names no killer")
        elif check_files:
            probs += [f"{m[0]}: killer file {k} no longer exists (renamed or deleted)" for k in e["killers"]
                      if k != ANY_TEST and not (root / k).exists()]
    probs += [f"{n}: entry for a mutant that no longer exists" for n in sorted(set(ents) - names)]
    if not probs and km.get("mutants_hash") != _mutants_hash(ents):
        probs.append("mutants_hash does not match the entries: the map is older than (or edited apart from) the mutant list")
    return probs


def select_changed(mutants: list, changed: set[str], killer_map=None) -> list:
    """The mutants to re-run for a change set. Every rule fails SAFE (more mutants, never fewer):
    * a mutant whose TARGET file changed;
    * a mutant with no usable map entry (missing, or its definition hash differs): its killer is unknown, so it runs whatever changed;
    * a changed, deleted or renamed test file that is in the mutant's killer set (the witness files in scripts/mutant_killers.json): the
      whole point, a weakened killer must re-run the mutants it was the proof for;
    * a mutant killed by "*" (killed only in combination, or attribution unclear): any changed test file of its runner;
    * a changed shared support file (pytest.ini, any conftest.py, tests/no_skip_plugin.py, anything under tests/ that is not a test_*.py:
      helpers, fixtures, data; vite/vitest/package config for the frontend): EVERY mutant of that runner;
    * a changed top-level gate test (tests/test_*.py): every gate-script mutant (the older rule, kept on top of the map).
    No usable map at all: the old rule, ANY change under tests/ or pytest.ini selects every mutant."""
    if not _map_usable(killer_map):
        tests = {f for f in changed if f.startswith("tests/") or f == "pytest.ini"}
        gate_tests = {f for f in tests if _is_gate_test(f)}
        if tests - gate_tests:
            return list(mutants)
        return [m for m in mutants if m[1] in changed or (gate_tests and m[1].startswith(GATE_SCRIPTS))]
    ents = killer_map["mutants"]
    pytest_tests = {f for f in changed if _is_pytest_test(f)}
    vitest_tests = {f for f in changed if _is_vitest_test(f)}
    vitest_shared = any(_vitest_shared(f) for f in changed)
    gate_tests = {f for f in changed if _is_gate_test(f)}
    smoke = _smoke_set(mutants, ents) if any(_is_dependency(f) for f in changed) else set()
    texts = _test_texts() if pytest_tests else {}
    closure = import_closure(pytest_tests, texts) if pytest_tests else set()
    everything, readers, dirs = _pytest_scope(changed, _test_texts() if any(not (_is_pytest_test(f) or _is_vitest_test(f)) and
                                                                         not _is_everything(f) for f in changed) else {})
    out = []
    for m in mutants:
        e = ents.get(m[0])
        if m[1] in changed or not _entry_ok(m, e):
            out.append(m)
            continue
        killers = set(e["killers"])
        if e["runner"] == "vitest":
            hit = vitest_shared or (ANY_TEST in killers and vitest_tests)
        else:
            hit = (everything or m[0] in smoke or (ANY_TEST in killers and (pytest_tests or readers or dirs))
                   or any(k in readers or any(k.startswith(d + "/") for d in dirs) for k in killers)
                   or (gate_tests and m[1].startswith(GATE_SCRIPTS)))
        if hit or killers & changed or killers & closure:
            out.append(m)
    return out


def failed_nodes(output: str | None) -> list[str]:
    """pytest node ids (or bare files, for a collection error) from the `-rfE` summary lines, in order."""
    nodes = []
    for line in (output or "").splitlines():
        mt = re.match(r"(?:FAILED|ERROR) (\S+?\.py(?:::.*?)?)(?: - .*)?$", line)
        if mt:
            nodes.append(mt.group(1))
    return nodes


def node_file(node: str) -> str:
    return node.split("::", 1)[0]


def failed_vitest_files(output: str | None) -> list[str]:
    return sorted({"frontend/" + mt.group(1) for mt in re.finditer(r"FAIL\s+(src/\S+?\.test\.tsx?)", output or "")})


_TIER_ORDER = ("push", "pr", "weekly")


def classify_kill(m: tuple, nodes: list[str], alone_fails, tier_of, runner: str = "pytest") -> dict:
    """A killed mutant's map entry. `nodes`: the failing tests (pytest node ids, or vitest files), `alone_fails(file)`: does that file fail
    on the mutant when run ALONE. The record is a WITNESS set: files that kill the mutant by themselves, so as long as none is touched the
    mutant is still killed (a kill another, unlisted test also makes is not needed as evidence). A failure that names no test file, or
    a file that passes alone (the kill needed other tests: order or pollution), is a COMBINATION: the entry is "*" and any changed test
    file selects the mutant."""
    files = sorted({node_file(n) for n in nodes})
    if not files:
        return make_entry(m, [ANY_TEST], "unknown", "unknown", runner)
    tiers = [tier_of(n) for n in nodes]
    tier = min(tiers, key=lambda t: _TIER_ORDER.index(t) if t in _TIER_ORDER else 99)
    if all(alone_fails(f) for f in files):
        return make_entry(m, files, "single", tier, runner)
    return make_entry(m, [ANY_TEST], "combination", tier, runner)


class StaleMutant(Exception):
    pass


@contextlib.contextmanager
def backend_tree():
    """A throwaway, UNMUTATED copy of the repo that the backend tests can run in."""
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "repo"
        shutil.copytree(ROOT, tree, ignore=IGNORE)
        yield tree


def _target_text(tree: Path, m: tuple) -> str:
    """The text of mutant `m`'s target file in `tree`. StaleMutant (reported, RED) when the file is gone or the target text does not occur
    `count` times: a deleted or renamed target is SELECTED by --changed-since (its file changed) and used to raise FileNotFoundError out of a
    worker thread instead of being reported with its name."""
    name, rel, old, _new, count = m
    try:
        text = (tree / rel).read_text()
    except (OSError, UnicodeDecodeError) as e:   # deleted, renamed or undecodable target: STALE, named
        raise StaleMutant(f"{name}: cannot read its target {rel} ({type(e).__name__}): deleted or renamed? (--check-targets says the same)") from None
    if text.count(old) != count:
        raise StaleMutant(f"{name}: expected {count} occurrence(s) of target in {rel}, found {text.count(old)}")
    return text


@contextlib.contextmanager
def mutated_backend_tree(m: tuple):
    """A throwaway copy of the repo with mutant `m` applied (StaleMutant if its target file or text is gone)."""
    name, rel, old, new, count = m
    with backend_tree() as tree:
        f = tree / rel
        text = _target_text(tree, m)
        if name.startswith("B15"):
            text = text.replace("except Exception:\n        # Details", "except Exception as exc:\n        # Details")
        f.write_text(text.replace(old, new))
        yield tree


_CLEAN: dict = {}                     # {"result": (rc, failing tests)} once proved; set only under _CLEAN_LOCK
_CLEAN_LOCK = threading.Lock()        # --jobs N runs mutants in threads: one clean run, every thread waits for it and reads the same result


def run_clean_suite(tree: Path, paths: list[str] | None = None) -> tuple[int, str]:
    """The whole default suite on the UNMUTATED copy (xdist: it is one run, not one per mutant); `paths` narrows it (tests)."""
    env = suite_env()
    p = subprocess.run([sys.executable, "-m", "pytest", "-q", "-rfE", "-p", "no:cacheprovider", "-n", "4", *(paths or [])], cwd=tree, capture_output=True,
                       text=True, timeout=3600, env=env)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


def require_clean_backend_tree() -> None:
    """Refuse (SystemExit) to run any backend mutant unless the UNMUTATED copy passes the suite: with a red clean copy every mutant looks
    KILLED, by a failure that has nothing to do with it. Runs once per process."""
    with _CLEAN_LOCK:
        if "result" not in _CLEAN:
            print("mutation check: running the suite on the UNMUTATED tree first (a red clean tree would make every mutant look killed) ...", flush=True)
            with backend_tree() as tree:
                rc, out = run_clean_suite(tree)
            _CLEAN["result"] = (rc, failed_nodes(out)[:10])
        rc, failed = _CLEAN["result"]
    if rc != 0:
        raise SystemExit("mutation check: the UNMUTATED backend tree is RED, so every mutant would read as killed and the check proves nothing. "
                         f"Fix the copy or the tests first. Failing: {failed}")


_CLEAN_FRONTEND: dict = {}            # {"result": (rc, failing vitest files, output tail)}; set only under _CLEAN_FRONTEND_LOCK
_CLEAN_FRONTEND_LOCK = threading.Lock()


@contextlib.contextmanager
def frontend_tree():
    """A throwaway, UNMUTATED copy of frontend/ (without node_modules, dist, e2e; node_modules is LINKED to the shared install, never copied)."""
    with tempfile.TemporaryDirectory() as tmp:
        tree = Path(tmp) / "repo"
        shutil.copytree(ROOT / "frontend", tree / "frontend", ignore=shutil.ignore_patterns("node_modules", "dist", "e2e", ".results"))
        (tree / "frontend" / "node_modules").symlink_to(ROOT / "frontend" / "node_modules", target_is_directory=True)
        yield tree


def run_clean_frontend(tree: Path) -> tuple[int, str]:
    """`vitest run` (the frontend's `npm test`) on the UNMUTATED copy: (exit code, output)."""
    try:
        p = subprocess.run(["npx", "vitest", "run"], cwd=tree / "frontend", capture_output=True, text=True, timeout=300, env=suite_env())
    except FileNotFoundError:
        raise SystemExit("mutation check: `npx` not found, so the frontend mutants cannot run (install Node.js, or deselect them)") from None
    out = (p.stdout or "") + (p.stderr or "")
    return p.returncode, out


def require_clean_frontend_tree() -> None:
    """The twin of require_clean_backend_tree for the vitest mutants: refuse (SystemExit) to report any frontend mutant unless the UNMUTATED
    copy passes vitest (a red copy makes every frontend mutant look KILLED). Runs once per process, threads included. Fail closed: one flaky
    vitest run here aborts the whole run (rerun it), it never lets a mutant through."""
    with _CLEAN_FRONTEND_LOCK:
        if "result" not in _CLEAN_FRONTEND:
            print("mutation check: running vitest on the UNMUTATED frontend copy first (a red clean tree would make every mutant look killed) ...", flush=True)
            with frontend_tree() as tree:
                rc, out = run_clean_frontend(tree)
            _CLEAN_FRONTEND["result"] = (rc, failed_vitest_files(out)[:10], "\n".join(out.rstrip().splitlines()[-15:]))
        rc, failed, tail = _CLEAN_FRONTEND["result"]
    if rc != 0:
        why = f"Failing: {failed}" if failed else f"vitest exited {rc} naming no test file; its last lines:\n{tail}"
        raise SystemExit("mutation check: the UNMUTATED frontend tree is RED (vitest), so every frontend mutant would read as killed and the check "
                         f"proves nothing. Fix the copy or the tests first. {why}")


@contextlib.contextmanager
def mutated_frontend_tree(m: tuple):
    """A throwaway frontend copy with mutant `m` applied. The unmutated copy is proved green ONCE per run by require_clean_frontend_tree (the
    callers run it first), not again here for every mutant."""
    name, rel, old, new, count = m
    with frontend_tree() as tree:
        text = _target_text(tree, m)
        (tree / rel).write_text(text.replace(old, new))
        yield tree


def _pytest_tiers() -> "callable":
    """node id -> push | pr | weekly, from the markers (scripts/gate_lib.sh GATE_PYTEST_*): best effort, informational."""
    def collect(marker: str) -> set[str]:
        p = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "-m", marker],
                           cwd=ROOT, capture_output=True, text=True, timeout=300)
        return {line.split("[", 1)[0] for line in p.stdout.splitlines() if "::" in line}
    slow, research = collect("slow"), collect("research")
    return lambda n: "weekly" if n.split("[", 1)[0] in research else "pr" if n.split("[", 1)[0] in slow else "push" if "::" in n else "unknown"


def _attribute_one(m: tuple, frontend: bool, tier_of) -> dict | None:
    """Run mutant `m` once; its entry, or None when it SURVIVED or is STALE (the caller reports it)."""
    env = suite_env()
    if frontend:
        require_clean_frontend_tree()
    if not frontend:
        require_clean_backend_tree()
    try:
        if frontend:
            with mutated_frontend_tree(m) as tree:
                p = subprocess.run(["npx", "vitest", "run"], cwd=tree / "frontend", capture_output=True, text=True, timeout=300, env=suite_env())
                if p.returncode == 0:
                    return None
                files = failed_vitest_files(p.stdout + p.stderr)

                def alone(f: str) -> bool:
                    q = subprocess.run(["npx", "vitest", "run", f[len("frontend/"):]], cwd=tree / "frontend", capture_output=True, text=True, timeout=300, env=suite_env())
                    return q.returncode != 0
                return classify_kill(m, files, alone, lambda n: "push", "vitest")
        with mutated_backend_tree(m) as tree:
            rc, out = run_suite_detail(tree, m[1], env)
            if rc == 0:
                return None

            def alone(f: str) -> bool:
                q = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider", f], cwd=tree, capture_output=True,
                                   text=True, timeout=600, env=env)
                return fails(q.returncode)
            return classify_kill(m, failed_nodes(out), alone, tier_of)
    except (StaleMutant, subprocess.TimeoutExpired) as e:
        print("STALE   ", e)
        return None


def attribute(mutants: list, jobs: int, on_done=None) -> dict:
    """name -> entry (None = survived / stale / timed out) for every mutant, `jobs` mutants at a time (each runs its own throwaway copy)."""
    frontend = {m[0] for m in mutants if m in FRONTEND_MUTANTS}
    tier_of = _pytest_tiers() if len(frontend) < len(mutants) else None
    res = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        futs = {ex.submit(_attribute_one, m, m[0] in frontend, tier_of): m for m in mutants}
        for fu in concurrent.futures.as_completed(futs):
            m = futs[fu]
            res[m[0]] = fu.result()
            e = res[m[0]]
            if on_done is not None:
                on_done(m[0], e)
            print(f"{(e['kind'] + ' ' + ','.join(e['killers'])) if e else 'NO WITNESS'}  <-  {m[0]}", flush=True)
    return res


def build_killer_map(rebuild_all: bool, jobs: int) -> int:
    """Attribute every mutant that has no CURRENT entry (all of them with rebuild_all) and write the map. A survivor or stale mutant writes
    nothing and fails: a mutant nobody kills is a hole in the suite, not an entry."""
    mutants = MUTANTS + FRONTEND_MUTANTS
    old = load_killer_map()
    require_clean_backend_tree()
    keep = {} if rebuild_all or old is None else {
        m[0]: old["mutants"][m[0]] for m in mutants
        if _entry_ok(m, old["mutants"].get(m[0])) and all(k == ANY_TEST or (ROOT / k).exists() for k in old["mutants"][m[0]]["killers"])}
    todo = [m for m in mutants if m[0] not in keep]
    print(f"killer map: {len(keep)} current entries kept, {len(todo)} to attribute ({jobs} at a time)")
    saved = dict(keep)
    if rebuild_all or todo:
        write_killer_map(new_killer_map(saved))        # drop whatever old map there was at once; each result is saved as it completes

    def on_done(name: str, entry) -> None:
        if entry is not None:
            saved[name] = entry
            write_killer_map(new_killer_map(saved))
    new = attribute(todo, jobs, on_done) if todo else {}
    bad = sorted(n for n, e in new.items() if e is None)
    good = {n: e for n, e in new.items() if e is not None}
    if todo:
        write_killer_map(new_killer_map({**keep, **good}))    # a partial map is safe: a mutant without an entry is always selected
    for n in bad:
        print("NO WITNESS", n)
    if bad:
        print(f"\nkiller map written WITHOUT {len(bad)} mutant(s) that survived, are stale or timed out: RED")
        return 1
    print(f"killer map written: {KILLER_MAP} ({len(keep) + len(good)} mutants)")
    return 0


def check_killer_map() -> int:
    probs = killer_map_problems(MUTANTS + FRONTEND_MUTANTS, load_killer_map(), ROOT)
    for p in probs:
        print("STALE   ", p)
    if probs:
        print(f"killer map: {len(probs)} problem(s); fix with: python scripts/mutation_check.py --build-killer-map (re-attributes only those)")
        return 1
    print(f"killer map: current ({len(MUTANTS) + len(FRONTEND_MUTANTS)} mutants)")
    return 0


_JOBS = 1       # mutants run in parallel by run_backend (--jobs); each runs its own serial suite in its own copy


def _run_one_backend(m: tuple):
    """(status, line) for one mutant: status killed | survived | stale. KILLED needs a named failing test or a timeout (a hung mutant is
    killed); a non-zero exit that names no test is inconclusive (stale, RED), never a silent kill."""
    try:
        with mutated_backend_tree(m) as tree:
            rc, out = run_suite_detail(tree, m[1], first=witness_tests(tree, m))
    except StaleMutant as e:
        return "stale", str(e)
    except subprocess.TimeoutExpired:
        return "killed", f"KILLED    {m[0]}   [timeout]"
    files = sorted({node_file(n) for n in failed_nodes(out)})
    if rc != 0 and not files:
        return "stale", f"{m[0]}: inconclusive: pytest exited {rc} without naming a failing test (not counted as a kill)"
    return ("killed" if rc != 0 else "survived"), f"{'KILLED  ' if rc != 0 else 'SURVIVED'}  {m[0]}" + (f"   [{', '.join(files)}]" if files else "")


_LOG: Path | None = None   # --log FILE (env GATE_MUTATION_LOG): one JSON line per finished mutant, so a restart resumes instead of starting over


def _logged() -> dict:
    out = {}
    if _LOG is not None and _LOG.exists():
        for line in _LOG.read_text().splitlines():
            try:
                d = json.loads(line)
                out[(d["name"], d["hash"])] = d
            except (ValueError, KeyError):
                continue
    return out


def run_backend(mutants: list, survivors: list, stale: list) -> None:
    # Before ANY verdict is reported, the unmutated copy must pass, even when every verdict comes from the log: a logged KILLED was
    # earned against the tests of an earlier run, and a red clean tree today would have made it meaningless (PR #9: a fully cached
    # local run skipped this and said GREEN; CI, with no log, was red).
    if mutants:
        require_clean_backend_tree()
    done = _logged()
    todo = []
    for m in mutants:
        d = done.get((m[0], mutant_hash(m)))
        if d is None:
            todo.append(m)
            continue
        print(f"{d['line']}   (from the log)", flush=True)
        if d["status"] == "survived":
            survivors.append(m[0])
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, _JOBS)) as ex:
        for m, (status, line) in zip(todo, ex.map(_run_one_backend, todo)) if _JOBS <= 1 else _as_completed(ex, todo):
            if status == "stale":
                stale.append(line)
                continue
            print(line, flush=True)
            if _LOG is not None:
                with _LOG.open("a") as fh:
                    fh.write(json.dumps({"name": m[0], "hash": mutant_hash(m), "status": status, "line": line}) + "\n")
            if status == "survived":
                survivors.append(m[0])


def _as_completed(ex, mutants):
    futs = {ex.submit(_run_one_backend, m): m for m in mutants}
    for fu in concurrent.futures.as_completed(futs):
        yield futs[fu], fu.result()


def run_frontend(mutants: list, survivors: list, stale: list) -> None:
    # as run_backend: no frontend verdict before the UNMUTATED copy is proved green (there is no frontend log; a red copy used to show up as
    # one STALE line per mutant, after a second vitest run for each)
    if mutants:
        require_clean_frontend_tree()
    for m in mutants:
        try:
            with mutated_frontend_tree(m) as tree:
                rc = subprocess.run(["npx", "vitest", "run"], cwd=tree / "frontend", capture_output=True, text=True, timeout=300, env=suite_env()).returncode
        except StaleMutant as e:
            stale.append(str(e))
            continue
        print(f"{'KILLED  ' if rc != 0 else 'SURVIVED'}  {m[0]}")
        if rc == 0:
            survivors.append(m[0])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="re-introduce known bugs; the suite must catch every one")
    ap.add_argument("--check-targets", action="store_true", help="only check that every mutant's target text is current")
    ap.add_argument("--changed-since", metavar="REF", help="only the mutants whose target file (or any test) changed since REF (plus the "
                    "working tree); @origin = origin's default branch")
    ap.add_argument("--check-killer-map", action="store_true", help="only check that scripts/mutant_killers.json matches the mutant list")
    ap.add_argument("--build-killer-map", action="store_true", help="attribute the mutants without a current killer-map entry and write the map")
    ap.add_argument("--rebuild-all", action="store_true", help="with --build-killer-map: attribute every mutant, not only the stale ones")
    ap.add_argument("--shard", metavar="i/N", help="run only the mutants whose name hashes into shard i of N (1-based; sha256 of the name): the "
                    "full check is split across CI jobs; every mutant is in exactly one shard")
    ap.add_argument("--preflight", action="store_true", help="with --changed-since: only compute the selection and apply the cap and the proof (seconds, "
                    "runs no mutant): the same RED as the real stage, at the START of the PR tier")
    ap.add_argument("--max-selected", type=int, default=None, help="with --changed-since: RED (not a silent timeout) when more than this many "
                    "mutants are selected (env GATE_MUTATION_MAX; 0 or unset = no limit)")
    ap.add_argument("--log", metavar="FILE", help="append each finished backend mutant's verdict to FILE and skip mutants already in it (resumable)")
    ap.add_argument("--jobs", type=int, default=None, help="mutants run in parallel, each a serial suite in its own copy (default 1 for a check, "
                    "min(4, cpus) for --build-killer-map; env GATE_MUTATION_JOBS)")
    a = ap.parse_args(argv)
    if a.check_targets:
        return check_targets()
    global _JOBS, _LOG
    _LOG = Path(a.log or os.environ.get("GATE_MUTATION_LOG") or "") if (a.log or os.environ.get("GATE_MUTATION_LOG")) else None
    jobs = a.jobs or int(os.environ.get("GATE_MUTATION_JOBS") or 0) or None
    _JOBS = jobs or 1
    if a.check_killer_map:
        return check_killer_map()
    if a.build_killer_map:
        return build_killer_map(a.rebuild_all, jobs or min(4, os.cpu_count() or 1))
    backend, frontend = MUTANTS, FRONTEND_MUTANTS
    if a.shard:
        si, sn = parse_shard(a.shard)
        backend, frontend = [m for m in backend if in_shard(m[0], si, sn)], [m for m in frontend if in_shard(m[0], si, sn)]
        print(f"mutation check: shard {si}/{sn}: {len(backend) + len(frontend)} of {len(MUTANTS) + len(FRONTEND_MUTANTS)} mutants")
    if a.preflight and not a.changed_since:
        raise SystemExit("mutation check: --preflight needs --changed-since REF")
    if a.changed_since:
        limit = a.max_selected if a.max_selected is not None else int(os.environ.get("GATE_MUTATION_MAX") or 0)
        rc, backend, frontend, changed, base = plan_pr(a.changed_since, limit)
        if rc is not None:
            return rc
        if a.shard:                            # the cap and the proof judge the WHOLE selection (above); this job then runs its part of it
            total = len(backend) + len(frontend)
            backend, frontend = [m for m in backend if in_shard(m[0], si, sn)], [m for m in frontend if in_shard(m[0], si, sn)]
            print(f"mutation check: shard {si}/{sn}: {len(backend) + len(frontend)} of the {total} selected mutants")
        tests = sorted(f for f in changed if f.startswith("tests/") or _is_vitest_test(f) or _is_everything(f) or _vitest_shared(f))
        print(f"mutation check: {len(backend) + len(frontend)} of {len(MUTANTS) + len(FRONTEND_MUTANTS)} mutants selected by the changes "
              f"since {base} (targets: {sorted({m[1] for m in backend + frontend} & changed)}; tests changed: {tests[:10]}"
              f"{' ...' if len(tests) > 10 else ''})")
        if a.preflight:
            print(f"mutation selection preflight: {len(backend) + len(frontend)} mutants would run of {len(MUTANTS) + len(FRONTEND_MUTANTS)}"
                  f"{f' (cap {limit})' if limit else ''}: within the cap, nothing was run")
            return 0
    survivors, stale = [], []
    if frontend:
        require_clean_frontend_tree()          # fail early: a red vitest copy stops the run BEFORE the backend phase, not hours after it
    run_backend(backend, survivors, stale)
    run_frontend(frontend, survivors, stale)
    for s in stale:
        print("STALE   ", s)
    if survivors or stale:
        print(f"\nmutation check FAILED: {len(survivors)} survivor(s), {len(stale)} stale")
        return 1
    print(f"\nmutation check OK: all {len(backend) + len(frontend)} re-introduced bugs were caught by the suite")
    return 0


if __name__ == "__main__":
    sys.exit(main())
