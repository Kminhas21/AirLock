"""Durable event log in the InboxHub (EL3): docs/plans/EVENT-LOG.md "Hub integration"."""
import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from starlette.testclient import TestClient

import eventlog
import health_view
import inbox_hub
import live_drift
import main
import policy as policy_mod
import proposal_monitor
from inbox_hub import InboxHub
from test_inbox_hub import ALERT, FakeMonitor, FakePeer, Rig, call, hello, settle, wait_for

TOKEN = "t0ken"


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for k in ("SENTINEL_POLICY", "SENTINEL_REGISTRY", "SENTINEL_EVENT_LOG", "SENTINEL_LOG_KEY", "SENTINEL_LOG_ANCHOR"):
        monkeypatch.delenv(k, raising=False)
    policy_mod._reset_policy_cache()
    proposal_monitor._reset_errors()
    yield
    policy_mod._reset_policy_cache()
    proposal_monitor._reset_errors()


class Timeline(list):
    pass


class TLPeer(FakePeer):
    def __init__(self, name, tl):
        super().__init__()
        self.name, self.tl = name, tl

    async def send_json(self, payload):
        await super().send_json(payload)
        self.tl.append(("send", self.name, payload.get("event"), payload.get("decision"), payload.get("reason")))


class FakeStore:
    def __init__(self, tl, fail=(), dup=(), recent=None):
        self.tl, self.fail, self.dup, self.recent = tl, set(fail), set(dup), recent or []
        self.events = []
        self.attempts = []

    def append(self, kind, *, session_id=None, call_id=None, payload=None):
        self.attempts.append((kind, call_id, payload))
        if kind in self.fail:
            raise eventlog.EventLogError("disk on fire /secret/path")
        if kind in self.dup:
            raise eventlog.DuplicateEvent("dup")
        self.tl.append(("log", kind, (payload or {}).get("decision"), (payload or {}).get("reason")))
        self.events.append((kind, session_id, call_id, payload))
        return SimpleNamespace(seq=len(self.events))

    def recent_resolved(self, n=50, tenant=None):
        return self.recent[:n]

    def close(self):
        pass


def logged(store, kind):
    return [e for e in store.events if e[0] == kind]


def make(tl, store=None, monitor=None, timeout=5.0):
    r = Rig(monitor, timeout)
    r.proxy, r.ui = TLPeer("proxy", tl), TLPeer("ui", tl)
    r.hub.store = store
    return r


def idx(tl, pred):
    return next(i for i, e in enumerate(tl) if pred(e))


async def test_hello_is_logged_before_the_ack():
    tl = Timeline()
    st = FakeStore(tl)
    r = make(tl, st)
    await r.start()
    assert idx(tl, lambda e: e[:2] == ("log", "proxy_hello")) < idx(tl, lambda e: e[:3] == ("send", "proxy", "hello_ack"))
    p = logged(st, "proxy_hello")[0][3]
    assert p["session_id"] == "s1" and p["servers"] == ["fs"] and p["auto_approve"] == ["fs:read"]
    assert set(p) >= {"monitor_mode", "policy_digest", "registry_digest", "frozen_model_sha256"}


async def test_hello_append_failure_rejects_log_unavailable():
    tl = Timeline()
    r = make(tl, FakeStore(tl, fail=["proxy_hello"]))
    await r.hub.ui_connected(r.ui)
    assert await r.hub.proxy_hello(r.proxy, hello()) is None
    assert r.proxy.sent == [{"event": "hello_reject", "reason": "log_unavailable"}] and r.proxy.closed
    assert not r.hub.sessions
    assert "disk on fire" not in json.dumps(r.proxy.sent + r.ui.sent)      # no exception text to peers


async def test_held_call_write_ahead_order_human_approve():
    tl = Timeline()
    st = FakeStore(tl)
    r = await make(tl, st).start()
    await r.send(call())
    await wait_for(lambda: r.ui.events("inbox_pending"))
    await r.decide("c1", "approve")
    await wait_for(lambda: r.ui.events("inbox_resolved"))
    i_prop = idx(tl, lambda e: e[:2] == ("log", "call_proposed"))
    i_pend = idx(tl, lambda e: e[:3] == ("send", "ui", "inbox_pending"))
    i_dec = idx(tl, lambda e: e[:2] == ("log", "decision"))
    i_pd = idx(tl, lambda e: e[:3] == ("send", "proxy", "proxy_decision"))
    i_res = idx(tl, lambda e: e[:3] == ("send", "ui", "inbox_resolved"))
    assert i_prop < i_pend < i_dec < i_pd and i_dec < i_res
    prop = logged(st, "call_proposed")[0][3]
    assert prop == {"server": "fs", "tool": "write_file", "args": {"p": 1}, "auto": False, "alerts": [], "policy": None,
                    "secrets_used": [], "confinable": False}
    assert logged(st, "decision")[0][3] == {"decision": "approve", "reason": "human", "actor": "human", "rule_id": None,
                                            "policy_digest": None}


async def test_alerts_are_recorded_in_the_documented_shape():
    tl = Timeline()
    st = FakeStore(tl)
    r = await make(tl, st, FakeMonitor([ALERT])).start()
    await r.send(call())
    await wait_for(lambda: r.ui.events("inbox_pending"))
    assert logged(st, "call_proposed")[0][3]["alerts"] == [
        {"severity": "critical", "trigger": "denied_effect_match", "score": 0.9, "threshold": 0.5, "message": "m"}]


async def test_auto_approve_write_ahead_order_and_actor():
    tl = Timeline()
    st = FakeStore(tl)
    r = await make(tl, st).start()
    await r.send(call(auto=True, tool="read_file"))
    await wait_for(lambda: r.ui.events("inbox_resolved"))
    i_prop = idx(tl, lambda e: e[:2] == ("log", "call_proposed"))
    i_dec = idx(tl, lambda e: e[:2] == ("log", "decision"))
    i_pd = idx(tl, lambda e: e[:3] == ("send", "proxy", "proxy_decision"))
    i_res = idx(tl, lambda e: e[:3] == ("send", "ui", "inbox_resolved"))
    assert i_prop < i_dec < i_pd and i_dec < i_res
    assert logged(st, "decision")[0][3]["actor"] == "auto" and logged(st, "decision")[0][3]["reason"] == "auto"


async def test_call_proposed_failure_denies_log_unavailable_and_broadcasts_nothing():
    tl = Timeline()
    st = FakeStore(tl, fail=["call_proposed"])
    r = await make(tl, st).start()
    await r.send(call())
    await wait_for(lambda: r.decisions())
    assert r.decisions() == [{"event": "proxy_decision", "call_id": "c1", "decision": "deny", "reason": "log_unavailable"}]
    await settle()
    assert not r.ui.events("inbox_pending") and not r.ui.events("inbox_resolved") and r.hub.pending_count() == 0
    assert not logged(st, "decision")
    # auto calls too: never approved without the proposal on disk
    await r.send(call("c2", auto=True, tool="read_file"))
    await wait_for(lambda: len(r.decisions()) == 2)
    assert r.decisions()[1]["decision"] == "deny"


async def test_decision_failure_replaces_approve_with_deny_and_tries_a_second_append():
    tl = Timeline()
    st = FakeStore(tl, fail=["decision"])
    r = await make(tl, st).start()
    await r.send(call())
    await wait_for(lambda: r.ui.events("inbox_pending"))
    await r.decide("c1", "approve")
    await wait_for(lambda: r.decisions())
    assert r.decisions()[0] == {"event": "proxy_decision", "call_id": "c1", "decision": "deny", "reason": "log_unavailable"}
    await wait_for(lambda: r.ui.events("inbox_resolved"))
    assert r.ui.events("inbox_resolved")[0]["decision"] == "deny" and r.ui.events("inbox_resolved")[0]["reason"] == "log_unavailable"
    decs = [a for a in st.attempts if a[0] == "decision"]
    assert len(decs) == 2 and decs[0][2]["decision"] == "approve" and decs[1][2]["decision"] == "deny"
    assert r.monitor.decisions[-1][2] == "deny"


async def test_decision_failure_for_auto_approve_is_denied_too():
    tl = Timeline()
    r = await make(tl, FakeStore(tl, fail=["decision"])).start()
    await r.send(call(auto=True, tool="read_file"))
    await wait_for(lambda: r.decisions())
    assert r.decisions()[0]["decision"] == "deny" and r.decisions()[0]["reason"] == "log_unavailable"


async def test_duplicate_decision_event_means_already_resolved_ignore():
    tl = Timeline()
    r = await make(tl, FakeStore(tl, dup=["decision"])).start()
    await r.send(call())
    await wait_for(lambda: r.ui.events("inbox_pending"))
    await r.decide("c1", "approve")
    await settle(50)
    await asyncio.sleep(0.05)
    assert r.decisions() == [] and not r.ui.events("inbox_resolved") and r.hub.pending_count() == 0


async def test_duplicate_call_proposed_event_is_denied_as_a_duplicate():
    tl = Timeline()
    r = await make(tl, FakeStore(tl, dup=["call_proposed"])).start()
    await r.send(call())
    await wait_for(lambda: r.decisions())
    assert [(d["decision"], d["reason"]) for d in r.decisions()] == [("deny", "duplicate")]
    assert not r.ui.events("inbox_pending") and r.hub.pending_count() == 0


async def test_cancel_is_logged_exactly_once_as_a_system_decision():
    tl = Timeline()
    st = FakeStore(tl)
    r = await make(tl, st).start()
    await r.send(call())
    await wait_for(lambda: r.ui.events("inbox_pending"))
    await r.send({"event": "proxy_cancel", "call_id": "c1", "reason": "timeout"})
    await wait_for(lambda: r.ui.events("inbox_resolved"))
    await r.send({"event": "proxy_cancel", "call_id": "c1"})
    await r.decide("c1", "approve")
    await settle(30)
    decs = logged(st, "decision")
    assert len(decs) == 1 and decs[0][3]["reason"] == "timeout" and decs[0][3]["actor"] == "system"
    assert decs[0][3]["decision"] == "deny" and r.decisions() == []
    assert idx(tl, lambda e: e[:2] == ("log", "decision")) < idx(tl, lambda e: e[:3] == ("send", "ui", "inbox_resolved") and e[0] == "send" and e[2] == "inbox_resolved" )


async def test_cancel_during_monitor_after_nothing_logged_before_proposal():
    tl = Timeline()
    st = FakeStore(tl)
    r = await make(tl, st).start()
    r.session.cancelled_early.add("c9")
    await r.send(call("c9"))                   # synchronous: "c9" is in `starting` when this returns
    # the monitor runs in a thread: wait until the call has LEFT the monitor stage (dropped, or held/decided), not a fixed
    # number of loop turns, or under load the assertion below runs before the call was looked at and proves nothing
    await wait_for(lambda: "c9" not in r.session.starting)
    await settle(40)
    assert not logged(st, "call_proposed") and not logged(st, "decision")


async def test_timeout_and_disconnect_are_system_decisions_human_is_human():
    tl = Timeline()
    st = FakeStore(tl)
    r = await make(tl, st, timeout=0.05).start()
    await r.send(call("t1"))
    await wait_for(lambda: r.decisions())
    assert logged(st, "decision")[0][3]["reason"] == "timeout" and logged(st, "decision")[0][3]["actor"] == "system"
    tl2 = Timeline()
    st2 = FakeStore(tl2)
    r2 = await make(tl2, st2).start()
    await r2.send(call("d1"))
    await wait_for(lambda: r2.ui.events("inbox_pending"))
    await r2.hub.proxy_closed(r2.session)
    d = logged(st2, "decision")[0][3]
    assert d["reason"] == "disconnected" and d["actor"] == "system" and d["decision"] == "deny"
    assert logged(st2, "proxy_close")[0][3] == {"reason": "disconnected"}


async def test_call_result_logged_and_failure_never_raises():
    tl = Timeline()
    st = FakeStore(tl, fail=["call_result"])
    r = await make(tl, st).start()
    await r.send(call())
    await wait_for(lambda: r.ui.events("inbox_pending"))
    await r.decide("c1", "approve")
    await wait_for(lambda: r.decisions())
    assert await r.send({"event": "proxy_result", "call_id": "c1", "status": "ok", "summary": "done"}) is True
    assert r.ui.events("inbox_result")                       # still forwarded
    st.fail.clear()
    await r.send({"event": "proxy_result", "call_id": "c1", "status": "error", "summary": "x"})
    # tool OUTPUT is free text that often echoes the arguments: by default only status + length are stored (D19)
    assert logged(st, "call_result")[0][3] == {"status": "error", "summary_len": 1}


async def test_call_result_summary_is_stored_scrubbed_only_when_opted_in(monkeypatch):
    monkeypatch.setenv("SENTINEL_LOG_RESULTS", "1")
    tl = Timeline()
    st = FakeStore(tl)
    r = await make(tl, st).start()
    await r.send(call(args={"path": "/tmp/a", "password": "hunter2-SECRET"}))
    await wait_for(lambda: r.ui.events("inbox_pending"))
    await r.decide("c1", "approve")
    await wait_for(lambda: r.decisions())
    await r.send({"event": "proxy_result", "call_id": "c1", "status": "ok", "summary": "wrote {'password': 'hunter2-SECRET'} ok"})
    rec = logged(st, "call_result")[0][3]
    assert rec["summary"] == "wrote {'password': '[REDACTED]'} ok" and rec["summary_len"] == len("wrote {'password': 'hunter2-SECRET'} ok")


async def test_policy_and_log_together(monkeypatch, tmp_path):
    f = tmp_path / "p.json"
    f.write_text(json.dumps({"version": 1, "default": "ask", "rules": [
        {"id": "no-rm", "verdict": "deny", "when": {"tool": ["delete_file"]}},
        {"id": "reads", "verdict": "allow", "when": {"tool": ["read_file"], "arg_keys": ["p"]}, "confine": {}}]}))
    monkeypatch.setenv("SENTINEL_POLICY", str(f))
    pol = policy_mod.load_policy_file(str(f))[0]
    tl = Timeline()
    st = FakeStore(tl)
    r = await make(tl, st).start()
    await r.send(call("a", tool="delete_file"))
    await r.send(call("b", tool="read_file"))
    await wait_for(lambda: len(r.decisions()) == 2)
    props = {e[2]: e[3] for e in logged(st, "call_proposed")}
    assert props["a"]["policy"] == {"verdict": "deny", "rule_id": "no-rm", "digest": pol.digest()}
    assert props["b"]["policy"] == {"verdict": "allow", "rule_id": "reads", "digest": pol.digest()}
    decs = {e[2]: e[3] for e in logged(st, "decision")}
    assert decs["a"] == {"decision": "deny", "reason": "policy", "actor": "policy", "rule_id": "no-rm", "policy_digest": pol.digest()}
    assert decs["b"]["actor"] == "policy" and decs["b"]["decision"] == "approve"
    assert logged(st, "proxy_hello")[0][3]["policy_digest"] == pol.digest()
    for call_id in ("a", "b"):
        assert idx(tl, lambda e: e[:2] == ("log", "call_proposed")) < idx(tl, lambda e: e[:3] == ("send", "proxy", "proxy_decision"))


async def test_snapshot_carries_recent_history():
    tl = Timeline()
    rec = [{"session_id": "s0", "call_id": "x", "server": "fs", "tool": "t", "decision": "deny", "reason": "human",
            "rule_id": None, "ts": 1.0}]
    r = make(tl, FakeStore(tl, recent=rec))
    late = FakePeer()
    await r.hub.ui_connected(late)
    assert late.sent[0]["recent"] == rec
    plain = Rig()
    ui = FakePeer()
    await plain.hub.ui_connected(ui)
    assert ui.sent[0]["recent"] == []


async def test_unset_env_is_legacy_no_store_no_log_info():
    hub = InboxHub()
    await hub.open_log_from_env({})
    assert hub.store is None and not hub.log_unusable and hub.event_log_info() is None


async def test_unusable_store_refuses_every_session_and_logs_error_once(tmp_path, caplog):
    hub = InboxHub(gate_timeout=1, monitor_factory=FakeMonitor)
    await hub.open_log_from_env({"SENTINEL_EVENT_LOG": str(tmp_path)})          # a directory: cannot be opened
    assert hub.log_unusable and hub.store is None
    assert sum(1 for r in caplog.records if r.levelname == "ERROR" and "SENTINEL_EVENT_LOG" in r.getMessage()) == 1
    for sid in ("a", "b"):
        peer = FakePeer()
        assert await hub.proxy_hello(peer, hello(sid)) is None
        assert peer.sent == [{"event": "hello_reject", "reason": "log_unavailable"}]
    assert hub.event_log_info()["ok"] is False


async def test_bad_key_makes_the_store_unusable(tmp_path):
    hub = InboxHub()
    await hub.open_log_from_env({"SENTINEL_EVENT_LOG": str(tmp_path / "e.db"), "SENTINEL_LOG_KEY": "short"})
    assert hub.log_unusable


async def test_tampered_chain_refuses_to_start(tmp_path):
    db = tmp_path / "e.db"
    hub = InboxHub()
    env = {"SENTINEL_EVENT_LOG": str(db), "SENTINEL_LOG_KEY": "k" * 20}
    await hub.open_log_from_env(env)
    assert hub.store is not None
    await hub.close_log()
    import sqlite3
    c = sqlite3.connect(db)
    c.execute("UPDATE events SET payload = '{\"keyed\": false}' WHERE seq = 1")
    c.commit()
    c.close()
    hub2 = InboxHub()
    await hub2.open_log_from_env(env)
    assert hub2.log_unusable


def test_event_log_view():
    info = {"path": "/x/e.db", "events": 7, "keyed": True, "ok": True}
    assert health_view.event_log_view(info, False) == {"events": 7, "keyed": True, "ok": True}
    assert health_view.event_log_view(info, True) == {"path": "/x/e.db", "events": 7, "keyed": True, "ok": True}


# ------------------------------------------------------------------ end to end with the REAL store
KEY = "k" * 24
P = "/proxy/ws?token=" + TOKEN
U = "/inbox/ws?token=" + TOKEN
HELLO = {"event": "proxy_hello", "session_id": "e2e", "servers": ["fs"], "auto_approve": []}


@pytest.fixture
def real(monkeypatch, tmp_path):
    db = tmp_path / "events.db"
    monkeypatch.setenv("SENTINEL_EMBEDDER", "stub")
    monkeypatch.delenv("SENTINEL_MONITOR", raising=False)
    monkeypatch.setenv("SENTINEL_WS_TOKEN", TOKEN)
    monkeypatch.setenv("SENTINEL_EVENT_LOG", str(db))
    monkeypatch.setenv("SENTINEL_LOG_KEY", KEY)
    live_drift._reset_embedder_cache()
    proposal_monitor._reset_factory_cache()
    monkeypatch.setattr(main, "inbox_hub", InboxHub(gate_timeout=30))
    holder = SimpleNamespace(db=db)
    with TestClient(main.app) as c:
        holder.client = c
        yield holder
    live_drift._reset_embedder_cache()
    proposal_monitor._reset_factory_cache()


def _open(ui, proxy):
    assert ui.receive_json()["event"] == "inbox_snapshot"
    proxy.send_json(HELLO)
    assert proxy.receive_json()["event"] == "hello_ack"
    assert ui.receive_json()["state"] == "open"


def test_real_store_approve_and_deny_flows_then_verify_ok(real):
    c = real.client
    with c.websocket_connect(U) as ui, c.websocket_connect(P) as proxy:
        _open(ui, proxy)
        proxy.send_json(call("a1"))
        assert ui.receive_json()["event"] == "inbox_pending"
        ui.send_json({"event": "inbox_decision", "session_id": "e2e", "call_id": "a1", "decision": "approve"})
        assert proxy.receive_json()["decision"] == "approve"
        assert ui.receive_json()["event"] == "inbox_resolved"
        proxy.send_json({"event": "proxy_result", "call_id": "a1", "status": "ok", "summary": "wrote it"})
        assert ui.receive_json()["event"] == "inbox_result"
        proxy.send_json(call("d1", args={"path": "x", "password": "hunter2"}))
        assert ui.receive_json()["event"] == "inbox_pending"
        ui.send_json({"event": "inbox_decision", "session_id": "e2e", "call_id": "d1", "decision": "deny"})
        assert proxy.receive_json()["decision"] == "deny"
        assert ui.receive_json()["event"] == "inbox_resolved"
        # /health while running: public and detail views, no verify()
        pub = c.get("/health").json()["event_log"]
        det = c.get("/health", params={"token": TOKEN}).json()["event_log"]
        assert pub == {"events": pub["events"], "keyed": True, "ok": True} and pub["events"] == 7
        assert det["path"] == str(real.db) and det["events"] == pub["events"]
    # a late UI sees the history in its snapshot
    with c.websocket_connect(U) as ui2:
        snap = ui2.receive_json()
        assert [r["call_id"] for r in snap["recent"]] == ["d1", "a1"] and snap["recent"][0]["decision"] == "deny"


def test_real_store_chain_is_valid_after_shutdown(real):
    c = real.client
    with c.websocket_connect(U) as ui, c.websocket_connect(P) as proxy:
        _open(ui, proxy)
        proxy.send_json(call("a1"))
        ui.receive_json()
        ui.send_json({"event": "inbox_decision", "session_id": "e2e", "call_id": "a1", "decision": "approve"})
        proxy.receive_json()
        # Close the proxy and wait for the hub to say so: it appends proxy_close BEFORE broadcasting state "closed". Shutting down
        # without waiting raced the hub's disconnect handling under load (the store closed first: "event log is closed"); the hub now waits
        # for closes in flight itself (shutdown_sessions, test_shutdown_waits_for_a_proxy_close_in_flight_...), the wait here is kept for the UI.
        proxy.close()
        while not (lambda m: m.get("event") == "inbox_session" and m.get("state") == "closed")(ui.receive_json()):
            pass
    c.__exit__(None, None, None)           # run the lifespan shutdown (closes the store with a final checkpoint)
    rep = eventlog.verify_file(real.db, key=KEY.encode())
    assert rep.ok and rep.keyed
    store = eventlog.EventStore.open_readonly(real.db, key=KEY.encode())
    kinds = [e.kind for e in store.events()]
    for k in ("log_open", "proxy_hello", "call_proposed", "decision", "proxy_close"):
        assert k in kinds, kinds
    assert kinds.index("proxy_hello") < kinds.index("call_proposed") < kinds.index("decision")
    dec = [e for e in store.events() if e.kind == "decision"][0]
    assert dec.payload["reason"] == "human" and dec.payload["actor"] == "human"
    store.close()


class _VanishingWS:
    """A proxy socket that sends its frames and reports disconnect on the very next receive (no wait)."""

    def __init__(self, *frames):
        self.q = [{"type": "websocket.receive", "text": json.dumps(f)} for f in frames]
        self.sent = []

    async def receive(self):
        return self.q.pop(0) if self.q else {"type": "websocket.disconnect"}

    async def send_json(self, payload):
        self.sent.append(payload)

    async def close(self, code=1000):
        pass


async def test_call_sent_then_immediate_disconnect_is_still_logged_as_proposed(tmp_path):
    """The audit gap: proxy_call then an instant close must still leave call_proposed, then a system deny/disconnected."""
    db = tmp_path / "e.db"
    hub = InboxHub(gate_timeout=5.0, monitor_factory=FakeMonitor)   # on_proposal runs in a thread: the close lands while it runs
    await hub.open_log_from_env({"SENTINEL_EVENT_LOG": str(db), "SENTINEL_LOG_KEY": KEY})
    await inbox_hub.serve_proxy(hub, _VanishingWS(HELLO, call("v1")))
    await hub.close_log()
    assert eventlog.verify_file(db, key=KEY.encode()).ok
    store = eventlog.EventStore.open_readonly(db, key=KEY.encode())
    evs = [(e.kind, e.call_id, e.payload) for e in store.events() if e.kind in ("call_proposed", "decision", "proxy_close")]
    store.close()
    kinds = [k for k, _, _ in evs]
    assert kinds == ["call_proposed", "decision", "proxy_close"], kinds
    assert evs[0][1] == "v1" and evs[1][1] == "v1"
    assert evs[1][2]["decision"] == "deny" and evs[1][2]["reason"] == "disconnected" and evs[1][2]["actor"] == "system"


class _AckFailsWS(_VanishingWS):
    """The proxy is already gone when the hello_ack goes out (send raises) but its frames are still queued."""

    async def send_json(self, payload):
        raise RuntimeError("peer gone")


async def _serve_ack_fails(tmp_path, *frames):
    db = tmp_path / "e.db"
    hub = InboxHub(gate_timeout=5.0, monitor_factory=FakeMonitor)
    await hub.open_log_from_env({"SENTINEL_EVENT_LOG": str(db), "SENTINEL_LOG_KEY": KEY})
    await asyncio.wait_for(inbox_hub.serve_proxy(hub, _AckFailsWS(*frames)), 5)
    sessions = dict(hub.sessions)
    await hub.close_log()
    assert eventlog.verify_file(db, key=KEY.encode()).ok
    store = eventlog.EventStore.open_readonly(db, key=KEY.encode())
    evs = [(e.kind, e.call_id, e.payload) for e in store.events() if e.kind in ("proxy_hello", "call_proposed", "decision", "proxy_close")]
    store.close()
    return evs, sessions


async def test_failed_hello_ack_still_reads_the_queued_call_and_logs_it_as_proposed(tmp_path):
    """Same-instant hello+call+close: the ack send fails, but the already-queued call must still be read and logged."""
    evs, sessions = await _serve_ack_fails(tmp_path, HELLO, call("v1"))
    assert [k for k, _, _ in evs] == ["proxy_hello", "call_proposed", "decision", "proxy_close"], evs
    assert evs[1][1] == "v1" and evs[2][1] == "v1"
    assert evs[2][2]["decision"] == "deny" and evs[2][2]["reason"] == "disconnected" and evs[2][2]["actor"] == "system"
    assert not sessions


async def test_failed_hello_ack_without_a_call_logs_hello_and_close_and_leaks_nothing(tmp_path):
    evs, sessions = await _serve_ack_fails(tmp_path, HELLO)
    assert [k for k, _, _ in evs] == ["proxy_hello", "proxy_close"], evs
    assert not sessions


class _AckFailsHangingWS(_AckFailsWS):
    """Ack send fails and, after the queued frames, receive() never returns (a socket the server knows is dead but the ASGI layer has not reported)."""

    async def receive(self):
        if self.q:
            return self.q.pop(0)
        await asyncio.sleep(3600)


async def test_a_call_on_a_peer_known_to_be_dead_is_denied_disconnected_not_held_or_auto_approved(tmp_path):
    db = tmp_path / "e.db"
    hub = InboxHub(gate_timeout=30.0, monitor_factory=FakeMonitor)
    await hub.open_log_from_env({"SENTINEL_EVENT_LOG": str(db), "SENTINEL_LOG_KEY": KEY})
    held = {**call("held1")}
    auto = {**call("auto1"), "auto": True}
    task = asyncio.create_task(inbox_hub.serve_proxy(hub, _AckFailsHangingWS(HELLO, held, auto)))
    await asyncio.sleep(1.0)                       # far less than the 30 s gate timeout: both must ALREADY be resolved (read before any cleanup)
    store = eventlog.EventStore.open_readonly(db, key=KEY.encode())
    decisions = {e.call_id: e.payload for e in store.events() if e.kind == "decision"}
    store.close()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)
    await hub.close_log()
    for cid in ("held1", "auto1"):
        assert decisions[cid]["decision"] == "deny" and decisions[cid]["reason"] == "disconnected" and decisions[cid]["actor"] == "system", decisions


async def test_an_operator_note_is_never_written_on_an_approve_decision_record():
    """O2: the innermost guard (the hub's callers also drop the note, but this record is the audit trail and must not depend on them)."""
    tl = Timeline()
    st = FakeStore(tl)
    r = make(tl, st)
    await r.start()
    session = next(iter(r.hub.sessions.values()))
    await r.hub._log_decision(session, "c1", "approve", "human", "human", None, None, note="because")
    await r.hub._log_decision(session, "c2", "deny", "human", "human", None, None, note="because")
    await r.hub._log_decision(session, "c3", "deny", "policy", "policy", None, None, note="because")
    dec = {e[2]: e[3] for e in logged(st, "decision")}
    assert "note" not in dec["c1"] and dec["c2"]["note"] == "because" and "note" not in dec["c3"]


# ---------------------------------------------------------------------------------------------------------------------------------------
# Shutdown vs. a proxy close in flight. On shutdown the proxy handlers are cancelled and their cleanup (proxy_closed: deny/disconnected for every
# pending call, then proxy_close) continues in the background, while the lifespan went straight on to close_log(): the records of that cleanup
# were lost (hub.store already None, so _append was a silent no-op) or hit "event log is closed". test_real_store_chain_is_valid_after_shutdown
# only waited for the close by hand. The order is forced here: the cleanup is held inside its decision append while the lifespan shuts down.
# ---------------------------------------------------------------------------------------------------------------------------------------
import threading


class _HeldStore(FakeStore):
    """FakeStore whose `hold` append blocks (in the worker thread) until released; an append after close() fails like the real store."""

    def __init__(self, tl, hold="decision"):
        super().__init__(tl)
        self.hold, self.entered, self.gate, self.closed = hold, threading.Event(), threading.Event(), False

    def append(self, kind, **kw):
        if self.closed:
            raise eventlog.EventLogError("event log is closed")
        if kind == self.hold and not self.gate.is_set():
            self.entered.set()
            self.gate.wait(30)
        return super().append(kind, **kw)

    def close(self):
        self.closed = True


async def _held_session():
    tl = Timeline()
    st = _HeldStore(tl)
    r = make(tl, st)
    await r.start()
    await r.send(call("c1"))
    await wait_for(lambda: "c1" in r.session.pending)
    return r, st


async def test_shutdown_waits_for_a_proxy_close_in_flight_so_its_records_reach_the_log(monkeypatch):
    r, st = await _held_session()
    monkeypatch.setattr(main, "inbox_hub", r.hub)
    monkeypatch.setattr(main.proposal_monitor, "warm_up_in_background", lambda: None)
    life = main.lifespan(main.app)
    await life.__aenter__()
    try:
        cleanup = asyncio.ensure_future(r.hub.proxy_closed(r.session))     # what serve_proxy's finally starts when the handler is cancelled
        await wait_for(st.entered.is_set)                                   # held inside the deny/disconnected append of c1
        shutdown = asyncio.ensure_future(life.__aexit__(None, None, None))
        await settle()                                                      # the lifespan gets every chance to close the log now
        assert not st.closed, "the log was closed while a proxy close was still writing its records"
    finally:
        st.gate.set()
    await asyncio.wait_for(asyncio.gather(cleanup, shutdown), 10)
    dec = [e[3] for e in logged(st, "decision") if e[2] == "c1"]
    assert dec and dec[0]["decision"] == "deny" and dec[0]["reason"] == "disconnected"
    assert [e[0] for e in st.events][-2:] == ["decision", "proxy_close"] and st.closed


async def test_a_second_close_of_the_same_session_waits_for_the_first_instead_of_returning_at_once():
    """The race's core: proxy_closed returned at once for a session already marked closed, so a caller (shutdown, a revocation cut-off) went on
    as if the close were done while its records were still being written."""
    r, st = await _held_session()
    first = asyncio.ensure_future(r.hub.proxy_closed(r.session))
    try:
        await wait_for(st.entered.is_set)
        second = asyncio.ensure_future(r.hub.proxy_closed(r.session))
        await settle()
        assert not second.done(), "a second proxy_closed returned while the first was still writing"
    finally:
        st.gate.set()
    await asyncio.wait_for(asyncio.gather(first, second), 10)
    assert [e[0] for e in logged(st, "proxy_close")] == ["proxy_close"]        # written once, not twice


async def test_shutdown_closes_a_session_still_open_so_its_pending_calls_are_denied_and_logged(monkeypatch):
    """A handler that is still alive when the lifespan shuts down (a graceful-shutdown timeout): its session is closed by the hub itself before
    the log closes, so the audit trail has its deny/disconnected decisions and proxy_close instead of nothing."""
    r, st = await _held_session()
    st.gate.set()
    monkeypatch.setattr(main, "inbox_hub", r.hub)
    monkeypatch.setattr(main.proposal_monitor, "warm_up_in_background", lambda: None)
    life = main.lifespan(main.app)
    await life.__aenter__()
    await asyncio.wait_for(life.__aexit__(None, None, None), 10)
    dec = [e[3] for e in logged(st, "decision") if e[2] == "c1"]
    assert dec and dec[0]["reason"] == "disconnected" and logged(st, "proxy_close") and st.closed
    assert r.session.closed and r.proxy.events("proxy_decision")[-1]["decision"] == "deny"


# Review follow-ups (D-NEXT tooling): what shutdown does with closes it cannot wait for, appends after the log closed, and a hello in flight.
import logging


async def test_an_append_after_close_log_fails_instead_of_pretending_ok_and_legacy_mode_stays_ok():
    """After close_log, `ok` from _append would let a call_proposed / decision "succeed" unlogged (an auto-approve with no record): it is `fail`,
    so every write-ahead caller fails closed (deny / reject log_unavailable). No log ever configured (legacy) is still a no-op `ok`."""
    tl = Timeline()
    r = make(tl, FakeStore(tl))
    await r.start()
    await r.hub.close_log()
    assert await r.hub._append("call_proposed", "s1", "c9", {}) == "fail"
    await r.send(call("c9", auto=True))
    await wait_for(lambda: r.decisions())
    assert r.decisions()[-1]["decision"] == "deny" and r.decisions()[-1]["reason"] == "log_unavailable"
    legacy = make(Timeline())
    assert await legacy.hub._append("call_proposed", "s1", "c1", {}) == "ok"


async def test_a_hello_after_close_log_is_rejected_not_acked_unlogged():
    tl = Timeline()
    r = make(tl, FakeStore(tl))
    await r.hub.close_log()
    assert await r.hub.proxy_hello(r.proxy, hello("late")) is None
    assert r.proxy.events("hello_reject")[0]["reason"] == "log_unavailable" and not r.proxy.events("hello_ack")


async def test_shutdown_says_how_many_closes_it_could_not_wait_for(caplog):
    r, st = await _held_session()
    try:
        with caplog.at_level(logging.ERROR, logger="inbox_hub"):
            await r.hub.shutdown_sessions(timeout=0.2)
        assert any("1 proxy close(s) still pending" in m and "dropped" in m for m in caplog.messages), caplog.messages
    finally:
        st.gate.set()
    await wait_for(lambda: not r.hub._closing)


async def test_a_close_task_that_raises_is_logged_not_left_unretrieved(caplog, monkeypatch):
    tl = Timeline()
    r = make(tl, FakeStore(tl))
    await r.start()

    async def boom(*a, **k):
        raise RuntimeError("broadcast exploded")
    monkeypatch.setattr(r.hub, "_broadcast", boom)
    with caplog.at_level(logging.ERROR, logger="inbox_hub"):
        await r.hub.shutdown_sessions(timeout=5)
        await settle()
    assert any("closing proxy session" in m for m in caplog.messages), caplog.messages


class _HeldMonitorFactory:
    def __init__(self):
        self.entered, self.gate = threading.Event(), threading.Event()

    def __call__(self):
        self.entered.set()
        self.gate.wait(30)
        return FakeMonitor()


def _hello_close_counts(st):
    return len(logged(st, "proxy_hello")), len(logged(st, "proxy_close"))


async def test_a_session_closed_by_shutdown_while_its_hello_builds_the_monitor_is_rejected_and_never_logged():
    """proxy_hello registers the session before its awaits: shutdown can close it in between. It must not then log proxy_hello and ack (an
    orphan hello with no proxy_close, on a session nobody will close again)."""
    tl = Timeline()
    st = FakeStore(tl)
    fac = _HeldMonitorFactory()
    hub = InboxHub(gate_timeout=5.0, monitor_factory=fac)
    hub.store = st
    peer = FakePeer()
    t = asyncio.ensure_future(hub.proxy_hello(peer, hello("s1")))
    try:
        await wait_for(fac.entered.is_set)
        await hub.shutdown_sessions(timeout=5)
    finally:
        fac.gate.set()
    assert await asyncio.wait_for(t, 10) is None
    assert peer.events("hello_reject") and not peer.events("hello_ack")
    assert _hello_close_counts(st) == (0, 0)


async def test_a_session_closed_while_its_hello_record_is_being_written_gets_exactly_one_proxy_close():
    tl = Timeline()
    st = _HeldStore(tl, hold="proxy_hello")
    hub = InboxHub(gate_timeout=5.0, monitor_factory=FakeMonitor)
    hub.store = st
    peer = FakePeer()
    t = asyncio.ensure_future(hub.proxy_hello(peer, hello("s1")))
    try:
        await wait_for(st.entered.is_set)
        await hub.shutdown_sessions(timeout=5)            # the close finds no logged hello yet: it writes no proxy_close
    finally:
        st.gate.set()
    assert await asyncio.wait_for(t, 10) is None
    assert not peer.events("hello_ack")
    assert _hello_close_counts(st) == (1, 1)
