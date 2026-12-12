"""The per-call `server` label is checked by the hub (review finding B7, DECISIONS "hub-scope").

Policy rules (`when.server`) and operator `servers` scopes trust the label a proxy puts on each call. It must therefore be one of
the servers the proxy declared at hello AND (identity mode) inside the agent's allowlist; an empty label never passes. A call that
fails is denied `invalid` at once: never held, never shown to an operator, never evaluated by the policy, never logged as proposed.
"""
import dataclasses
import json
import logging

import pytest

import identity as identity_mod
import policy as policy_mod
import proposal_monitor
from test_inbox_eventlog import FakeStore, Timeline, logged
from test_inbox_hub import FakeMonitor, FakePeer, Rig, call, hello, settle, wait_for
from test_inbox_identity import World, data


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for k in ("SENTINEL_POLICY", "SENTINEL_POLICY_WRITABLE", "SENTINEL_REGISTRY", "SENTINEL_EVENT_LOG", "SENTINEL_IDENTITY_FILE",
              "SENTINEL_WS_TOKEN", "SENTINEL_PUBLIC_URL"):
        monkeypatch.delenv(k, raising=False)
    policy_mod._reset_policy_cache()
    identity_mod._reset_cache()
    proposal_monitor._reset_errors()
    yield
    policy_mod._reset_policy_cache()
    identity_mod._reset_cache()
    proposal_monitor._reset_errors()


def refused(peer, cid):
    return [d for d in peer.events("proxy_decision") if d["call_id"] == cid] == [
        {"event": "proxy_decision", "call_id": cid, "decision": "deny", "reason": "invalid"}]


# ---------------------------------------------------------------------- legacy mode (no identity file): declared at hello
@pytest.mark.parametrize("label", ["", "git", "FS", "fs ", "*", "f?"])
async def test_a_label_not_declared_at_hello_is_denied_and_never_held(label, caplog):
    store = FakeStore(Timeline())
    r = Rig()
    r.hub.store = store
    await r.start()
    caplog.set_level(logging.WARNING, logger="inbox_hub")
    await r.send(call("c1", server=label))
    await wait_for(lambda: r.decisions())
    assert refused(r.proxy, "c1")
    await settle()
    assert not r.ui.events("inbox_pending") and not r.ui.events("inbox_resolved")
    assert r.monitor.proposals == []                                  # refused before anything looked at it
    assert not logged(store, "call_proposed")                         # nothing claims a call on a server that was never declared
    assert any("server label" in rec.getMessage() for rec in caplog.records if rec.levelno >= logging.WARNING)


async def test_the_declared_label_still_works():
    r = await Rig().start()
    await r.send(call("c1", server="fs"))
    await wait_for(lambda: r.ui.events("inbox_pending"))
    assert r.ui.events("inbox_pending")[0]["server"] == "fs"
    await r.decide("c1", "approve")
    await wait_for(lambda: r.decisions())
    assert r.decisions()[0]["decision"] == "approve"


async def test_a_hello_declaring_no_servers_can_make_no_call():
    r = Rig()
    r.session = await r.hub.proxy_hello(r.proxy, hello("s1", servers=[]))
    assert r.session is not None
    await r.send(call("c1", server="fs"))
    await wait_for(lambda: r.decisions())
    assert refused(r.proxy, "c1")


async def test_an_empty_label_is_refused_even_when_the_hello_declared_it():
    r = Rig()
    r.session = await r.hub.proxy_hello(r.proxy, hello("s1", servers=["fs", ""]))
    assert r.session is not None
    await r.send(call("c1", server=""))
    await wait_for(lambda: r.decisions())
    assert refused(r.proxy, "c1")


async def test_a_lying_label_cannot_borrow_another_servers_policy_allow(monkeypatch, tmp_path):
    """The attack: the policy auto-allows `docs:ping`; a proxy that declared only `shell` labels its call `docs`."""
    f = tmp_path / "p.json"
    f.write_text(json.dumps({"version": 1, "default": "ask", "rules": [
        {"id": "docs-ping", "verdict": "allow", "when": {"server": "docs", "tool": "ping", "arg_keys": []}, "confine": {}}]}))
    monkeypatch.setenv("SENTINEL_POLICY", str(f))
    r = Rig()
    r.session = await r.hub.proxy_hello(r.proxy, hello("s1", servers=["shell"]))
    await r.send(call("c1", server="docs", tool="ping", args={}))
    await wait_for(lambda: r.decisions())
    assert refused(r.proxy, "c1")
    # the same call from a proxy that really declared `docs` is allowed by the rule (the legitimate path is unchanged)
    p2 = FakePeer()
    s2 = await r.hub.proxy_hello(p2, hello("s2", servers=["docs"]))
    await r.hub.handle_proxy_frame(s2, call("c2", server="docs", tool="ping", args={}))
    await wait_for(lambda: p2.events("proxy_decision"))
    assert p2.events("proxy_decision")[0]["decision"] == "approve"
    assert p2.events("proxy_decision")[0]["reason"] == "policy"


# ---------------------------------------------------------------------- identity mode: declared at hello AND inside the allowlist
async def test_identity_an_allowlisted_but_undeclared_label_is_denied():
    w = World()
    await w.ui("alice")
    await w.agent("ci", "s", servers=("fs",))                 # ci-bot may use fs and git; this hello declared only fs
    await w.send("s", "c1", server="git")
    await wait_for(lambda: w.decisions("s"))
    assert refused(w.proxies["s"], "c1")
    await settle()
    assert not w.uis["alice"].events("inbox_pending")


async def test_identity_operator_scope_cannot_be_dodged_by_a_label():
    """bob may decide only `fs`. A proxy that declared `git` must not get its call shown to (and approved by) bob as `fs`."""
    w = World()
    await w.ui("bob")
    await w.agent("ci", "s", servers=("git",))
    await w.send("s", "c1", server="fs")
    await wait_for(lambda: w.decisions("s"))
    assert refused(w.proxies["s"], "c1")
    await settle()
    assert not w.uis["bob"].events("inbox_pending")


async def test_identity_the_live_allowlist_is_checked_too():
    """Defence in depth: even a label declared at hello is refused when the agent's CURRENT allowlist does not cover it. No real flow
    reaches this state (a hello outside the allowlist is refused, and an identity re-read that narrows it closes the session, D34; until
    that re-read the session's principal is the old one too), so the principal is narrowed by hand here."""
    w = World()
    await w.ui("alice")
    s = await w.agent("ci", "s", servers=("fs", "git"))
    s.principal = dataclasses.replace(s.principal, servers=("fs",))
    await w.send("s", "c1", server="git")
    await wait_for(lambda: w.decisions("s"))
    assert refused(w.proxies["s"], "c1")
    await w.send("s", "c2", server="fs")                       # still inside: held for a human as before
    await w.pending("alice", "c2")


async def test_identity_an_agent_without_an_allowlist_is_still_bound_to_its_hello():
    w = World()
    await w.ui("dave")
    await w.agent("gbot", "g", servers=("fs",))                # globex-bot has no `servers` allowlist
    await w.send("g", "c1", server="anything")
    await wait_for(lambda: w.decisions("g"))
    assert refused(w.proxies["g"], "c1")
    await w.send("g", "c2", server="fs")
    await w.pending("dave", "c2")


async def test_identity_legitimate_path_unchanged():
    w = World()
    await w.ui("alice")
    await w.agent("ci", "s", servers=("fs", "git"))
    await w.send("s", "c1", server="git")
    p = await w.pending("alice", "c1")
    assert p["server"] == "git"
    await w.decide("alice", "s", "c1", "approve")
    await wait_for(lambda: w.decisions("s"))
    assert w.decisions("s")[0]["decision"] == "approve"


def test_data_fixture_is_what_these_tests_assume():
    d = data()
    assert {a["id"]: a.get("servers") for a in d["agents"]} == {"ci-bot": ["fs", "git"], "globex-bot": None}


# ---------------------------------------------------------------------- a call denied `invalid` never accepts a result
def result(cid, status="ok"):
    return {"event": "proxy_result", "call_id": cid, "status": status, "summary": "ran anyway"}


@pytest.mark.parametrize("bad", [{"server": "git"}, {"server": ""}, {"args": "not-an-object"}, {"auto": "yes"}])
async def test_a_result_for_a_call_denied_invalid_is_ignored(bad):
    """The id is reserved (duplicate check) before the call is validated: a later proxy_result for it must not reach the log or a UI
    as the result of a call nobody saw."""
    store = FakeStore(Timeline())
    r = Rig()
    r.hub.store = store
    await r.start()
    await r.send(call("c1", **bad))
    await wait_for(lambda: r.decisions())
    assert refused(r.proxy, "c1")
    assert await r.send(result("c1")) is True
    await settle()
    assert not logged(store, "call_result")
    assert not r.ui.events("inbox_result")
    assert await r.send(call("c1")) is True                    # the id stays used: a retry under it is a duplicate, never a fresh call
    await wait_for(lambda: len(r.decisions()) == 2)
    assert r.decisions()[1]["reason"] == "duplicate"


async def test_a_result_for_an_approved_call_is_still_forwarded():
    store = FakeStore(Timeline())
    r = Rig()
    r.hub.store = store
    await r.start()
    await r.send(call("c1"))
    await wait_for(lambda: r.ui.events("inbox_pending"))
    await r.decide("c1", "approve")
    await wait_for(lambda: r.decisions())
    await r.send(result("c1"))
    await wait_for(lambda: r.ui.events("inbox_result"))
    assert len(logged(store, "call_result")) == 1
