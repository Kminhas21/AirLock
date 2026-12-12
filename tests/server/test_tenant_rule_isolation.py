"""One tenant's admin can never write a standing rule that another tenant loads (review finding B5, DECISIONS "hub-scope").

A tenant without its own `policy_file` uses SENTINEL_POLICY. When that file (or any policy file) is the effective policy of more than
one tenant, a rule written by one tenant's admin would apply to the others, so standing rules are refused for it: `inbox_rule_result
{ok: false, reason: "policy_shared"}`, the file is left byte-identical and `policy_writable` is false in the capabilities.
"""
import json
import os

import pytest

import identity as identity_mod
import policy as policy_mod
import proposal_monitor
from identity import IdentityStore, hash_token
from test_inbox_eventlog import FakeStore, Timeline, logged
from test_inbox_hub import settle, wait_for
from test_inbox_identity import TOK, World, data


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


def policy_file(path):
    path.write_text(json.dumps({"version": 1, "default": "ask", "rules": []}))
    return path


@pytest.fixture
def shared(monkeypatch, tmp_path):
    """SENTINEL_POLICY is writable and is the policy of every tenant without its own policy_file."""
    f = policy_file(tmp_path / "global.json")
    monkeypatch.setenv("SENTINEL_POLICY", str(f))
    monkeypatch.setenv("SENTINEL_POLICY_WRITABLE", "1")
    return f


REQ = {"event": "inbox_rule_request", "session_id": "g", "call_id": "c1", "verdict": "allow", "scope": "exact", "confirm": True}


async def dave_asks(w, frame=None):
    await w.ui("dave")
    await w.agent("gbot", "g", servers=("fs",))
    await w.send("g", "c1")
    await w.pending("dave", "c1")
    await w.hub.handle_ui_frame(dict(frame or REQ), w.ui_obj("dave"))
    await wait_for(lambda: w.uis["dave"].events("inbox_rule_result"))
    return w.uis["dave"].events("inbox_rule_result")[-1]


async def test_the_attack_an_admin_cannot_write_into_the_shared_global_policy(shared):
    before = shared.read_bytes()
    store = FakeStore(Timeline())
    w = World(store=store)                                        # acme and globex: neither has its own policy_file
    res = await dave_asks(w)
    assert res["ok"] is False and res["reason"] == "policy_shared" and res["rule_id"] is None
    assert shared.read_bytes() == before                         # byte-identical: acme never loads globex's "always allow"
    assert not logged(store, "policy_rule_added")                # refused before the write-ahead record
    await w.ui("alice")
    assert w.uis["alice"].sent[0]["capabilities"]["policy_writable"] is False
    assert w.uis["dave"].sent[0]["capabilities"]["policy_writable"] is False      # the UI does not offer it in the first place
    assert not w.uis["alice"].events("inbox_rule_result")      # and the refusal is shown to globex only


async def test_a_tenant_whose_own_file_is_the_global_one_is_shared_too(shared):
    d = data(acme_policy=shared)                                  # acme names the global file explicitly; globex inherits it
    w = World(store_data=d)
    res = await dave_asks(w)
    assert res["reason"] == "policy_shared"
    await w.ui("alice")
    assert w.uis["alice"].sent[0]["capabilities"]["policy_writable"] is False


async def test_two_tenants_naming_one_file_by_different_spellings_are_shared(monkeypatch, tmp_path):
    monkeypatch.setenv("SENTINEL_POLICY_WRITABLE", "1")
    real = policy_file(tmp_path / "p.json")
    os.symlink(real, tmp_path / "link.json")
    d = data(acme_policy=tmp_path / "link.json")
    d["tenants"]["globex"]["policy_file"] = str(tmp_path / "sub" / ".." / "p.json")
    (tmp_path / "sub").mkdir()
    before = real.read_bytes()
    w = World(store_data=d)
    res = await dave_asks(w)
    assert res["reason"] == "policy_shared"
    assert real.read_bytes() == before


async def test_a_tenant_with_its_own_file_still_writes_and_only_its_own(shared, tmp_path):
    own = policy_file(tmp_path / "acme.json")
    w = World(store_data=data(acme_policy=own))                  # acme: own file; globex: the global one, used by nobody else
    await w.ui("alice")
    assert w.uis["alice"].sent[0]["capabilities"]["policy_writable"] is True
    await w.agent("ci", "s", servers=("fs",))
    await w.send("s", "c1")
    await w.pending("alice", "c1")
    await w.hub.handle_ui_frame({**REQ, "session_id": "s"}, w.ui_obj("alice"))
    await wait_for(lambda: w.uis["alice"].events("inbox_rule_result"))
    assert w.uis["alice"].events("inbox_rule_result")[0]["ok"] is True
    assert len(json.loads(own.read_text())["rules"]) == 1
    assert json.loads(shared.read_text())["rules"] == []
    # globex is the ONLY tenant left on the global file: its admin may write it (nobody else loads it)
    res = await dave_asks(w)
    assert res["ok"] is True
    assert len(json.loads(shared.read_text())["rules"]) == 1
    assert len(json.loads(own.read_text())["rules"]) == 1


async def test_a_single_tenant_on_the_global_policy_still_writes(shared):
    d = data()
    del d["tenants"]["acme"]
    d["operators"] = [o for o in d["operators"] if o["tenant"] == "globex"]
    d["agents"] = [a for a in d["agents"] if a["tenant"] == "globex"]
    w = World(store_data=d)
    res = await dave_asks(w)
    assert res["ok"] is True
    assert len(json.loads(shared.read_text())["rules"]) == 1


async def test_adding_a_second_tenant_switches_rules_off_without_a_restart(shared):
    d = data()
    del d["tenants"]["acme"]
    d["operators"] = [o for o in d["operators"] if o["tenant"] == "globex"]
    d["agents"] = [a for a in d["agents"] if a["tenant"] == "globex"]
    w = World(store_data=d)
    await w.ui("dave")
    await w.agent("gbot", "g", servers=("fs",))
    await w.send("g", "c1")
    await w.pending("dave", "c1")
    # the identity store as it is NOW (hot reload replaces it): a second tenant appears, without its own policy_file
    w.hub.identity = IdentityStore(data())
    await w.hub.handle_ui_frame(dict(REQ), w.ui_obj("dave"))
    await wait_for(lambda: w.uis["dave"].events("inbox_rule_result"))
    assert w.uis["dave"].events("inbox_rule_result")[-1]["reason"] == "policy_shared"
    assert json.loads(shared.read_text())["rules"] == []


async def test_not_writable_still_wins_over_policy_shared(monkeypatch, shared):
    monkeypatch.setenv("SENTINEL_POLICY_WRITABLE", "0")
    w = World()
    res = await dave_asks(w)
    assert res["reason"] == "not_writable"


def test_lint_warns_about_a_shared_policy_file(tmp_path):
    f = policy_file(tmp_path / "p.json")
    d = data(acme_policy=f)
    d["tenants"]["globex"]["policy_file"] = str(f)
    warns = IdentityStore(d).lint()
    assert any("policy" in x and "acme" in x and "globex" in x and "share" in x for x in warns), warns


def test_lint_warns_when_tenants_fall_back_to_the_global_policy():
    warns = IdentityStore(data()).lint()
    assert any("SENTINEL_POLICY" in x and "acme" in x and "globex" in x for x in warns), warns


def test_lint_is_quiet_for_one_tenant_or_separate_files(tmp_path):
    d = data(acme_policy=policy_file(tmp_path / "a.json"))
    d["tenants"]["globex"]["policy_file"] = str(policy_file(tmp_path / "g.json"))
    assert not [x for x in IdentityStore(d).lint() if "share" in x or "SENTINEL_POLICY" in x]
    one = data()
    del one["tenants"]["acme"]
    one["operators"] = [o for o in one["operators"] if o["tenant"] == "globex"]
    one["agents"] = [a for a in one["agents"] if a["tenant"] == "globex"]
    assert not [x for x in IdentityStore(one).lint() if "share" in x or "SENTINEL_POLICY" in x]


def test_tok_fixture_matches():
    assert hash_token(TOK["dave"]) == data()["operators"][3]["token_sha256"]
