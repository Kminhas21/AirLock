"""Identity hot reload (review finding B3/R1, DECISIONS D34): the hub re-reads SENTINEL_IDENTITY_FILE before every authentication and on a
timer, disconnects open sockets whose credential no longer resolves to the SAME principal, re-validates the principal at the moment every
operator decision / rule is applied (JWT `exp` included), fails closed on an unusable reloaded file and recovers when it is valid again."""
import asyncio
import copy
import json
import logging
import os
import subprocess
import sys
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import eventlog
import identity as identity_mod
import inbox_hub
from identity import IdentityStore, Principal, hash_token
from inbox_hub import InboxHub
from test_inbox_eventlog import FakeStore, Timeline, logged
from test_inbox_hub import FakeMonitor, FakePeer, call, hello, settle, wait_for
from test_inbox_identity import TOK, FakeNotifier, FakeTime, FakeWS, _clean, data  # noqa: F401  (_clean: autouse env/cache reset)

SERVER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "server")
NEW_TOK = "tok-erin-new-approver-07"


def write(path, d):
    tmp = str(path) + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(json.dumps(d) if not isinstance(d, str) else d)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def without(d, kind, who):
    d = copy.deepcopy(d)
    d[kind] = [x for x in d[kind] if x["id"] != who]
    return d


def edit(d, kind, who, **changes):
    d = copy.deepcopy(d)
    for x in d[kind]:
        if x["id"] == who:
            for k, v in changes.items():
                if v is None:
                    x.pop(k, None)
                else:
                    x[k] = v
    return d


class FileRig:
    """A hub whose identity comes from a real file (setup_identity_from_env), driven by a fake clock/sleep."""

    def __init__(self, tmp_path, d=None, store=None, interval=None):
        self.ft = FakeTime()
        self.path = tmp_path / "identity.json"
        self.d = d or data()
        write(self.path, self.d)
        self.env = {"SENTINEL_IDENTITY_FILE": str(self.path)}
        self.env["SENTINEL_IDENTITY_RELOAD_S"] = interval or "60"     # the real timer stays out of the way; tick() stands in for it
        self.hub = InboxHub(gate_timeout=30, monitor_factory=FakeMonitor, notifier=FakeNotifier(), clock=self.ft.clock,
                            sleep=self.ft.sleep, store=store)
        self.tasks = []

    async def start(self):
        await self.hub.setup_identity_from_env(self.env)
        return self

    def rewrite(self, d):
        self.d = d
        write(self.path, d)

    async def tick(self):
        """What one firing of the background timer does."""
        await self.hub.refresh_identity()
        await settle(50)

    async def ui(self, token):
        ws = FakeWS(headers={"authorization": f"Bearer {token}"})
        self.tasks.append(asyncio.create_task(inbox_hub.serve_ui(self.hub, ws)))
        await wait_for(lambda: ws.closed or len(ws.sent) >= 2, tries=400)
        return ws

    def ui_obj(self, ws):
        return next(u for u in self.hub._uis if u.peer is ws)

    async def proxy(self, token, sid, servers=("fs",)):
        ws = FakeWS([hello(sid, servers=list(servers))], {"authorization": f"Bearer {token}"})
        self.tasks.append(asyncio.create_task(inbox_hub.serve_proxy(self.hub, ws)))
        await wait_for(lambda: ws.closed or len(ws.sent) >= 1, tries=400)
        return ws

    async def close(self):
        for t in self.tasks:
            t.cancel()
        await asyncio.gather(*self.tasks, return_exceptions=True)
        await self.hub.stop_identity_watch()


@pytest.fixture
async def rig(tmp_path):
    r = await FileRig(tmp_path).start()
    yield r
    await r.close()


def revoked_frames(ws):
    """A revoked operator socket gets the auth_error the Inbox already understands, then a 1008 close."""
    return ws.closed and ws.closed_code == 1008 and ws.sent[-1] == {"event": "auth_error", "reason": "unauthorized"}


# ================================================================================================== identity.py: re-resolving a principal

class TestCurrent:
    def test_token_principal_resolves_to_itself_in_the_same_and_an_identical_store(self):
        a = IdentityStore(data())
        p = a.authenticate("operator", TOK["bob"])
        assert a.current(p) == (p, "ok")
        b = IdentityStore(data())
        assert b.current(p) == (p, "ok")

    def test_revoked_or_rotated_token_no_longer_resolves(self):
        p = IdentityStore(data()).authenticate("operator", TOK["bob"])
        assert IdentityStore(without(data(), "operators", "bob")).current(p) == (None, "revoked")
        rotated = edit(data(), "operators", "bob", token_sha256=hash_token("a-brand-new-token-xyz"))
        assert IdentityStore(rotated).current(p) == (None, "revoked")
        ag = IdentityStore(data()).authenticate("agent", TOK["ci"])
        assert IdentityStore(without(data(), "agents", "ci-bot")).current(ag) == (None, "revoked")

    def test_changed_role_tenant_or_servers_resolves_to_a_different_principal(self):
        p = IdentityStore(data()).authenticate("operator", TOK["bob"])
        q, why = IdentityStore(edit(data(), "operators", "bob", role="viewer")).current(p)
        assert why == "ok" and q != p and q.role == "viewer"
        q, _ = IdentityStore(edit(data(), "operators", "bob", tenant="globex")).current(p)
        assert q.tenant == "globex" and q != p
        q, _ = IdentityStore(edit(data(), "operators", "bob", servers=["git"])).current(p)
        assert q.servers == ("git",) and q != p

    def test_a_principal_without_a_binding_never_resolves(self):
        fake = Principal("operator", "bob", "acme", "approver", ("fs",), "token")
        assert IdentityStore(data()).current(fake) == (None, "revoked")
        assert IdentityStore(data()).current(None) == (None, "revoked")

    def test_binding_is_not_in_repr_and_not_compared(self):
        p = IdentityStore(data()).authenticate("operator", TOK["bob"])
        assert hash_token(TOK["bob"]) not in repr(p) and TOK["bob"] not in repr(p)
        assert p == Principal("operator", "bob", "acme", "approver", ("fs",), "token")

    def test_jwt_principal_expires_and_follows_its_sub(self, tmp_path):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = tmp_path / "k.pem"
        pem.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        d = edit(data(), "operators", "bob", jwt_sub="bob@sso")
        d["jwt"] = {"issuer": "https://sso", "audience": "sentinel", "algorithms": ["RS256"], "public_key_file": str(pem), "leeway_s": 5}
        now = [1_700_000_000.0]
        st = IdentityStore(d, clock=lambda: now[0])
        tok = jwt.encode({"sub": "bob@sso", "iss": "https://sso", "aud": "sentinel", "exp": int(now[0]) + 60}, key, algorithm="RS256")
        p, why = st.authenticate_ex("operator", tok, remote="1.1.1.1")
        assert why == "ok" and p.via == "jwt" and p.exp == now[0] + 60
        assert st.current(p) == (p, "ok")
        now[0] += 64
        assert st.current(p) == (p, "ok")                                     # inside the leeway
        now[0] += 1
        assert st.current(p) == (None, "expired")                             # exp <= now - leeway, like at sign-in
        now[0] -= 65
        st2 = IdentityStore(edit(d, "operators", "bob", jwt_sub="someone-else"), clock=lambda: now[0])
        assert st2.current(p) == (None, "revoked")                            # the sub no longer maps to an operator
        d3 = copy.deepcopy(d)
        d3["jwt"]["issuer"] = "https://other-sso"
        assert IdentityStore(d3, clock=lambda: now[0]).current(p) == (None, "revoked")   # issuer/audience/key config changed
        d4 = copy.deepcopy(d)
        del d4["jwt"]
        for o in d4["operators"]:
            o.pop("jwt_sub", None)
        assert IdentityStore(d4, clock=lambda: now[0]).current(p) == (None, "revoked")


def test_reload_interval_from_env():
    assert inbox_hub.identity_reload_interval({}) == 2.0
    assert inbox_hub.identity_reload_interval({"SENTINEL_IDENTITY_RELOAD_S": "0.5"}) == 0.5
    assert inbox_hub.identity_reload_interval({"SENTINEL_IDENTITY_RELOAD_S": "60"}) == 60.0
    for bad in ("x", "0", "-1", "nan", "inf", "1e9", "61", "3600"):     # capped at 60 s
        assert inbox_hub.identity_reload_interval({"SENTINEL_IDENTITY_RELOAD_S": bad}) == 2.0


# ================================================================================================== R1 (the reviewer's repro), now fixed

async def test_R1_revoke_and_rotate_with_the_cli_take_effect_without_a_restart(tmp_path):
    identity_mod._reset_cache()
    r = await FileRig(tmp_path).start()
    try:
        assert r.hub.identity.authenticate("operator", TOK["bob"]) is not None
        out = subprocess.run([sys.executable, "-m", "identity_cli", "revoke", "bob", "--file", str(r.path)], cwd=SERVER,
                             capture_output=True, text=True, timeout=60)
        assert out.returncode == 0, out.stderr
        out2 = subprocess.run([sys.executable, "-m", "identity_cli", "rotate", "alice", "--file", str(r.path)], cwd=SERVER,
                              capture_output=True, text=True, timeout=60)
        assert out2.returncode == 0 and "the old token no longer works" in out2.stderr
        new_alice = out2.stdout.strip().splitlines()[-1].strip()
        for who in ("bob", "alice"):                                          # a fresh connection: refused, no restart needed
            ws = await r.ui(TOK[who])
            assert ws.sent == [{"event": "auth_error", "reason": "unauthorized"}] and ws.closed_code == 1008, ws.sent
        ws = await r.ui(new_alice)                                            # the rotated token works at once
        assert ws.sent[0]["event"] == "auth_ok" and ws.sent[0]["principal"]["id"] == "alice"
    finally:
        await r.close()


async def test_R1_open_sockets_of_a_revoked_or_rotated_operator_are_closed(tmp_path):
    r = await FileRig(tmp_path).start()
    try:
        bob, alice = await r.ui(TOK["bob"]), await r.ui(TOK["alice"])
        assert bob.sent[1]["event"] == "inbox_snapshot" and alice.sent[1]["event"] == "inbox_snapshot"
        d = without(r.d, "operators", "bob")
        r.rewrite(edit(d, "operators", "alice", token_sha256=hash_token("rotated-alice-token-01")))
        await r.tick()
        assert revoked_frames(bob) and revoked_frames(alice)
        assert not r.hub._uis
    finally:
        await r.close()


# ================================================================================================== 1. reload before every authentication

async def test_new_operator_and_agent_can_sign_in_without_a_restart(rig):
    d = copy.deepcopy(rig.d)
    d["operators"].append({"id": "erin", "tenant": "acme", "role": "approver", "token_sha256": hash_token(NEW_TOK)})
    d["agents"].append({"id": "new-bot", "tenant": "acme", "token_sha256": hash_token("tok-new-bot-agent-0008")})
    rig.rewrite(d)                                                            # NO tick: the sign-in itself reloads
    ws = await rig.ui(NEW_TOK)
    assert ws.sent[0] == {"event": "auth_ok", "principal": {"id": "erin", "tenant": "acme", "role": "approver"}}
    px = await rig.proxy("tok-new-bot-agent-0008", "n1")
    assert px.sent == [{"event": "hello_ack", "session_id": "n1", "gate_timeout_s": 30.0}]
    assert rig.hub.sessions[("acme", "n1")].agent_id == "new-bot"


async def test_revoked_agent_cannot_say_hello(rig):
    rig.rewrite(without(rig.d, "agents", "ci-bot"))
    px = await rig.proxy(TOK["ci"], "s1")
    assert px.sent == [{"event": "hello_reject", "reason": "unauthorized"}] and px.closed_code == 1008


async def test_any_sign_in_attempt_also_rechecks_the_open_sockets(rig):
    bob = await rig.ui(TOK["bob"])
    rig.rewrite(without(rig.d, "operators", "bob"))
    await rig.ui("not-a-valid-token")                                        # a failed attempt is enough; no tick
    await wait_for(lambda: revoked_frames(bob), tries=400)


async def test_throttle_state_survives_a_reload(rig):
    for i in range(5):
        await rig.ui(f"bad-{i}")
    rig.rewrite(edit(rig.d, "operators", "carol", role="approver"))          # content changes: a new store is built
    ws = await rig.ui(TOK["alice"])
    assert ws.sent == [{"event": "auth_error", "reason": "throttled"}]


# ================================================================================================== 2. open connections are re-checked

async def test_unrelated_change_keeps_existing_sockets(rig):
    bob = await rig.ui(TOK["bob"])
    px = await rig.proxy(TOK["ci"], "s1")
    d = copy.deepcopy(rig.d)
    d["operators"].append({"id": "erin", "tenant": "acme", "role": "approver", "token_sha256": hash_token(NEW_TOK)})
    rig.rewrite(d)
    await rig.tick()
    assert not bob.closed and not px.closed and len(rig.hub._uis) == 1 and ("acme", "s1") in rig.hub.sessions


@pytest.mark.parametrize("change", [
    {"role": "viewer"},                    # downgrade: must take effect at once
    {"role": "admin", "servers": None},    # upgrade: also a different principal, re-sign-in to get it
    {"tenant": "globex"},
    {"servers": ["git"]},
])
async def test_operator_whose_principal_changed_is_disconnected(rig, change):
    bob = await rig.ui(TOK["bob"])
    rig.rewrite(edit(rig.d, "operators", "bob", **change))
    await rig.tick()
    assert revoked_frames(bob) and not rig.hub._uis


async def test_revoked_agent_is_disconnected_and_its_pending_calls_are_denied(rig):
    tl = Timeline()
    rig.hub.store = FakeStore(tl)
    alice = await rig.ui(TOK["alice"])
    px = await rig.proxy(TOK["ci"], "s1")
    s = rig.hub.sessions[("acme", "s1")]
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    p = s.pending["c1"]
    rig.rewrite(without(rig.d, "agents", "ci-bot"))
    await rig.tick()
    assert px.closed and px.closed_code == 1008
    await wait_for(lambda: p.decision is not None)
    assert (p.decision, p.reason) == ("deny", "disconnected")
    await wait_for(lambda: ("acme", "s1") not in rig.hub.sessions)
    await wait_for(lambda: any(e.get("state") == "closed" for e in alice.sent if e.get("event") == "inbox_session"))
    ev = logged(rig.hub.store, "identity_revoked")
    assert [e[3] for e in ev] == [{"kind": "agent", "id": "ci-bot", "tenant": "acme", "reason": "revoked"}]
    assert ev[0][1] == "acme/s1"
    assert not alice.closed


async def test_agent_whose_server_scope_no_longer_covers_its_hello_is_disconnected(rig):
    px = await rig.proxy(TOK["ci"], "s1", servers=("fs", "git"))
    px2 = await rig.proxy(TOK["ci"], "s2", servers=("git",))
    rig.rewrite(edit(rig.d, "agents", "ci-bot", servers=["git*"]))           # fs no longer allowed; git still is
    await rig.tick()
    assert px.closed and px.closed_code == 1008                              # declared fs: no longer covered
    assert not px2.closed and ("acme", "s2") in rig.hub.sessions              # declared git only: still covered, kept
    assert rig.hub.sessions[("acme", "s2")].principal.servers == ("git*",)    # and the live principal follows the file


async def test_operator_revocation_is_audited_without_credential_material(rig):
    tl = Timeline()
    rig.hub.store = FakeStore(tl)
    bob = await rig.ui(TOK["bob"])
    rig.rewrite(without(rig.d, "operators", "bob"))
    await rig.tick()
    assert revoked_frames(bob)
    ev = logged(rig.hub.store, "identity_revoked")
    assert [(e[1], e[2], e[3]) for e in ev] == [(None, None, {"kind": "operator", "id": "bob", "tenant": "acme", "reason": "revoked"})]
    blob = json.dumps(rig.hub.store.events)
    assert TOK["bob"] not in blob and hash_token(TOK["bob"]) not in blob


async def test_background_timer_rechecks_on_its_own(tmp_path):
    r = await FileRig(tmp_path, interval="0.05").start()
    try:
        assert r.hub._identity_interval == 0.05
        bob = await r.ui(TOK["bob"])
        r.rewrite(without(r.d, "operators", "bob"))
        assert not bob.closed
        await wait_for(lambda: revoked_frames(bob), tries=600)               # nobody signs in or decides: the timer did it
    finally:
        await r.close()


async def test_timer_uses_real_sleep_and_is_not_restarted_after_stop(tmp_path):
    r = FileRig(tmp_path)
    calls = []

    async def instant(_d):                                                    # an injectable sleep that returns at once
        await asyncio.sleep(0)
    r.hub._sleep = instant
    await r.start()
    orig = r.hub.refresh_identity

    async def counting():
        calls.append(1)
        await orig()
    r.hub.refresh_identity = counting
    await settle(200)
    assert calls == []                                                        # interval 60 s really waits
    await r.hub.stop_identity_watch()
    await r.ui(TOK["bob"])                                                    # a connection during shutdown
    await r.proxy(TOK["ci"], "s1")
    assert r.hub._identity_task is None
    await r.close()


# ================================================================================================== 3. every decision re-validates the principal

async def test_revoked_operator_cannot_approve_even_before_the_background_check(rig):
    bob = await rig.ui(TOK["bob"])
    await rig.proxy(TOK["ci"], "s1")
    s = rig.hub.sessions[("acme", "s1")]
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    p = s.pending["c1"]
    ui = rig.ui_obj(bob)
    rig.rewrite(without(rig.d, "operators", "bob"))                          # NO tick
    await rig.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "approve"}, ui)
    assert p.decision is None                                                 # not applied
    assert revoked_frames(bob)
    p.claim("deny", "cancelled")


async def test_a_decision_is_refused_if_the_file_changed_while_the_cache_still_holds_the_old_store(rig):
    """The reload must be part of the decision itself, not only of the timer."""
    alice = await rig.ui(TOK["alice"])
    await rig.proxy(TOK["ci"], "s1")
    s = rig.hub.sessions[("acme", "s1")]
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    rig.rewrite(edit(rig.d, "operators", "alice", role="viewer"))
    await rig.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "approve"},
                                  rig.ui_obj(alice))
    assert s.pending["c1"].decision is None and revoked_frames(alice)
    s.pending["c1"].claim("deny", "cancelled")


async def test_revoked_admin_cannot_add_a_standing_rule(rig, tmp_path, monkeypatch):
    pol = tmp_path / "pol.json"
    pol.write_text(json.dumps({"version": 1, "default": "ask", "rules": []}))
    rig.rewrite(data(acme_policy=pol))          # acme's OWN file: a SENTINEL_POLICY shared with globex is never writable (hub-scope)
    monkeypatch.setenv("SENTINEL_POLICY_WRITABLE", "1")
    alice = await rig.ui(TOK["alice"])
    await rig.proxy(TOK["ci"], "s1")
    s = rig.hub.sessions[("acme", "s1")]
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    req = {"event": "inbox_rule_request", "confirm": True, "session_id": "s1", "call_id": "c1", "verdict": "deny", "scope": "tool"}
    await rig.hub.handle_ui_frame(req, rig.ui_obj(alice))                    # control: a valid admin writes the rule
    await wait_for(lambda: any(e.get("event") == "inbox_rule_result" for e in alice.sent))
    assert [e["ok"] for e in alice.sent if e.get("event") == "inbox_rule_result"] == [True]
    before = pol.read_text()
    rig.rewrite(without(rig.d, "operators", "alice"))
    await rig.hub.handle_ui_frame({**req, "scope": "exact"}, rig.ui_obj(alice))
    await settle(50)
    assert pol.read_text() == before and revoked_frames(alice)
    s.pending["c1"].claim("deny", "cancelled")


async def test_valid_operator_still_decides_normally(rig):
    bob = await rig.ui(TOK["bob"])
    px = await rig.proxy(TOK["ci"], "s1")
    s = rig.hub.sessions[("acme", "s1")]
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    await rig.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "approve"},
                                  rig.ui_obj(bob))
    await wait_for(lambda: any(e.get("event") == "proxy_decision" for e in px.sent))
    assert [e["decision"] for e in px.sent if e.get("event") == "proxy_decision"] == ["approve"]
    assert not bob.closed


# ================================================================================================== 4. JWT expiry

class JwtWorld:
    """Hub with a JWT-enabled store (passed in directly) on a controllable wall clock."""

    def __init__(self, tmp_path):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pem = tmp_path / "k.pem"
        pem.write_bytes(self.key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
        d = edit(data(), "operators", "bob", jwt_sub="bob@sso")
        d["jwt"] = {"issuer": "https://sso", "audience": "sentinel", "algorithms": ["RS256"], "public_key_file": str(pem), "leeway_s": 0}
        self.wall = [1_700_000_000.0]
        self.ft = FakeTime()
        self.store = IdentityStore(d, clock=lambda: self.wall[0])
        self.hub = InboxHub(gate_timeout=30, monitor_factory=FakeMonitor, identity=self.store, notifier=FakeNotifier(),
                            clock=self.ft.clock, sleep=self.ft.sleep)

    def token(self, exp_in):
        return jwt.encode({"sub": "bob@sso", "iss": "https://sso", "aud": "sentinel", "exp": int(self.wall[0]) + exp_in}, self.key,
                          algorithm="RS256")


async def test_jwt_decision_after_exp_is_refused(tmp_path):
    w = JwtWorld(tmp_path)
    ws = FakeWS(headers={"authorization": "Bearer " + w.token(60)})
    t = asyncio.create_task(inbox_hub.serve_ui(w.hub, ws))
    await wait_for(lambda: len(ws.sent) >= 2)
    assert ws.sent[0]["event"] == "auth_ok"
    s = await w.hub.proxy_hello(FakePeer(), hello("s1"), w.store.authenticate("agent", TOK["ci"]))
    await w.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    w.wall[0] += 61                                                           # expired; the timer has NOT run
    ui = next(u for u in w.hub._uis if u.peer is ws)
    await w.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "approve"}, ui)
    assert s.pending["c1"].decision is None and revoked_frames(ws)
    s.pending["c1"].claim("deny", "cancelled")
    t.cancel()
    await asyncio.gather(t, return_exceptions=True)
    await w.hub.stop_identity_watch()


async def test_jwt_socket_is_closed_shortly_after_exp_by_the_timer(tmp_path, monkeypatch):
    monkeypatch.setenv("SENTINEL_IDENTITY_RELOAD_S", "0.05")
    w = JwtWorld(tmp_path)
    ws = FakeWS(headers={"authorization": "Bearer " + w.token(3)})
    t = asyncio.create_task(inbox_hub.serve_ui(w.hub, ws))
    await wait_for(lambda: len(ws.sent) >= 2)
    w.wall[0] += 2
    await asyncio.sleep(0.2)
    assert not ws.closed
    w.wall[0] += 2
    await wait_for(lambda: revoked_frames(ws), tries=400)
    t.cancel()
    await asyncio.gather(t, return_exceptions=True)
    await w.hub.stop_identity_watch()


# ================================================================================================== 5. unusable reloaded file: fail closed, recover

@pytest.mark.parametrize("bad", ["{broken", json.dumps({"version": 1, "tenants": {}, "operators": "x"}), "UNREADABLE"])
async def test_unusable_reloaded_file_fails_closed_and_recovers(rig, caplog, bad, monkeypatch):
    monkeypatch.setattr(inbox_hub, "IDENTITY_OUTAGE_CONFIRM_S", 0.05)
    bob = await rig.ui(TOK["bob"])
    px = await rig.proxy(TOK["ci"], "s1")
    caplog.set_level(logging.ERROR)
    if bad == "UNREADABLE":
        os.unlink(rig.path)
        os.mkdir(rig.path)                                                    # not a regular file
    else:
        write(rig.path, bad)
    await rig.tick()
    await wait_for(lambda: revoked_frames(bob) and px.closed, tries=600)     # still unusable on the confirming re-read
    assert px.closed_code == 1008
    assert rig.hub.identity is None and rig.hub.identity_broken and rig.hub.identity_mode
    errors = [r for r in caplog.records if r.levelname == "ERROR" and "SENTINEL_IDENTITY_FILE" in r.getMessage()]
    assert len(errors) == 1                                                   # loud, but once per outage (not every tick)
    await rig.tick()
    assert len([r for r in caplog.records if r.levelname == "ERROR" and "SENTINEL_IDENTITY_FILE" in r.getMessage()]) == 1
    ws = await rig.ui(TOK["alice"])
    assert ws.sent == [{"event": "auth_error", "reason": "unauthorized"}] and ws.closed_code == 1008
    px2 = await rig.proxy(TOK["ci"], "s2")
    assert px2.sent == [{"event": "hello_reject", "reason": "unauthorized"}]
    if bad == "UNREADABLE":
        os.rmdir(rig.path)
    write(rig.path, rig.d)                                                    # fixed: recovers on the next sign-in, no restart
    ws = await rig.ui(TOK["alice"])
    assert ws.sent[0]["event"] == "auth_ok"
    assert rig.hub.identity is not None and not rig.hub.identity_broken


async def test_broken_file_at_startup_recovers_when_fixed(tmp_path):
    r = FileRig(tmp_path)
    write(r.path, "{broken")
    await r.start()
    try:
        ws = await r.ui(TOK["alice"])
        assert ws.sent == [{"event": "auth_error", "reason": "unauthorized"}]
        write(r.path, r.d)
        await r.tick()
        assert r.hub.identity is not None and not r.hub.identity_broken
        ws = await r.ui(TOK["alice"])
        assert ws.sent[0]["event"] == "auth_ok"
    finally:
        await r.close()


# ================================================================================================== 6. legacy mode unchanged

async def test_legacy_mode_starts_no_watcher_and_has_no_identity(monkeypatch):
    hub = InboxHub(monitor_factory=FakeMonitor)
    await hub.setup_identity_from_env({"SENTINEL_WS_TOKEN": "legacy-token-xyz"})
    assert hub.identity is None and not hub.identity_broken and not hub.identity_mode
    assert hub._identity_task is None
    await hub.refresh_identity()                                              # a no-op
    assert hub.identity is None and not hub.identity_mode
    await hub.stop_identity_watch()


async def test_store_passed_in_directly_is_never_reloaded():
    st = IdentityStore(data())
    hub = InboxHub(monitor_factory=FakeMonitor, identity=st)
    await hub.refresh_identity()
    assert hub.identity is st and hub._identity_task is None


# ================================================================================================== review of the fix (D34 follow-up)

async def test_B1_agent_revoked_between_authentication_and_hello_gets_no_session(rig):
    pr = rig.hub.identity.authenticate("agent", TOK["ci"], remote="1.2.3.4")   # authenticated; its hello is still in flight
    rig.rewrite(without(rig.d, "agents", "ci-bot"))                          # NO tick: proxy_hello itself must re-check
    peer = FakePeer()
    s = await rig.hub.proxy_hello(peer, hello("s9"), pr)
    assert s is None and peer.sent == [{"event": "hello_reject", "reason": "unauthorized"}] and peer.closed
    assert ("acme", "s9") not in rig.hub.sessions


async def test_B1_agent_scope_narrowed_before_hello_is_forbidden(rig):
    pr = rig.hub.identity.authenticate("agent", TOK["ci"], remote="1.2.3.4")
    rig.rewrite(edit(rig.d, "agents", "ci-bot", servers=["git"]))
    peer = FakePeer()
    assert await rig.hub.proxy_hello(peer, hello("s9", servers=["fs"]), pr) is None
    assert peer.sent == [{"event": "hello_reject", "reason": "forbidden_server"}]
    peer2 = FakePeer()                                                        # still covered: accepted, with the NEW principal
    s = await rig.hub.proxy_hello(peer2, hello("s10", servers=["git"]), pr)
    assert s is not None and s.principal.servers == ("git",)


async def test_B1_operator_revoked_between_authentication_and_registration_gets_no_snapshot(rig):
    pr = rig.hub.identity.authenticate("operator", TOK["bob"], remote="1.2.3.4")
    rig.rewrite(without(rig.d, "operators", "bob"))
    peer = FakePeer()
    ui = await rig.hub.ui_connected(peer, pr)
    assert not peer.events("inbox_snapshot") and peer.sent == [{"event": "auth_error", "reason": "unauthorized"}] and peer.closed
    assert ui.revoked and ui not in rig.hub._uis


async def _auto_session(rig):
    pr = rig.hub.identity.authenticate("agent", TOK["ci"], remote="1.2.3.4")
    peer = FakePeer()
    s = await rig.hub.proxy_hello(peer, hello("s1"), pr)
    assert s is not None
    return s, peer


async def test_B2_a_marked_session_gets_no_approve_even_before_it_is_cut_off(rig):
    tl = Timeline()
    rig.hub.store = FakeStore(tl)
    s, peer = await _auto_session(rig)
    await rig.hub.handle_proxy_frame(s, call("c0", tool="read", auto=True))   # control: auto-approved while valid
    await wait_for(lambda: peer.events("proxy_decision"))
    assert peer.events("proxy_decision")[0]["decision"] == "approve"
    rig.rewrite(without(rig.d, "agents", "ci-bot"))
    await rig.hub._reload_identity()
    victims = rig.hub._recheck_identities()                                   # marked; _cut_off has NOT run
    assert [v[1] for v in victims] == [s] and s.revoked
    s.revoked = False                                                         # a frame already read from the socket still runs:
    s.starting.add("c1")
    s.reserve("c1")
    s.revoked = True
    await rig.hub._run_call(s, "c1", call("c1", tool="read", auto=True))
    assert [d["decision"] for d in peer.events("proxy_decision")] == ["approve"]   # nothing more reached the proxy
    decs = [e[3] for e in logged(rig.hub.store, "decision") if e[2] == "c1"]
    assert decs and decs[0]["decision"] == "deny" and decs[0]["reason"] == "disconnected"
    assert "c1" not in s.pending


async def test_B2_cut_offs_run_concurrently_and_survive_cancellation_of_the_caller(rig):
    tl = Timeline()
    rig.hub.store = FakeStore(tl)
    a, b = await rig.ui(TOK["alice"]), await rig.ui(TOK["bob"])
    for ws in (a, b):
        orig = ws.close

        async def slow(code=1000, _o=orig):
            await asyncio.sleep(0.3)
            await _o(code)
        ws.close = slow
    d = without(without(rig.d, "operators", "alice"), "operators", "bob")
    rig.rewrite(d)
    t0 = time.monotonic()
    task = asyncio.create_task(rig.hub.refresh_identity())
    await asyncio.sleep(0.05)
    task.cancel()                                                             # e.g. the sign-in that triggered it went away
    await asyncio.gather(task, return_exceptions=True)
    await wait_for(lambda: a.closed and b.closed, tries=400)
    assert time.monotonic() - t0 < 0.55                                       # concurrently, not 0.3 s after 0.3 s
    await wait_for(lambda: len(logged(rig.hub.store, "identity_revoked")) == 2)
    await rig.tick()
    await asyncio.sleep(0.1)
    assert sorted(e[3]["id"] for e in logged(rig.hub.store, "identity_revoked")) == ["alice", "bob"]   # exactly once each


async def test_transient_unreadable_file_does_not_log_everyone_out(rig, monkeypatch):
    monkeypatch.setattr(inbox_hub, "IDENTITY_OUTAGE_CONFIRM_S", 0.3)
    bob = await rig.ui(TOK["bob"])
    px = await rig.proxy(TOK["ci"], "s1")
    write(rig.path, '{"version": 1, "tenants": {"acme": {"na')               # half-written by a non-atomic editor
    await rig.tick()
    ws = await rig.ui(TOK["alice"])                                           # new sign-ins: refused at once
    assert ws.sent == [{"event": "auth_error", "reason": "unauthorized"}]
    write(rig.path, rig.d)                                                    # the editor finishes
    await asyncio.sleep(0.5)
    await settle(50)
    assert not bob.closed and not px.closed and rig.hub.identity is not None


async def test_decision_during_an_unconfirmed_outage_is_refused_without_logging_out(rig, monkeypatch):
    monkeypatch.setattr(inbox_hub, "IDENTITY_OUTAGE_CONFIRM_S", 5)
    bob = await rig.ui(TOK["bob"])
    s, _peer = await _auto_session(rig)
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    write(rig.path, "{broken")
    await rig.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "approve"},
                                  rig.ui_obj(bob))
    assert s.pending["c1"].decision is None and not bob.closed
    s.pending["c1"].claim("deny", "cancelled")


def test_jwt_key_file_replaced_drops_existing_jwt_principals(tmp_path):
    key, key2 = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
    pem = tmp_path / "k.pem"

    def put(k):
        pem.write_bytes(k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    put(key)
    d = edit(data(), "operators", "bob", jwt_sub="bob@sso")
    d["jwt"] = {"issuer": "https://sso", "audience": "sentinel", "algorithms": ["RS256"], "public_key_file": str(pem), "leeway_s": 0}
    st = IdentityStore(d)
    tok = jwt.encode({"sub": "bob@sso", "iss": "https://sso", "aud": "sentinel", "exp": int(time.time()) + 600}, key, algorithm="RS256")
    p = st.authenticate("operator", tok, remote="1.1.1.1")
    assert p is not None and st.current(p) == (p, "ok")
    put(key2)                                                                 # the compromised key is replaced
    assert st.current(p) == (None, "revoked")


async def test_rule_not_written_if_revoked_while_its_log_record_is_written(rig, tmp_path, monkeypatch):
    pol = tmp_path / "pol.json"
    pol.write_text(json.dumps({"version": 1, "default": "ask", "rules": []}))
    rig.rewrite(data(acme_policy=pol))          # acme's OWN file: a SENTINEL_POLICY shared with globex is never writable (hub-scope)
    monkeypatch.setenv("SENTINEL_POLICY_WRITABLE", "1")
    tl = Timeline()
    store = FakeStore(tl)
    orig_append = store.append

    def append(kind, **kw):
        if kind == "policy_rule_added":
            write(rig.path, without(rig.d, "operators", "alice"))            # revoked during the write-ahead append
        return orig_append(kind, **kw)
    store.append = append
    rig.hub.store = store
    alice = await rig.ui(TOK["alice"])
    s, _peer = await _auto_session(rig)
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    before = pol.read_text()
    await rig.hub.handle_ui_frame({"event": "inbox_rule_request", "confirm": True, "session_id": "s1", "call_id": "c1", "verdict": "deny",
                                   "scope": "tool"}, rig.ui_obj(alice))
    await settle(50)
    assert pol.read_text() == before and revoked_frames(alice)
    s.pending["c1"].claim("deny", "cancelled")


# ================================================================================================== second review (D34 follow-up 2)

async def test_transient_unreadable_jwt_key_file_does_not_cut_jwt_operators(tmp_path, monkeypatch):
    monkeypatch.setattr(inbox_hub, "IDENTITY_OUTAGE_CONFIRM_S", 0.3)
    w = JwtWorld(tmp_path)
    ws = FakeWS(headers={"authorization": "Bearer " + w.token(600)})
    t = asyncio.create_task(inbox_hub.serve_ui(w.hub, ws))
    await wait_for(lambda: len(ws.sent) >= 2)
    pem = tmp_path / "k.pem"
    good = pem.read_bytes()
    pem.write_bytes(good[:40])                                                # half-written by a non-atomic cp
    await w.hub.refresh_identity()
    await settle(50)
    assert not ws.closed
    pem.write_bytes(good)
    await asyncio.sleep(0.5)
    await w.hub.refresh_identity()
    await settle(50)
    assert not ws.closed
    pem.write_bytes(good[:40])                                                # and now it stays broken: cut off after confirmation
    await w.hub.refresh_identity()
    await wait_for(lambda: revoked_frames(ws), tries=600)
    t.cancel()
    await asyncio.gather(t, return_exceptions=True)
    await w.hub.stop_identity_watch()


async def test_key_file_is_never_read_on_the_event_loop(tmp_path, monkeypatch):
    import threading
    w = JwtWorld(tmp_path)
    on_loop = []
    orig = identity_mod._KeySource.get

    def spy(self, kid):
        on_loop.append(threading.current_thread() is threading.main_thread())
        return orig(self, kid)
    monkeypatch.setattr(identity_mod._KeySource, "get", spy)
    ws = FakeWS(headers={"authorization": "Bearer " + w.token(600)})
    t = asyncio.create_task(inbox_hub.serve_ui(w.hub, ws))
    await wait_for(lambda: len(ws.sent) >= 2)
    s = await w.hub.proxy_hello(FakePeer(), hello("s1"), w.store.authenticate("agent", TOK["ci"]))
    await w.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    await w.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "deny"},
                                next(u for u in w.hub._uis if u.peer is ws))
    await w.hub.refresh_identity()
    assert on_loop and not any(on_loop), on_loop                              # every read happened in a worker thread
    t.cancel()
    await asyncio.gather(t, return_exceptions=True)
    await w.hub.stop_identity_watch()


async def test_shutdown_waits_for_pending_cut_offs_so_their_audit_is_written(rig):
    rig.hub.store = FakeStore(Timeline())
    s, peer = await _auto_session(rig)
    orig = peer.close

    async def slow(code=1000):
        await asyncio.sleep(0.3)
        await orig(code)
    peer.close = slow
    rig.rewrite(without(rig.d, "agents", "ci-bot"))
    t = asyncio.create_task(rig.hub.refresh_identity())
    await wait_for(lambda: s.revoked)
    await rig.hub.stop_identity_watch()                                       # lifespan: then close_log
    assert [e[3]["id"] for e in logged(rig.hub.store, "identity_revoked")] == ["ci-bot"]
    assert s.closed
    await asyncio.gather(t, return_exceptions=True)


async def test_approve_claimed_just_before_the_agent_is_revoked_is_logged_as_not_delivered(rig):
    rig.hub.store = FakeStore(Timeline())
    bob = await rig.ui(TOK["bob"])
    s, peer = await _auto_session(rig)
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    await rig.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "approve"}, rig.ui_obj(bob))
    rig.hub._mark_session(s)                  # revoked (as a re-check marks it) before the approving task resumes: no await since the claim

    def outcome():
        dec = [e[3] for e in logged(rig.hub.store, "decision") if e[2] == "c1"]
        res = [e[3] for e in logged(rig.hub.store, "call_result") if e[2] == "c1"]
        return dec, res

    # wait for the audit record itself (it is written off the event loop, so a fixed number of loop turns is not enough under load)
    await wait_for(lambda: (lambda d, r: (d and d[0]["decision"] == "deny") or (r and r[0]["status"] == "not_delivered"))(*outcome()))
    await settle(100)
    assert not [m for m in peer.sent if m.get("event") == "proxy_decision" and m.get("decision") == "approve"]
    dec, res = outcome()
    assert (dec and dec[0]["decision"] == "deny") or (res and res[0]["status"] == "not_delivered"), (dec, res)


async def test_approve_logged_then_agent_revoked_before_the_reply_gets_a_compensating_record(rig):
    store = FakeStore(Timeline())
    orig = store.append

    def append(kind, **kw):
        ev = orig(kind, **kw)
        if kind == "decision" and (kw.get("payload") or {}).get("decision") == "approve":
            rig.write_now = True
            rig.rewrite(without(rig.d, "agents", "ci-bot"))
            rig.hub._mark_session(rig.hub.sessions[("acme", "s1")])           # revoked while the approve record was being written
        return ev
    store.append = append
    rig.hub.store = store
    bob = await rig.ui(TOK["bob"])
    s, peer = await _auto_session(rig)
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    await rig.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "approve"}, rig.ui_obj(bob))
    await wait_for(lambda: any(e[2] == "c1" for e in logged(store, "call_result")))
    res = [e[3] for e in logged(store, "call_result") if e[2] == "c1"]
    assert res == [{"status": "not_delivered", "reason": "agent_revoked"}]
    assert not [m for m in peer.sent if m.get("event") == "proxy_decision" and m.get("decision") == "approve"]


async def test_decision_refused_during_an_unconfirmed_outage_tells_the_operator(rig, monkeypatch):
    monkeypatch.setattr(inbox_hub, "IDENTITY_OUTAGE_CONFIRM_S", 5)
    bob = await rig.ui(TOK["bob"])
    s, _peer = await _auto_session(rig)
    await rig.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)
    write(rig.path, "{broken")
    await rig.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "approve"}, rig.ui_obj(bob))
    await settle(20)
    assert {"event": "inbox_forbidden", "action": "decide", "reason": "identity_unavailable"} in bob.sent
    assert s.pending["c1"].decision is None and not bob.closed
    s.pending["c1"].claim("deny", "cancelled")


# ================================================================================================== final review (D34 follow-up 3)

async def test_any_exception_reading_the_jwt_key_counts_as_unusable_never_as_the_stale_ok(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(inbox_hub, "IDENTITY_OUTAGE_CONFIRM_S", 5)
    w = JwtWorld(tmp_path)
    ws = FakeWS(headers={"authorization": "Bearer " + w.token(600)})
    t = asyncio.create_task(inbox_hub.serve_ui(w.hub, ws))
    await wait_for(lambda: len(ws.sent) >= 2)
    s = await w.hub.proxy_hello(FakePeer(), hello("s1"), w.store.authenticate("agent", TOK["ci"]))
    await w.hub.handle_proxy_frame(s, call("c1"))
    await wait_for(lambda: "c1" in s.pending)

    def boom(self, kid):
        raise RuntimeError("key source exploded")
    monkeypatch.setattr(identity_mod._KeySource, "get", boom)
    assert w.store.refresh_key_state() == "unavailable"                       # the cached state is not left at "ok"
    caplog.set_level(logging.WARNING)
    await w.hub.handle_ui_frame({"event": "inbox_decision", "session_id": "s1", "call_id": "c1", "decision": "approve"},
                                next(u for u in w.hub._uis if u.peer is ws))
    assert s.pending["c1"].decision is None                                   # fails closed: not applied
    assert {"event": "inbox_forbidden", "action": "decide", "reason": "identity_unavailable"} in ws.sent
    assert any("key" in r.getMessage().lower() for r in caplog.records)
    s.pending["c1"].claim("deny", "cancelled")
    t.cancel()
    await asyncio.gather(t, return_exceptions=True)
    await w.hub.stop_identity_watch()
