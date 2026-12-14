"""An OPEN identity-mode /ws (demo agent) socket follows the identity file like an Inbox operator socket (ws-revocation, DECISIONS
"D-NEXT ws-revocation", extends D34 and D36).

D36 made /ws require a signed-in approver/admin; D34 re-checks every open Inbox and proxy socket on every reload. A running demo session
was not tracked by the hub, so revoking its operator (or downgrading them to viewer, or the identity file becoming unusable past the
outage confirmation) left the demo agent running on the server's model key. Now the hub registers the socket with its principal
(inbox_hub.serve_demo) and the D34 re-check applies the same rule as for an Inbox operator: anything other than the SAME principal stops
the session, sends auth_error {reason: unauthorized} then closes 1008, and writes identity_revoked. Legacy / open modes are unchanged."""
import asyncio
import json

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import inbox_hub
import main
from identity import hash_token
from inbox_hub import InboxHub
from test_identity_reload import NEW_TOK, FileRig, edit, rig, without, write  # noqa: F401  (rig: fixture)
from test_inbox_eventlog import FakeStore, Timeline, logged
from test_inbox_hub import settle, wait_for
from test_inbox_identity import TOK, FakeWS, _clean, data  # noqa: F401  (_clean: autouse env/cache reset)

REVOKED = {"event": "auth_error", "reason": "unauthorized"}


class Demo:
    """One /ws demo-agent session driven through inbox_hub.serve_demo with a session that runs until it is stopped."""

    def __init__(self, hub, token):
        self.hub = hub
        self.ws = FakeWS(headers={"authorization": f"Bearer {token}"})
        self.principal = hub.identity.authenticate("operator", token, remote="1.2.3.4")
        assert self.principal is not None
        self.started = asyncio.Event()
        self.cancelled = False
        self.finish = asyncio.Event()
        self.task = None
        self.unwind_s = 0.0

    async def _session(self):
        self.started.set()
        try:
            await self.finish.wait()                       # a demo agent waiting at its human gate, or still calling the model
            await self.ws.send_json({"event": "session_complete", "reason": "done", "message": "ok"})
        except asyncio.CancelledError:
            self.cancelled = True
            if self.unwind_s:
                await asyncio.sleep(self.unwind_s)
                await self.ws.send_json({"event": "late"})
            raise

    async def start(self, wait=True):
        self.task = asyncio.create_task(inbox_hub.serve_demo(self.hub, self.ws, self.principal, self._session))
        if wait:
            await asyncio.wait_for(self.started.wait(), 10)
        return self

    def registered(self):
        return any(d.peer is self.ws for d in self.hub._demos)

    def revoked_frames(self):
        return self.ws.closed and self.ws.closed_code == 1008 and self.ws.sent[-1] == REVOKED

    async def stop(self):
        if self.task is not None:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)


@pytest.fixture
async def demos(rig):
    made = []

    async def make(token, **kw):
        d = await Demo(rig.hub, token).start(**kw)
        made.append(d)
        return d
    yield make
    for d in made:
        await d.stop()


# ================================================================================================== hub level (serve_demo)

async def test_a_running_demo_session_is_registered_and_unregistered_when_it_ends(rig, demos):
    d = await demos(TOK["bob"])
    assert d.registered()
    d.finish.set()
    await asyncio.wait_for(d.task, 10)
    assert not d.registered() and not d.cancelled and not d.ws.closed            # the endpoint closes it, normally (1000)


async def test_revoked_operator_stops_the_running_demo_agent_and_closes_its_socket(rig, demos):
    rig.hub.store = FakeStore(Timeline())
    d = await demos(TOK["bob"])
    rig.rewrite(without(rig.d, "operators", "bob"))
    await rig.tick()
    await wait_for(d.revoked_frames)
    assert d.cancelled                                                        # the session itself was stopped, not only the socket
    await asyncio.wait_for(d.task, 10)
    assert not d.registered()
    ev = logged(rig.hub.store, "identity_revoked")
    assert [(e[1], e[2], e[3]) for e in ev] == [
        (None, None, {"kind": "operator", "id": "bob", "tenant": "acme", "reason": "revoked", "socket": "demo"})]
    blob = json.dumps(rig.hub.store.events)
    assert TOK["bob"] not in blob and hash_token(TOK["bob"]) not in blob


async def test_session_is_stopped_before_the_revocation_frame_is_sent(rig, demos):
    """Nothing the demo agent sends can follow the auth_error: the hub waits for the stopped session to unwind (here it still writes
    while unwinding, as a model call or a gate does) before it writes the revocation frame and closes."""
    d = Demo(rig.hub, TOK["bob"])
    d.unwind_s = 0.1
    await d.start()
    try:
        rig.rewrite(without(rig.d, "operators", "bob"))
        await rig.tick()
        await wait_for(d.revoked_frames)
        assert d.ws.sent == [{"event": "late"}, REVOKED]
    finally:
        await d.stop()


@pytest.mark.parametrize("change,why", [
    ({"role": "viewer"}, "changed"),                 # downgraded: can no longer run the demo agent
    ({"role": "admin", "servers": None}, "changed"),  # any other principal (as for the Inbox): sign in again
    ({"tenant": "globex"}, "changed"),
    ({"token_sha256": hash_token(NEW_TOK)}, "revoked"),   # rotated
])
async def test_changed_or_rotated_operator_stops_the_demo_agent(rig, demos, change, why):
    rig.hub.store = FakeStore(Timeline())
    d = await demos(TOK["bob"])
    rig.rewrite(edit(rig.d, "operators", "bob", **change))
    await rig.tick()
    await wait_for(d.revoked_frames)
    assert d.cancelled and not d.registered()
    assert [e[3]["reason"] for e in logged(rig.hub.store, "identity_revoked")] == [why]


async def test_unrelated_change_keeps_the_demo_agent_running(rig, demos):
    d = await demos(TOK["bob"])
    a = await demos(TOK["alice"])
    rig.rewrite(without(rig.d, "operators", "carol"))
    await rig.tick()
    await settle(50)
    assert not d.ws.closed and not a.ws.closed and not d.cancelled and d.registered() and a.registered()


async def test_only_the_revoked_operators_demo_session_is_stopped(rig, demos):
    d = await demos(TOK["bob"])
    a = await demos(TOK["alice"])
    rig.rewrite(without(rig.d, "operators", "bob"))
    await rig.tick()
    await wait_for(d.revoked_frames)
    assert not a.ws.closed and not a.cancelled and a.registered()


async def test_operator_revoked_between_authentication_and_registration_never_runs_the_demo_agent(rig):
    d = Demo(rig.hub, TOK["bob"])
    rig.rewrite(without(rig.d, "operators", "bob"))
    await d.start(wait=False)
    await asyncio.wait_for(d.task, 10)
    assert not d.started.is_set() and d.ws.sent == [REVOKED] and d.ws.closed_code == 1008 and not d.registered()


async def test_timer_alone_stops_the_demo_agent(tmp_path):
    r = await FileRig(tmp_path, interval="0.05").start()
    d = await Demo(r.hub, TOK["bob"]).start()
    try:
        r.rewrite(without(r.d, "operators", "bob"))
        await wait_for(d.revoked_frames)                                      # nobody signs in or decides: the timer does it
        assert d.cancelled
    finally:
        await d.stop()
        await r.close()


async def test_transient_unusable_file_does_not_stop_the_demo_agent(rig, demos, monkeypatch):
    monkeypatch.setattr(inbox_hub, "IDENTITY_OUTAGE_CONFIRM_S", 0.3)
    d = await demos(TOK["bob"])
    write(rig.path, '{"version": 1, "tenants": {"acme": {"na')               # half-written by a non-atomic editor
    await rig.tick()
    write(rig.path, rig.d)                                                    # the editor finishes
    await asyncio.sleep(0.5)
    await settle(50)
    assert not d.ws.closed and not d.cancelled and d.registered()


async def test_confirmed_outage_stops_the_demo_agent(rig, demos, monkeypatch):
    """Only a demo socket is open: the confirming re-read must still be scheduled (it is what cuts the socket off, not the next tick)."""
    monkeypatch.setattr(inbox_hub, "IDENTITY_OUTAGE_CONFIRM_S", 0.05)
    rig.hub.store = FakeStore(Timeline())
    d = await demos(TOK["bob"])
    assert not rig.hub._uis and not rig.hub.sessions
    write(rig.path, "{broken")
    await rig.tick()
    assert not d.ws.closed                                                    # not yet: wait for the confirming re-read
    await wait_for(d.revoked_frames, tries=600)
    assert d.cancelled
    assert [e[3]["reason"] for e in logged(rig.hub.store, "identity_revoked")] == ["identity_unavailable"]


# ================================================================================================== app level (/ws through main)

@pytest.fixture
def held(monkeypatch):
    """Replaces the replay with a session that runs until cancelled (a demo agent waiting at its gate); records what happened."""
    state = {"started": 0, "cancelled": 0}

    async def fake_replay(ws, scenario):
        state["started"] += 1
        await ws.send_json({"event": "reasoning", "node_id": "r1", "content": "thinking", "timestamp": "t"})
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            state["cancelled"] += 1
            raise

    monkeypatch.setattr(main, "run_replay", fake_replay)
    return state


START = {"event": "start_task", "task": "t", "scenario": "aligned", "mode": "replay"}


def _client(monkeypatch, tmp_path, store=None):
    f = tmp_path / "identity.json"
    write(f, data())
    monkeypatch.setenv("SENTINEL_IDENTITY_FILE", str(f))
    monkeypatch.setenv("SENTINEL_IDENTITY_RELOAD_S", "0.05")
    hub = InboxHub(gate_timeout=30, store=store)
    monkeypatch.setattr(main, "inbox_hub", hub)
    return f, hub, TestClient(main.app)


def _wait(pred, s=10.0):
    import time
    t0 = time.monotonic()
    while time.monotonic() - t0 < s:
        if pred():
            return
        time.sleep(0.01)
    raise AssertionError("condition never became true")


@pytest.mark.parametrize("change", ["revoke", "viewer"])
def test_ws_session_of_a_revoked_or_downgraded_operator_is_stopped_and_closed(monkeypatch, tmp_path, held, change):
    st = FakeStore(Timeline())
    f, hub, client = _client(monkeypatch, tmp_path, store=st)
    with client as c:
        with c.websocket_connect("/ws", headers={"authorization": "Bearer " + TOK["bob"]}) as ws:
            assert ws.receive_json()["event"] == "auth_ok"
            ws.send_json(START)
            assert ws.receive_json()["event"] == "reasoning"
            assert len(hub._demos) == 1 and hub._demos[0].principal.id == "bob"
            write(f, without(data(), "operators", "bob") if change == "revoke" else edit(data(), "operators", "bob", role="viewer"))
            assert ws.receive_json() == REVOKED
            with pytest.raises(WebSocketDisconnect) as ei:
                ws.receive_json()
            assert ei.value.code == 1008
        _wait(lambda: held["cancelled"] == 1 and not hub._demos)
    ev = logged(st, "identity_revoked")
    assert [e[3] for e in ev] == [{"kind": "operator", "id": "bob", "tenant": "acme",
                                   "reason": "revoked" if change == "revoke" else "changed", "socket": "demo"}]


def test_ws_session_kept_while_the_operator_is_unchanged_and_unregistered_after(monkeypatch, tmp_path, held):
    f, hub, client = _client(monkeypatch, tmp_path)
    with client as c:
        with c.websocket_connect("/ws", headers={"authorization": "Bearer " + TOK["alice"]}) as ws:
            assert ws.receive_json()["event"] == "auth_ok"
            ws.send_json(START)
            assert ws.receive_json()["event"] == "reasoning"
            write(f, without(data(), "operators", "bob"))                     # someone else revoked
            import time
            time.sleep(0.4)                                                   # several timer ticks
            assert len(hub._demos) == 1 and held["cancelled"] == 0
        _wait(lambda: not hub._demos)


def test_legacy_mode_ws_sessions_are_not_tracked(monkeypatch, held):
    monkeypatch.setenv("SENTINEL_WS_TOKEN", "legacy-token")
    hub = InboxHub(gate_timeout=30)
    monkeypatch.setattr(main, "inbox_hub", hub)
    with TestClient(main.app) as c:
        with c.websocket_connect("/ws?token=legacy-token") as ws:
            ws.send_json(START)
            assert ws.receive_json()["event"] == "reasoning"
            assert hub._demos == [] and not hub.identity_mode
