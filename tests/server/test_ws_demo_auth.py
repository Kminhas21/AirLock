"""/ws (the built-in demo agent) access control in every mode (review B6).

identity mode (SENTINEL_IDENTITY_FILE): an authenticated OPERATOR with role approver or admin, credential in the Authorization
header or an {"event":"auth"} first frame (the same mechanism, throttle and audit as /inbox/ws); never ?token=.
legacy mode (SENTINEL_WS_TOKEN only): ?token= as before.  neither: open (local development only) with a loud warning.
"""
import json
import logging

import pytest
from starlette.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import auth
import identity as identity_mod
import inbox_hub
import live_drift
import main
import policy as policy_mod
import proposal_monitor
from inbox_hub import InboxHub
from test_inbox_eventlog import FakeStore, Timeline, logged
from test_inbox_identity import TOK, data

START = {"event": "start_task", "task": "t", "scenario": "aligned", "mode": "replay"}


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for k in ("SENTINEL_POLICY", "SENTINEL_EVENT_LOG", "SENTINEL_IDENTITY_FILE", "SENTINEL_WS_TOKEN", "SENTINEL_ALLOWED_ORIGINS"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SENTINEL_EMBEDDER", "stub")
    monkeypatch.delenv("SENTINEL_MONITOR", raising=False)
    policy_mod._reset_policy_cache()
    identity_mod._reset_cache()
    live_drift._reset_embedder_cache()
    proposal_monitor._reset_factory_cache()
    yield
    policy_mod._reset_policy_cache()
    identity_mod._reset_cache()
    live_drift._reset_embedder_cache()
    proposal_monitor._reset_factory_cache()


@pytest.fixture
def runs(monkeypatch):
    """Replaces the replay / agent loop: records every session that actually RAN, and ends it with session_complete."""
    calls = []

    async def fake_replay(ws, scenario):
        calls.append(("replay", scenario))
        await ws.send_json({"event": "session_complete", "reason": "done", "message": "ok"})

    async def fake_loop(websocket, **kw):
        calls.append(("live", kw.get("task")))
        await websocket.send_json({"event": "session_complete", "reason": "done", "message": "ok"})

    monkeypatch.setattr(main, "run_replay", fake_replay)
    monkeypatch.setattr(main, "run_agent_loop", fake_loop)
    monkeypatch.setattr(main, "get_client", lambda key: (object(), "fake-model"))
    return calls


def _identity_client(monkeypatch, tmp_path, store=None):
    f = tmp_path / "identity.json"
    f.write_text(json.dumps(data()))
    monkeypatch.setenv("SENTINEL_IDENTITY_FILE", str(f))
    hub = InboxHub(gate_timeout=30, store=store)
    monkeypatch.setattr(main, "inbox_hub", hub)
    return TestClient(main.app)


@pytest.fixture
def idc(monkeypatch, tmp_path):
    with _identity_client(monkeypatch, tmp_path) as c:
        yield c


def hdr(name):
    return {"authorization": "Bearer " + TOK[name]}


def refused(ws, reason):
    assert ws.receive_json() == {"event": "auth_error", "reason": reason}
    with pytest.raises(WebSocketDisconnect) as ei:
        ws.receive_json()
    assert ei.value.code == 1008


# ------------------------------------------------------------------ identity mode
def test_identity_no_credential_start_task_first_is_refused_before_the_agent_runs(idc, runs):
    with idc.websocket_connect("/ws") as ws:
        ws.send_json(START)
        refused(ws, "unauthorized")
    assert runs == []


def test_identity_no_credential_silence_times_out_with_1008(idc, runs, monkeypatch):
    monkeypatch.setattr(inbox_hub, "AUTH_FRAME_TIMEOUT_S", 0.2)
    with pytest.raises(WebSocketDisconnect) as ei:
        with idc.websocket_connect("/ws") as ws:
            ws.receive_json()
    assert ei.value.code == 1008 and runs == []


def test_identity_query_token_is_never_a_credential(idc, runs, monkeypatch):
    monkeypatch.setattr(inbox_hub, "AUTH_FRAME_TIMEOUT_S", 0.2)
    with idc.websocket_connect("/ws?token=" + TOK["alice"]) as ws:
        ws.send_json(START)
        refused(ws, "unauthorized")
    assert runs == []


def test_identity_viewer_is_refused(idc, runs):
    with idc.websocket_connect("/ws", headers=hdr("carol")) as ws:
        refused(ws, "forbidden")
    with idc.websocket_connect("/ws") as ws:
        ws.send_json({"event": "auth", "token": TOK["carol"]})
        refused(ws, "forbidden")
    assert runs == []


def test_identity_agent_token_is_not_an_operator(idc, runs):
    with idc.websocket_connect("/ws", headers=hdr("ci")) as ws:
        refused(ws, "unauthorized")
    assert runs == []


@pytest.mark.parametrize("who", ["bob", "alice"])          # bob: approver WITH a servers allowlist; alice: admin
def test_identity_approver_and_admin_run_via_first_frame(idc, runs, who):
    with idc.websocket_connect("/ws") as ws:
        ws.send_json({"event": "auth", "token": TOK[who]})
        ok = ws.receive_json()
        assert ok["event"] == "auth_ok" and ok["principal"]["id"] == who
        ws.send_json(START)
        assert ws.receive_json()["event"] == "session_complete"
    assert runs == [("replay", "aligned")]


def test_identity_admin_runs_live_via_header(idc, runs):
    with idc.websocket_connect("/ws", headers=hdr("alice")) as ws:
        assert ws.receive_json()["event"] == "auth_ok"
        ws.send_json({**START, "mode": "live", "task": "summarize"})
        assert ws.receive_json()["event"] == "session_complete"
    assert runs == [("live", "summarize")]


def test_identity_origin_allow_list_still_applies(idc, runs):
    with pytest.raises(WebSocketDisconnect) as ei:
        with idc.websocket_connect("/ws", headers={**hdr("alice"), "origin": "http://evil.example"}) as ws:
            ws.receive_json()
    assert ei.value.code == 1008 and runs == []


def test_identity_bad_token_refused_throttled_and_audited(monkeypatch, tmp_path, runs):
    st = FakeStore(Timeline())
    with _identity_client(monkeypatch, tmp_path, store=st) as c:
        for i in range(5):
            with c.websocket_connect("/ws") as ws:
                ws.send_json({"event": "auth", "token": f"bad-{i}"})
                refused(ws, "unauthorized")
        with c.websocket_connect("/ws", headers=hdr("alice")) as ws:       # even the right token: throttled (shared with /inbox/ws)
            refused(ws, "throttled")
        with c.websocket_connect("/inbox/ws", headers=hdr("alice")) as ui:
            assert ui.receive_json() == {"event": "auth_error", "reason": "throttled"}
    assert runs == []
    ev = logged(st, "auth_failed")
    assert len(ev) >= 1 and ev[0][3]["kind"] == "operator" and "bad-0" not in json.dumps(ev)


def test_identity_viewer_refusal_is_audited(monkeypatch, tmp_path, runs):
    st = FakeStore(Timeline())
    with _identity_client(monkeypatch, tmp_path, store=st) as c:
        with c.websocket_connect("/ws", headers=hdr("carol")) as ws:
            refused(ws, "forbidden")
    ev = logged(st, "auth_failed")
    assert [e[3]["reason"] for e in ev] == ["forbidden"]


def test_identity_unusable_file_refuses_ws(monkeypatch, tmp_path, runs):
    f = tmp_path / "identity.json"
    f.write_text("{nope")
    monkeypatch.setenv("SENTINEL_IDENTITY_FILE", str(f))
    monkeypatch.setattr(main, "inbox_hub", InboxHub(gate_timeout=30))
    with TestClient(main.app) as c:
        with c.websocket_connect("/ws", headers=hdr("alice")) as ws:
            refused(ws, "unauthorized")
    assert runs == []


def test_identity_wins_over_a_legacy_token(monkeypatch, tmp_path, runs):
    monkeypatch.setenv("SENTINEL_WS_TOKEN", "legacy-token")
    with _identity_client(monkeypatch, tmp_path) as c:
        with c.websocket_connect("/ws?token=legacy-token") as ws:
            ws.send_json(START)
            refused(ws, "unauthorized")
    assert runs == []


# ------------------------------------------------------------------ legacy token mode (unchanged)
@pytest.fixture
def legacy(monkeypatch):
    monkeypatch.setenv("SENTINEL_WS_TOKEN", "legacy-token")
    monkeypatch.setattr(main, "inbox_hub", InboxHub(gate_timeout=30))
    with TestClient(main.app) as c:
        yield c


def test_legacy_requires_the_token(legacy, runs):
    for path in ("/ws", "/ws?token=nope"):
        with pytest.raises(WebSocketDisconnect) as ei:
            with legacy.websocket_connect(path) as ws:
                ws.receive_json()
        assert ei.value.code == 1008
    assert runs == []


def test_legacy_right_token_runs_without_an_auth_frame(legacy, runs):
    with legacy.websocket_connect("/ws?token=legacy-token") as ws:
        ws.send_json(START)
        assert ws.receive_json()["event"] == "session_complete"
    assert runs == [("replay", "aligned")]


# ------------------------------------------------------------------ neither (local development only)
@pytest.fixture
def open_client(monkeypatch):
    monkeypatch.setattr(main, "inbox_hub", InboxHub(gate_timeout=30))
    monkeypatch.setattr(main, "_warned_open_ws", False)
    with TestClient(main.app) as c:
        yield c


def test_open_mode_runs_and_warns_loudly(open_client, runs, caplog):
    with caplog.at_level(logging.WARNING, logger="main"):
        with open_client.websocket_connect("/ws") as ws:
            ws.send_json(START)
            assert ws.receive_json()["event"] == "session_complete"
    assert runs == [("replay", "aligned")]
    assert any("UNAUTHENTICATED" in r.getMessage() for r in caplog.records)


def test_open_mode_tolerates_a_leading_auth_frame(open_client, runs):
    """The UI sends a stored Inbox credential first whenever it has one; outside identity mode that frame is skipped."""
    with open_client.websocket_connect("/ws") as ws:
        ws.send_json({"event": "auth", "token": "whatever"})
        ws.send_json(START)
        assert ws.receive_json()["event"] == "session_complete"
    assert runs == [("replay", "aligned")]


def test_open_mode_inbox_still_refuses(open_client):
    with pytest.raises(WebSocketDisconnect):
        with open_client.websocket_connect("/inbox/ws") as ws:
            ws.receive_json()


# ------------------------------------------------------------------ ?token= never reaches a log line
@pytest.mark.parametrize("raw,clean", [
    ("/ws?token=s3cret", "/ws?token=[redacted]"),
    ("/inbox/ws?a=1&token=s3cret&b=2", "/inbox/ws?a=1&token=[redacted]&b=2"),
    ("/health?token=x%20y", "/health?token=[redacted]"),
    ("/ws", "/ws"),
    ("/ws?mytoken=keep", "/ws?mytoken=keep"),
    # percent-encoded keys: Starlette decodes the key, so these ARE the token (review should-fix A)
    ("/ws?%74oken=abc", "/ws?token=[redacted]"),
    ("/ws?tok%65n=abc&x=1", "/ws?token=[redacted]&x=1"),
    ("/ws?%54oken=keep", "/ws?%54oken=keep"),                       # 'Token' is not 'token' for Starlette either
    ("/ws?x=1&token%3Dabc", "/ws?x=1&token=[redacted]"),            # no raw '=': the whole segment is redacted
    ("/ws?tok%2565n=keep", "/ws?tok%2565n=keep"),                   # decoded once by Starlette: 'tok%65n', not a token
    ('1.2.3.4 - "WebSocket /ws?%74oken=s3cret" 403', '1.2.3.4 - "WebSocket /ws?token=[redacted]" 403'),
])
def test_redact_query_token(raw, clean):
    assert auth.redact_query_token(raw) == clean


@pytest.mark.parametrize("query", ["token=s3cret", "%74oken=s3cret", "tok%65n=s3cret", "%74%6F%6B%65%6E=s3cret"])
def test_every_spelling_starlette_accepts_as_the_token_is_redacted(query):
    from starlette.datastructures import QueryParams
    assert QueryParams(query).get("token") == "s3cret"                # Starlette reads it as the token ...
    assert "s3cret" not in auth.redact_query_token("/ws?" + query)    # ... so the log line must not show it


@pytest.mark.parametrize("name", ["uvicorn.access", "uvicorn.error"])
def test_uvicorn_loggers_redact_the_token(name):
    rec = logging.LogRecord(name, logging.INFO, __file__, 1, '%s - "WebSocket %s" [accepted]', ("1.2.3.4:5", "/ws?token=s3cret"), None)
    for f in logging.getLogger(name).filters:
        f.filter(rec)
    assert "s3cret" not in rec.getMessage() and "token=[redacted]" in rec.getMessage()
