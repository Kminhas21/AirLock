"""/health tells the truth (review B10): "ok" only when the hub can accept AND decide sessions; "degraded" (HTTP 200) when it
still serves but something important is off; "unavailable" (HTTP 503) when it cannot accept a proxy session at all.
The status table lives in server/health_view.py (health_status) and DECISIONS.md."""
import json

import httpx
import pytest
from starlette.testclient import TestClient

import eventlog
import health_view as hv
import live_drift
import main
import policy as policy_mod
import proposal_monitor
from inbox_hub import InboxHub

TOKEN = "t0ken-health"
KEY = "k" * 24


# ------------------------------------------------------------------ the pure status computation
def st(**kw):
    base = dict(monitor="action_sim", requested_monitor="action_sim", embedder="minilm", requested_embedder="minilm")
    return hv.health_status(**{**base, **kw})


def test_all_good_is_ok_with_no_reasons():
    assert st() == ("ok", [])
    assert st(identity_usable=True, event_log_ok=True, policy_usable=True, tenant_policies_usable=True) == ("ok", [])


def test_explicit_rules_and_stub_are_what_was_asked_so_ok():
    assert st(monitor="rules", requested_monitor="rules", embedder="stub", requested_embedder="stub") == ("ok", [])


@pytest.mark.parametrize("kw,reason", [
    ({"event_log_ok": False}, "event_log_unavailable"),
    ({"identity_usable": False}, "identity_unusable"),
    # the last append failed: every hello and every approval fails closed (log_unavailable) until a write succeeds again
    ({"event_log_ok": True, "event_log_write_failed": True}, "event_log_write_failed"),
])
def test_unavailable_conditions(kw, reason):
    assert st(**kw) == ("unavailable", [reason])


@pytest.mark.parametrize("kw,reason", [
    ({"monitor": "rules"}, "monitor_fallback"),                                     # action_sim asked, rules running
    ({"embedder": "stub"}, "embedder_fallback"),                                    # minilm asked, stub running
    ({"embedder": "none"}, "embedder_fallback"),
    ({"requested_embedder": "bogus", "embedder": "stub"}, "embedder_fallback"),     # unknown choice -> stub
    ({"policy_usable": False}, "policy_unusable"),
    ({"tenant_policies_usable": False}, "tenant_policy_unusable"),
    ({"credentials_configured": False}, "no_credentials"),                         # inbox + proxy sockets refuse everyone
])
def test_degraded_conditions(kw, reason):
    assert st(**kw) == ("degraded", [reason])


def test_unavailable_wins_and_every_reason_is_listed_unavailable_first():
    status, reasons = st(monitor="rules", embedder="stub", policy_usable=False, event_log_ok=False, identity_usable=False)
    assert status == "unavailable"
    assert reasons[:2] == ["identity_unusable", "event_log_unavailable"]
    assert set(reasons[2:]) == {"monitor_fallback", "embedder_fallback", "policy_unusable"}


def test_not_configured_is_never_a_problem():
    assert st(identity_usable=None, event_log_ok=None, policy_usable=None, tenant_policies_usable=None) == ("ok", [])
    assert st(credentials_configured=True) == ("ok", [])


def test_http_code():
    assert hv.http_status("ok") == 200 and hv.http_status("degraded") == 200 and hv.http_status("unavailable") == 503


# ------------------------------------------------------------------ the endpoint, for real (lifespan runs)
@pytest.fixture
def env(monkeypatch):
    for k in ("SENTINEL_POLICY", "SENTINEL_REGISTRY", "SENTINEL_EVENT_LOG", "SENTINEL_LOG_KEY", "SENTINEL_LOG_ANCHOR",
              "SENTINEL_IDENTITY_FILE", "SENTINEL_HEALTH_DETAIL"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SENTINEL_WS_TOKEN", TOKEN)
    monkeypatch.setenv("SENTINEL_EMBEDDER", "stub")          # explicitly asked for: not a fallback
    monkeypatch.setenv("SENTINEL_MONITOR", "rules")
    live_drift._reset_embedder_cache()
    proposal_monitor._reset_factory_cache()
    policy_mod._reset_policy_cache()
    monkeypatch.setattr(main, "inbox_hub", InboxHub(gate_timeout=30))
    yield monkeypatch
    live_drift._reset_embedder_cache()
    proposal_monitor._reset_factory_cache()
    policy_mod._reset_policy_cache()


def _get(c, detail=False):
    return c.get("/health", params={"token": TOKEN} if detail else None)


def test_app_ok_baseline(env):
    with TestClient(main.app) as c:
        r = _get(c)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok" and body["reasons"] == []
    assert body["monitor"] == "rules" and body["embedder"] == "stub"          # existing fields kept


def test_app_event_log_that_does_not_open_is_unavailable_503_and_sessions_are_refused(env, tmp_path):
    db = tmp_path / "events.db"
    db.write_bytes(b"this is not a sqlite database at all" * 20)
    env.setenv("SENTINEL_EVENT_LOG", str(db))
    with TestClient(main.app) as c:
        with c.websocket_connect("/proxy/ws?token=" + TOKEN) as proxy:      # the truth /health must match
            proxy.send_json({"event": "proxy_hello", "session_id": "s1", "servers": ["fs"], "auto_approve": []})
            assert proxy.receive_json() == {"event": "hello_reject", "reason": "log_unavailable"}
        pub, det = _get(c), _get(c, detail=True)
    assert pub.status_code == 503 and det.status_code == 503
    assert pub.json()["status"] == "unavailable" and pub.json()["reasons"] == ["event_log_unavailable"]
    assert pub.json()["event_log"]["ok"] is False
    assert str(tmp_path) not in pub.text                                     # the public view never shows the path
    assert det.json()["event_log"]["path"] == str(db) and det.json()["reasons"] == ["event_log_unavailable"]


def test_app_event_log_under_a_changed_key_is_unavailable(env, tmp_path):
    db = tmp_path / "events.db"
    store = eventlog.EventStore(str(db), key=KEY.encode())
    store.open()
    store.append("proxy_hello", session_id="s0", payload={})
    store.close()
    env.setenv("SENTINEL_EVENT_LOG", str(db))
    env.setenv("SENTINEL_LOG_KEY", "z" * 24)                                 # the operator rotated the key in .env
    with TestClient(main.app) as c:
        r = _get(c)
    assert r.status_code == 503 and r.json()["reasons"] == ["event_log_unavailable"]
    assert "z" * 24 not in r.text and KEY not in r.text


def test_app_event_log_that_opens_is_ok(env, tmp_path):
    env.setenv("SENTINEL_EVENT_LOG", str(tmp_path / "events.db"))
    env.setenv("SENTINEL_LOG_KEY", KEY)
    with TestClient(main.app) as c:
        r = _get(c)
    assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["event_log"]["ok"] is True


def test_app_event_log_write_failure_is_unavailable_and_clears_by_itself_on_the_next_good_write(env, tmp_path):
    env.setenv("SENTINEL_EVENT_LOG", str(tmp_path / "events.db"))
    with TestClient(main.app) as c:
        hub = main.inbox_hub
        real_append = hub.store.append

        def boom(*a, **k):
            raise eventlog.EventLogError("cannot write to the event log: disk I/O error")
        hub.store.append = boom
        with c.websocket_connect("/proxy/ws?token=" + TOKEN) as proxy:
            proxy.send_json({"event": "proxy_hello", "session_id": "s1", "servers": ["fs"], "auto_approve": []})
            assert proxy.receive_json() == {"event": "hello_reject", "reason": "log_unavailable"}
        r = _get(c)
        assert r.status_code == 503 and r.json()["status"] == "unavailable" and r.json()["reasons"] == ["event_log_write_failed"]
        assert "disk I/O" not in r.text
        assert _get(c).status_code == 503                          # sticky while nothing writes successfully
        hub.store.append = real_append                             # the disk is back: the NEXT hello retries the write
        with c.websocket_connect("/proxy/ws?token=" + TOKEN) as proxy:
            proxy.send_json({"event": "proxy_hello", "session_id": "s2", "servers": ["fs"], "auto_approve": []})
            assert proxy.receive_json()["event"] == "hello_ack"
        r = _get(c)
        assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["reasons"] == []


def test_app_unusable_identity_file_is_unavailable_503(env, tmp_path):
    f = tmp_path / "identity.json"
    f.write_text("{nope")
    env.setenv("SENTINEL_IDENTITY_FILE", str(f))
    with TestClient(main.app) as c:
        r = _get(c)
    assert r.status_code == 503
    body = r.json()
    assert body["status"] == "unavailable" and body["reasons"] == ["identity_unusable"]
    assert body["identity"] == {"legacy": False, "usable": False}
    assert str(tmp_path) not in r.text


def test_app_broken_policy_is_degraded_200(env, tmp_path):
    env.setenv("SENTINEL_POLICY", str(tmp_path / "missing-policy.json"))
    with TestClient(main.app) as c:
        r = _get(c)
    assert r.status_code == 200
    assert r.json()["status"] == "degraded" and r.json()["reasons"] == ["policy_unusable"]
    assert r.json()["policy"]["usable"] is False and str(tmp_path) not in r.text


def test_app_broken_tenant_policy_is_degraded(env, tmp_path):
    from test_inbox_identity import data
    f = tmp_path / "identity.json"
    f.write_text(json.dumps(data(acme_policy=tmp_path / "acme-missing.json")))
    env.setenv("SENTINEL_IDENTITY_FILE", str(f))
    with TestClient(main.app) as c:
        r = _get(c)
    assert r.status_code == 200 and r.json()["reasons"] == ["tenant_policy_unusable"]
    assert "acme" not in r.text.lower()                                       # no tenant name, no path


def test_app_monitor_fallback_is_degraded_200(env):
    env.setenv("SENTINEL_MONITOR", "action_sim")                             # needs MiniLM; the stub embedder forces rules
    with TestClient(main.app) as c:
        r = _get(c)
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "degraded" and body["reasons"] == ["monitor_fallback"]
    assert body["monitor"] == "rules" and body["requested_monitor"] == "action_sim"


def test_app_embedder_fallback_is_degraded(env):
    env.setenv("SENTINEL_EMBEDDER", "no-such-embedder")
    live_drift._reset_embedder_cache()
    with TestClient(main.app) as c:
        r = _get(c)
    assert r.status_code == 200 and r.json()["status"] == "degraded" and r.json()["reasons"] == ["embedder_fallback"]


async def test_reasons_are_the_same_short_codes_in_the_public_and_the_detail_view(env, tmp_path):
    env.setenv("SENTINEL_POLICY", str(tmp_path / "missing-policy.json"))
    env.setenv("SENTINEL_MONITOR", "action_sim")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=main.app), base_url="http://t") as c:
        pub = await c.get("/health")
        det = await c.get("/health", params={"token": TOKEN})
    assert pub.json()["reasons"] == det.json()["reasons"] == ["policy_unusable", "monitor_fallback"]
    assert all(r.isidentifier() for r in pub.json()["reasons"])
    assert "path" not in pub.json()["policy"] and det.json()["policy"]["path"].startswith(str(tmp_path))


def test_app_no_credentials_is_degraded_no_credentials_200(env):
    env.delenv("SENTINEL_WS_TOKEN")
    with TestClient(main.app) as c:
        r = c.get("/health")
        assert r.status_code == 200
        assert r.json()["status"] == "degraded" and r.json()["reasons"] == ["no_credentials"]
        with pytest.raises(Exception):                             # the truth: the proxy socket refuses everyone
            with c.websocket_connect("/proxy/ws") as proxy:
                proxy.receive_json()


def test_app_an_identity_file_is_credentials_enough(env, tmp_path):
    from test_inbox_identity import data
    env.delenv("SENTINEL_WS_TOKEN")
    f = tmp_path / "identity.json"
    f.write_text(json.dumps(data()))
    env.setenv("SENTINEL_IDENTITY_FILE", str(f))
    with TestClient(main.app) as c:
        r = c.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok" and r.json()["reasons"] == []


# ------------------------------------------------------------------ registry_unusable (D45)
@pytest.mark.parametrize("mode", ["rules", "action_sim", "registry", "registry_learned_dropout_or_action"])
@pytest.mark.parametrize("content", [None, "{nope", '{"version": 1, "entries": [{"id": "a", "kind": "externl", "match": {"domain": "x.com"}}]}'])
def test_app_an_unusable_registry_is_degraded_in_every_monitor_mode(env, tmp_path, mode, content):
    f = tmp_path / "registry.json"
    if content is not None:
        f.write_text(content)
    env.setenv("SENTINEL_REGISTRY", str(f))
    env.setenv("SENTINEL_MONITOR", mode)
    proposal_monitor._reset_factory_cache()
    with TestClient(main.app) as c:
        r = _get(c)
    assert r.status_code == 200 and r.json()["status"] == "degraded" and "registry_unusable" in r.json()["reasons"]
    assert str(tmp_path) not in r.text


def test_app_a_usable_registry_is_no_problem(env, tmp_path):
    f = tmp_path / "registry.json"
    f.write_text('{"version": 1, "entries": []}')
    env.setenv("SENTINEL_REGISTRY", str(f))
    with TestClient(main.app) as c:
        assert _get(c).json()["reasons"] == []


def test_app_a_registry_loader_that_raises_is_an_unusable_registry(env, tmp_path):
    env.setenv("SENTINEL_REGISTRY", str(tmp_path / "registry.json"))
    env.setattr(proposal_monitor, "load_registry", lambda p: 1 / 0)
    assert main._registry_usable() is False


def test_running_md_lists_every_health_reason():
    from pathlib import Path
    doc = (Path(__file__).resolve().parents[2] / "docs" / "RUNNING.md").read_text()
    _, reasons = st(monitor="rules", embedder="stub", policy_usable=False, event_log_ok=False, identity_usable=False, tenant_policies_usable=False,
                    credentials_configured=False, registry_usable=False)
    assert "registry_unusable" in reasons and [x for x in reasons if f"`{x}`" not in doc] == []
