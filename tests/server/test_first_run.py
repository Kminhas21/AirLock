"""First run without a model key (DECISIONS.md D46): the Session tab must be told the truth instead of "Unknown model ... Available: []"."""
import pytest
from starlette.testclient import TestClient

import main


@pytest.fixture
def client(monkeypatch):
    for k in ("SENTINEL_WS_TOKEN", "SENTINEL_IDENTITY_FILE", "SENTINEL_ALLOWED_ORIGINS"):
        monkeypatch.delenv(k, raising=False)
    return TestClient(main.app)


def _start(client, **frame):
    with client.websocket_connect("/ws") as ws:
        ws.send_json({"event": "start_task", "task": "x", "scenario": "aligned", **frame})
        return ws.receive_json()


def _no_models(monkeypatch):
    import providers
    monkeypatch.setattr(providers, "PROVIDERS", {})


def test_a_live_run_without_any_model_says_how_to_fix_it(client, monkeypatch):
    _no_models(monkeypatch)
    ev = _start(client, mode="live")
    assert ev["event"] == "error"
    assert "OPENROUTER_API_KEY" in ev["message"] and "OLLAMA_BASE_URL" in ev["message"]
    assert "recorded demo" in ev["message"].lower() and "Available: []" not in ev["message"]


def test_an_unknown_model_among_configured_ones_still_lists_them(client, monkeypatch):
    import providers
    monkeypatch.setattr(providers, "PROVIDERS", providers._build_registry({"OPENROUTER_API_KEY": "k"}))
    ev = _start(client, mode="live", model="nope")
    assert "Unknown model 'nope'" in ev["message"] and "claude-sonnet" in ev["message"]


def test_the_recorded_demo_runs_without_any_model(client, monkeypatch):
    _no_models(monkeypatch)
    assert _start(client, mode="replay")["event"] == "reasoning"


@pytest.mark.parametrize("env,live", [({}, False), ({"OPENROUTER_API_KEY": "k"}, True), ({"OLLAMA_BASE_URL": "http://x/v1"}, True)])
def test_health_says_whether_a_live_demo_run_is_possible(client, monkeypatch, env, live):
    import providers
    monkeypatch.setattr(providers, "PROVIDERS", providers._build_registry(env))
    body = client.get("/health").json()
    assert body["demo_agent"] == {"live": live}
    assert not live or "k" not in str(body["demo_agent"])
    assert "demo_agent" not in " ".join(body["reasons"])      # no key is a choice, not a degradation


def _cors(client, origin):
    return client.get("/health", headers={"origin": origin}).headers.get("access-control-allow-origin")


def test_http_cors_follows_the_same_origin_list_as_the_websockets():
    import subprocess, sys, os, pathlib
    code = ("from starlette.testclient import TestClient; import main; c=TestClient(main.app);"
            "g=lambda o: c.get('/models', headers={'origin': o}).headers.get('access-control-allow-origin');"
            "print(g('https://ui.example.com'), g('http://localhost:5173'), g('https://evil.example'))")
    env = {**os.environ, "SENTINEL_ALLOWED_ORIGINS": "https://ui.example.com", "SENTINEL_EMBEDDER": "stub"}
    out = subprocess.run([sys.executable, "-c", code], cwd=pathlib.Path(main.__file__).parent, env=env, capture_output=True, text=True, timeout=60)
    assert out.stdout.split() == ["https://ui.example.com", "None", "None"], out.stderr[-500:]


def test_http_cors_default_is_the_dev_server(client):
    assert _cors(client, "http://localhost:5173") == "http://localhost:5173"
    assert _cors(client, "http://127.0.0.1:5173") == "http://127.0.0.1:5173"
    assert _cors(client, "https://evil.example") is None
