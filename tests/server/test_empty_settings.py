"""docker-compose.yml passes optional settings as `NAME: ${NAME:-}`, so the hub sees an EMPTY string when the operator sets nothing.
Empty must behave exactly like unset (DECISIONS D47)."""

import pytest

import gate
import providers


@pytest.mark.parametrize("name", ["OPENROUTER_API_KEY", "OLLAMA_BASE_URL"])
def test_an_empty_model_setting_registers_no_model(name):
    assert providers._build_registry({name: ""}) == providers._build_registry({}) == {}


def test_empty_openrouter_base_url_and_default_model_mean_the_defaults():
    reg = providers._build_registry({"OPENROUTER_API_KEY": "k", "OPENROUTER_BASE_URL": ""})
    assert str(reg["claude-sonnet"].client.base_url).startswith("https://openrouter.ai/api/v1")
    assert providers.pick_default_model(reg, {"SENTINEL_DEFAULT_MODEL": ""}) == providers.pick_default_model(reg, {})


def test_empty_gate_timeout_is_the_default_without_a_warning(caplog):
    assert gate.gate_timeout_from_env({"SENTINEL_GATE_TIMEOUT_S": ""}) == gate.gate_timeout_from_env({}) == 300.0
    assert not caplog.records


def test_empty_threshold_reload_interval_and_registry_mean_unset(caplog):
    import inbox_hub
    import proposal_monitor
    assert proposal_monitor._parse_threshold({"SENTINEL_MONITOR_THRESHOLD": ""}) is None
    assert inbox_hub.identity_reload_interval({"SENTINEL_IDENTITY_RELOAD_S": ""}) == inbox_hub.identity_reload_interval({}) == 2.0
    assert not caplog.records

    def resolved(env):
        caplog.clear()
        factory = proposal_monitor._resolve({"SENTINEL_MONITOR": "registry", "SENTINEL_EMBEDDER": "stub", **env})
        return {k: v for k, v in vars(factory).items() if not callable(v)}, [r.getMessage() for r in caplog.records]
    assert resolved({"SENTINEL_REGISTRY": ""}) == resolved({})


def test_empty_policy_writable_offers_no_standing_rules(monkeypatch, tmp_path):
    import inbox_hub
    path = tmp_path / "policy.json"
    path.write_text('{"version": 1, "default": "ask", "rules": []}')
    monkeypatch.setenv("SENTINEL_POLICY", str(path))
    hub = inbox_hub.InboxHub()

    def writable():
        return hub._capabilities()["policy_writable"]
    monkeypatch.setenv("SENTINEL_POLICY_WRITABLE", "1")
    assert writable() is True       # the setup is a working one, so False below means something
    monkeypatch.setenv("SENTINEL_POLICY_WRITABLE", "")
    assert writable() is False
