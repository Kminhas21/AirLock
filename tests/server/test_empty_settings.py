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
