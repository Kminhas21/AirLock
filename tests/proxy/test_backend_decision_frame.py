"""A malformed proxy_decision is a deny (DECISIONS.md D-NEXT robustness, B17). In-process: `BackendLink._on_frame` on a hand-built frame,
no process, no socket. Only an `approve` with a reason the hub really approves with (human, auto, policy) approves; an approve whose
reason is unknown, missing, not a string, or one of the hub's DENY reasons is malformed and is denied `invalid`."""
import asyncio
import json

import pytest

from sentinel_proxy import backend


def decide(frame):
    link = backend.BackendLink("ws://x/proxy/ws", {})
    loop = asyncio.new_event_loop()
    try:
        fut = loop.create_future()
        link._pending["c1"] = fut
        link._on_frame(json.dumps({"event": "proxy_decision", "call_id": "c1", **frame}))
        return fut.result()
    finally:
        loop.close()


@pytest.mark.parametrize("reason", ["human", "auto", "policy"])
def test_an_approve_with_an_approving_reason_approves(reason):
    d = decide({"decision": "approve", "reason": reason})
    assert (d.approved, d.reason) == (True, reason)


@pytest.mark.parametrize("frame", [
    {"decision": "approve", "reason": "banana"},
    {"decision": "approve", "reason": "policy\nrule_id=7"},
    {"decision": "approve", "reason": "Human"},
    {"decision": "approve", "reason": ""},
    {"decision": "approve", "reason": None},
    {"decision": "approve", "reason": 5},
    {"decision": "approve", "reason": ["human"]},
    {"decision": "approve"},                                   # no reason at all
])
def test_an_approve_with_an_unknown_or_missing_reason_is_denied_invalid(frame):
    d = decide(frame)
    assert (d.approved, d.reason, d.confine) == (False, "invalid", None)


@pytest.mark.parametrize("reason", ["timeout", "invalid", "disconnected", "duplicate", "log_unavailable"])
def test_an_approve_with_a_deny_reason_is_contradictory_and_denied_invalid(reason):
    d = decide({"decision": "approve", "reason": reason})
    assert (d.approved, d.reason) == (False, "invalid")


@pytest.mark.parametrize("reason", sorted(backend._KNOWN_REASONS))
def test_a_deny_keeps_its_known_reason(reason):
    d = decide({"decision": "deny", "reason": reason})
    assert (d.approved, d.reason) == (False, reason)


def test_a_deny_with_an_unknown_reason_is_still_invalid():
    assert (decide({"decision": "deny", "reason": "banana"}).reason) == "invalid"


# ---------------------------------------------------------------- the proxy safety net reads SENTINEL_GATE_TIMEOUT_S too (B18)
@pytest.mark.parametrize("raw", ["nan", "inf", "-inf", "0", "-5", "abc"])
def test_proxy_safety_net_never_takes_a_non_finite_or_non_positive_gate_timeout(monkeypatch, raw):
    from sentinel_proxy import config
    monkeypatch.setenv("SENTINEL_GATE_TIMEOUT_S", raw)
    monkeypatch.delenv("SENTINEL_PROXY_GATE_MARGIN_S", raising=False)
    assert config.gate_timeout_s() == 330.0


@pytest.mark.parametrize("raw", ["nan", "inf", "-1", "x"])
def test_proxy_safety_net_margin_is_validated_too(monkeypatch, raw):
    from sentinel_proxy import config
    monkeypatch.setenv("SENTINEL_GATE_TIMEOUT_S", "60")
    monkeypatch.setenv("SENTINEL_PROXY_GATE_MARGIN_S", raw)
    assert config.gate_timeout_s() == 90.0


def test_proxy_safety_net_valid_values(monkeypatch):
    from sentinel_proxy import config
    monkeypatch.setenv("SENTINEL_GATE_TIMEOUT_S", "60")
    monkeypatch.setenv("SENTINEL_PROXY_GATE_MARGIN_S", "0")
    assert config.gate_timeout_s() == 60.0
