"""A malformed proxy_decision is a deny (DECISIONS.md D-NEXT robustness, B17). In-process: `BackendLink._on_frame` on a hand-built frame,
no process, no socket. Only an `approve` with a reason the hub really approves with (human, auto, policy) approves; an approve whose
reason is unknown, missing, not a string, or one of the hub's DENY reasons is malformed and is denied `invalid`."""
import asyncio
import json

import pytest

from sentinel_proxy import backend
from sentinel_proxy import backend as backend_mod      # the `backend` fixture shadows the module name inside a test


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


@pytest.mark.parametrize("raw", ["nan", "inf", "-1", "x", "0", "0.5", "0.999"])
def test_proxy_safety_net_margin_is_validated_too(monkeypatch, raw):
    # a margin under 1 s lets the proxy's own deadline race the hub's (it must decide first): at least 1 s, else the default 30
    from sentinel_proxy import config
    monkeypatch.setenv("SENTINEL_GATE_TIMEOUT_S", "60")
    monkeypatch.setenv("SENTINEL_PROXY_GATE_MARGIN_S", raw)
    assert config.gate_timeout_s() == 90.0 and config.gate_margin_s() == 30.0


def test_proxy_safety_net_valid_values(monkeypatch):
    from sentinel_proxy import config
    monkeypatch.setenv("SENTINEL_GATE_TIMEOUT_S", "60")
    monkeypatch.setenv("SENTINEL_PROXY_GATE_MARGIN_S", "1")
    assert config.gate_timeout_s() == 61.0 and config.gate_margin_s() == 1.0


@pytest.mark.parametrize("name,fn,default", [("SENTINEL_PROXY_CONNECT_WAIT_S", "connect_wait_s", 3.0),
                                             ("SENTINEL_SEND_TIMEOUT_S", "send_timeout_s", 10.0)])
@pytest.mark.parametrize("raw,ok", [("nan", False), ("inf", False), ("-1", False), ("0", False), ("x", False), ("", False),
                                    ("0.2", True), ("7", True)])
def test_the_other_proxy_timeouts_are_validated(monkeypatch, name, fn, default, raw, ok):
    from sentinel_proxy import config
    monkeypatch.setenv(name, raw)
    assert getattr(config, fn)() == (float(raw) if ok else default)


def test_the_link_reads_its_send_timeout_through_the_validator(monkeypatch):
    monkeypatch.setenv("SENTINEL_SEND_TIMEOUT_S", "inf")
    assert backend.BackendLink("ws://x/proxy/ws", {})._send_timeout == 10.0


# ---------------------------------------------------------------- the safety net follows the hub's gate timeout for THIS session
# A tenant gate_timeout_s above the proxy's own SENTINEL_GATE_TIMEOUT_S made the proxy deny "timeout" while the operator could still
# approve. The hub now sends the session's effective timeout in hello_ack; the proxy waits max(own, hub) + margin. An old hub (no
# field) and any value that is not a finite number in (0, 86400] keep today's behaviour.
@pytest.mark.parametrize("ack,want", [({"gate_timeout_s": 900}, 930.0), ({"gate_timeout_s": 900.5}, 930.5), ({"gate_timeout_s": 60}, 330.0),
                                      ({}, 330.0), ({"gate_timeout_s": None}, 330.0), ({"gate_timeout_s": "900"}, 330.0),
                                      ({"gate_timeout_s": True}, 330.0), ({"gate_timeout_s": -5}, 330.0), ({"gate_timeout_s": 0}, 330.0),
                                      ({"gate_timeout_s": float("nan")}, 330.0), ({"gate_timeout_s": float("inf")}, 330.0),
                                      ({"gate_timeout_s": 86401}, 330.0), ({"gate_timeout_s": 1e300}, 330.0), ({"gate_timeout_s": 86400}, 86430.0)])
def test_the_safety_net_is_the_larger_of_own_and_hub_timeout_plus_margin(ack, want):
    link = backend.BackendLink("ws://x/proxy/ws", {}, call_timeout_s=330.0, margin_s=30.0)
    link._apply_ack({"event": "hello_ack", "session_id": "s", **ack})
    assert link.call_timeout_s == want


def test_a_reconnect_to_a_hub_without_the_field_goes_back_to_the_own_timeout():
    link = backend.BackendLink("ws://x/proxy/ws", {}, call_timeout_s=330.0, margin_s=30.0)
    link._apply_ack({"event": "hello_ack", "gate_timeout_s": 900})
    link._apply_ack({"event": "hello_ack"})
    assert link.call_timeout_s == 330.0


async def test_over_the_wire_the_hello_ack_timeout_reaches_the_link(backend):
    backend.ack_extra = {"gate_timeout_s": 1200}
    link = backend_mod.BackendLink(backend.url, {"event": "proxy_hello", "session_id": "t1", "servers": [], "auto_approve": []},
                                   call_timeout_s=330.0, margin_s=30.0)
    task = asyncio.create_task(link.run())
    try:
        await link.wait_started(5)
        assert link.connected and link.call_timeout_s == 1230.0
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
