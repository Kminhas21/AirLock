"""Airlock approval gate: fail-closed wait for a human tool decision."""
import asyncio
import logging
import math
import os
from dataclasses import dataclass
from typing import Literal

logger = logging.getLogger(__name__)

DEFAULT_GATE_TIMEOUT_S = 300.0


def gate_timeout_from_env(env=None) -> float:
    """SENTINEL_GATE_TIMEOUT_S: seconds a held call waits for a human before it is DENIED (timeout). Must be a finite number > 0;
    anything else (nan / inf held every call forever, <= 0 denied every call at once, a typo crashed the import) falls back LOUDLY
    to the default, like SENTINEL_IDENTITY_RELOAD_S (DECISIONS.md D-NEXT robustness, B18)."""
    env = os.environ if env is None else env
    raw = (env.get("SENTINEL_GATE_TIMEOUT_S") or "").strip()
    if not raw:
        return DEFAULT_GATE_TIMEOUT_S
    try:
        v = float(raw)
    except ValueError:
        v = math.nan
    if not math.isfinite(v) or v <= 0:
        logger.warning("SENTINEL_GATE_TIMEOUT_S=%r is not a finite number of seconds > 0; using %g", raw[:40], DEFAULT_GATE_TIMEOUT_S)
        return DEFAULT_GATE_TIMEOUT_S
    return v


def checked_gate_timeout(value) -> float:
    """A gate timeout handed over in code (InboxHub(gate_timeout=...)): the same rule as the environment variable, a finite number
    of seconds > 0, else the default with a WARNING (D-NEXT robustness)."""
    try:
        v = float(value)
    except (TypeError, ValueError):
        v = math.nan
    if isinstance(value, bool) or not math.isfinite(v) or v <= 0:
        logger.warning("gate timeout %r is not a finite number of seconds > 0; using %g", str(value)[:40], DEFAULT_GATE_TIMEOUT_S)
        return DEFAULT_GATE_TIMEOUT_S
    return v


GATE_TIMEOUT_S = gate_timeout_from_env()


@dataclass(frozen=True)
class GateResult:
    decision: Literal["approve", "deny"]
    reason: Literal["human", "timeout", "invalid"]


async def await_decision(
    websocket, node_id: str, timeout: float | None = GATE_TIMEOUT_S
) -> GateResult:
    loop = asyncio.get_running_loop()
    deadline = None if timeout is None else loop.time() + timeout
    while True:
        try:
            if deadline is None:
                msg = await websocket.receive_json()
            else:
                remaining = deadline - loop.time()
                if remaining <= 0:
                    return GateResult("deny", "timeout")
                msg = await asyncio.wait_for(websocket.receive_json(), remaining)
        except asyncio.TimeoutError:
            if deadline is not None and loop.time() >= deadline:
                return GateResult("deny", "timeout")
            raise
        if not isinstance(msg, dict):
            logger.warning("gate: ignoring non-dict message while awaiting %s", node_id)
            continue
        if msg.get("event") != "tool_decision" or msg.get("node_id") != node_id:
            logger.warning(
                "gate: ignoring message event=%r node_id=%r while awaiting %s",
                msg.get("event"), msg.get("node_id"), node_id,
            )
            continue
        decision = msg.get("decision")
        if isinstance(decision, str) and decision == "approve":
            return GateResult("approve", "human")
        if decision == "deny":
            return GateResult("deny", "human")
        return GateResult("deny", "invalid")


class DecisionLedger:
    """Ensures a node_id is claimed (and so executed) at most once."""

    def __init__(self) -> None:
        self._claimed: set[str] = set()

    def claim(self, node_id: str) -> bool:
        if node_id in self._claimed:
            return False
        self._claimed.add(node_id)
        return True
