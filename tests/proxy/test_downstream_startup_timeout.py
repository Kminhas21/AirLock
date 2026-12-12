"""A downstream MCP server that never answers `initialize` (or `tools/list`) no longer hangs proxy startup forever (DECISIONS.md D-NEXT
robustness, B19). In-process: `Proxy.start_downstreams` against a child that reads nothing and writes nothing. The wait is bounded by
SENTINEL_PROXY_INIT_TIMEOUT_S (default 30 s, a finite number > 0) and fails with a DownstreamStartError that names the server, the step
and the variable; the child is killed when the stack closes."""
import asyncio
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path

import pytest

from sentinel_proxy import proxy as proxy_mod
from sentinel_proxy.config import parse_config
from sentinel_proxy.proxy import DownstreamStartError, Proxy

HERE = Path(__file__).resolve().parent
SILENT = [sys.executable, "-c", "import time; time.sleep(600)"]          # never answers initialize
# answers initialize, then never answers tools/list
NO_TOOLS = [sys.executable, str(HERE / "fake_downstream_silent_tools.py")]


def config(cmd):
    return parse_config({"servers": {"mute": {"command": cmd[0], "args": cmd[1:]}}})


async def start(cmd):
    p = Proxy(config(cmd))
    stack = AsyncExitStack()
    await stack.__aenter__()
    t0 = time.monotonic()
    try:
        # the outer bound only turns a regression (an unbounded wait) into a failure instead of a hung suite
        await asyncio.wait_for(p.start_downstreams(stack), 30)
    finally:
        elapsed = time.monotonic() - t0
        await asyncio.wait_for(stack.aclose(), 15)
    return elapsed


async def test_a_downstream_that_never_answers_initialize_fails_startup_with_a_clear_error(monkeypatch):
    monkeypatch.setenv("SENTINEL_PROXY_INIT_TIMEOUT_S", "0.5")
    t0 = time.monotonic()
    with pytest.raises(DownstreamStartError) as ei:
        await start(SILENT)
    msg = str(ei.value)
    assert "'mute'" in msg and "initialize" in msg and "0.5" in msg and "SENTINEL_PROXY_INIT_TIMEOUT_S" in msg, msg
    assert time.monotonic() - t0 < 15


async def test_a_downstream_that_never_lists_its_tools_fails_startup_too(monkeypatch):
    monkeypatch.setenv("SENTINEL_PROXY_INIT_TIMEOUT_S", "1")
    with pytest.raises(DownstreamStartError) as ei:
        await start(NO_TOOLS)
    msg = str(ei.value)
    assert "'mute'" in msg and "tools/list" in msg and "SENTINEL_PROXY_INIT_TIMEOUT_S" in msg, msg


@pytest.mark.parametrize("raw,want", [(None, 30.0), ("", 30.0), ("5", 5.0), ("0.25", 0.25), ("nan", 30.0), ("inf", 30.0),
                                      ("0", 30.0), ("-1", 30.0), ("x", 30.0)])
def test_the_startup_timeout_is_a_finite_positive_number_of_seconds(monkeypatch, raw, want):
    if raw is None:
        monkeypatch.delenv("SENTINEL_PROXY_INIT_TIMEOUT_S", raising=False)
    else:
        monkeypatch.setenv("SENTINEL_PROXY_INIT_TIMEOUT_S", raw)
    assert proxy_mod.init_timeout_s() == want
