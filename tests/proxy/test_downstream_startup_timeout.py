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
    # 10 s, not 1: the same bound covers `initialize`, and this child imports the MCP SDK (and on CI starts in the sandbox) before it can
    # answer it; on a loaded runner that took over 1 s, so the error named `initialize` instead of `tools/list` (a flake, CI shard 4)
    monkeypatch.setenv("SENTINEL_PROXY_INIT_TIMEOUT_S", "10")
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


class _FakeSession:
    def __init__(self, init=None, tools=None):
        self._init, self._tools = init, tools

    async def initialize(self):
        if self._init:
            await self._init()

    async def list_tools(self, params=None):
        if self._tools:
            await self._tools()
        import mcp_types as types
        return types.ListToolsResult(tools=[types.Tool(name="t", description="t", input_schema={"type": "object"})])


async def _handshake(session, bound=0.2):
    return await Proxy(config(SILENT))._handshake(config(SILENT).servers["mute"], session, bound)


async def test_a_prompt_handshake_returns_the_tools():
    assert [t.name for t in await _handshake(_FakeSession())] == ["t"]


async def test_only_the_bound_itself_is_reported_as_did_not_answer():
    """A TimeoutError raised BY the server/session (not our scope expiring) is an ordinary startup failure, never 'did not answer'."""
    async def raises():
        raise TimeoutError("the server's own timeout")
    with pytest.raises(TimeoutError, match="own timeout"):
        await _handshake(_FakeSession(init=raises))
    with pytest.raises(TimeoutError, match="own timeout"):
        await _handshake(_FakeSession(tools=raises))

    async def hangs():
        await asyncio.sleep(30)
    with pytest.raises(DownstreamStartError, match="did not answer initialize"):
        await _handshake(_FakeSession(init=hangs))
    with pytest.raises(DownstreamStartError, match="did not answer tools/list"):
        await _handshake(_FakeSession(tools=hangs))
