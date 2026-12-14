"""Downstream MCP server that answers `initialize` and then never answers `tools/list` (tests/proxy/test_downstream_startup_timeout.py)."""
import asyncio

from mcp.server.lowlevel.server import Server
from mcp.server.stdio import stdio_server


async def list_tools(ctx, params):
    await asyncio.sleep(600)


async def main():
    server = Server("fake-silent-tools", on_list_tools=list_tools)
    async with stdio_server() as (r, w):
        await server.run(r, w, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
