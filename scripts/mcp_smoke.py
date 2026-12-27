"""Start the PatchGap MCP server over stdio, complete the handshake and call a tool."""

from __future__ import annotations

import json
import sys
import tempfile

import anyio
from mcp import Client
from mcp.client.stdio import StdioServerParameters


async def check(args: list[str], home: str) -> None:
    params = StdioServerParameters(command=sys.executable, args=args, cwd=home)
    with anyio.fail_after(180):
        async with Client(params, mode="legacy") as client:
            tools = (await client.list_tools()).tools
            res = await client.call_tool("load_sample_workspace", {})
            assert not res.is_error, res.content
            res = await client.call_tool("list_findings", {"kev_only": True, "limit": 3})
            assert not res.is_error, res.content
            data = json.loads(res.content[0].text)
            assert data["total"] > 0 and all(f["kev"] for f in data["items"])
            print(f"{' '.join(args[:2])}: {len(tools)} tools, {data['total']} KEV findings")


def main() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as home:
        anyio.run(check, ["-m", "patchgap", "--home", home, "mcp"], home)
        anyio.run(check, ["-m", "patchgap.mcp_server", "--home", home], home)


if __name__ == "__main__":
    main()
