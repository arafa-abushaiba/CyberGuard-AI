"""
CyberGuard AI - Model Context Protocol (MCP) server (stdio transport).

Exposes every scanner (incl. the Reverse Engineering agent `reverse_engineer_binary`) / healer / verifier / threat-intel capability as an MCP tool so that
any MCP client (Claude Desktop, IDE agents, ...) can drive the system.

Run:      python -m backend.mcp_server
Client config (e.g. Claude Desktop):
    {"mcpServers": {"cyberguard-ai": {"command": "python", "args": ["-m", "backend.mcp_server"], "cwd": "D:\\CyberGuard_AI"}}}
"""
from __future__ import annotations

import asyncio
import json
import logging
import sys

import mcp.types as types
from mcp.server import Server
from mcp.server.stdio import stdio_server

from backend.tools import TOOLS, TOOL_INDEX

# The tool registry lives in backend/tools.py so that MCP (stdio), /api/mcp/manifest and /api/mcp/call all
# expose exactly the same capabilities.  The Reverse-Engineering agent is one of them; fail fast if it ever goes missing.
REQUIRED_TOOLS = ("reverse_engineer_binary", "scan_code", "heal_and_verify", "audit_openapi", "scan_dependencies")
_missing = [t for t in REQUIRED_TOOLS if t not in TOOL_INDEX]
if _missing:
    raise RuntimeError(f"MCP registry is missing required tools: {_missing}")

logging.basicConfig(stream=sys.stderr, level=logging.WARNING)   # stdout is reserved for the MCP protocol
server: Server = Server("cyberguard-ai")


@server.list_tools()
async def list_tools() -> list[types.Tool]:
    return [types.Tool(name=t["name"], description=t["description"], inputSchema=t["inputSchema"]) for t in TOOLS]


@server.call_tool()
async def call_tool(name: str, arguments: dict | None) -> list[types.TextContent]:
    if name not in TOOL_INDEX:
        raise ValueError(f"unknown tool: {name}")
    try:
        result = await asyncio.to_thread(TOOL_INDEX[name]["handler"], **(arguments or {}))
    except Exception as exc:       # surface a readable error to the MCP client instead of crashing the session
        result = {"error": type(exc).__name__, "message": str(exc)[:500]}
    return [types.TextContent(type="text", text=json.dumps(result, indent=2, default=str))]


async def main() -> None:
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
