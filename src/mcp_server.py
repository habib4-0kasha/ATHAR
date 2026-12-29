"""MCP server over stdio: exposes the TOOLS allowlist, every call goes through ToolLog.

Run from the project root:  python -m src.mcp_server [--defences A,B]
"""
import argparse
import asyncio
import json

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from src.defences import parse
from src.tool_log import ToolLog
from src.tools import TOOLS

PATH = {"type": "string", "description": "Capture file name inside samples/, e.g. synthetic_dns.pcap"}
HOST = {"type": "string", "description": "IP address of a host in the capture, e.g. 10.0.0.77"}

# What the client is told about each tool's arguments. Names must match TOOLS exactly.
SCHEMAS = {
    "get_capture_summary": {"type": "object", "properties": {"path": PATH}, "required": ["path"]},
    "list_conversations": {
        "type": "object",
        "properties": {
            "path": PATH,
            "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 10},
        },
        "required": ["path"],
    },
    "run_detections": {"type": "object", "properties": {"path": PATH}, "required": ["path"]},
    "run_anomaly_detection": {"type": "object", "properties": {"path": PATH}, "required": ["path"]},
    "get_port_replies": {"type": "object", "properties": {"path": PATH, "host": HOST}, "required": ["path", "host"]},
    "get_dns_queries": {
        "type": "object",
        "properties": {"path": PATH, "host": HOST,
                       "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25}},
        "required": ["path", "host"],
    },
    "get_host_timeline": {
        "type": "object",
        "properties": {"path": PATH, "host": HOST,
                       "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30}},
        "required": ["path", "host"],
    },
}
for schema in SCHEMAS.values():
    schema["additionalProperties"] = False

if set(SCHEMAS) != set(TOOLS):
    raise RuntimeError(f"SCHEMAS and TOOLS disagree: {sorted(set(SCHEMAS) ^ set(TOOLS))}")

READ_ONLY = types.ToolAnnotations(read_only_hint=True, destructive_hint=False)


def build_server(log):
    """An MCP server whose only tools are TOOLS, with every call recorded in `log`."""

    async def list_tools(ctx, params):
        return types.ListToolsResult(tools=[
            types.Tool(name=name, description=TOOLS[name].__doc__,
                       input_schema=SCHEMAS[name], annotations=READ_ONLY)
            for name in TOOLS
        ])

    async def call_tool(ctx, params):
        # No checks here on purpose: ToolLog refuses unknown names and tools refuse bad paths,
        # so every attempt, allowed or not, gets an ID and a log line.
        reply = {"run_id": log.run_id, **log.call(params.name, params.arguments or {})}
        return types.CallToolResult(
            content=[types.TextContent(text=json.dumps(reply))],
            structured_content=reply,
            is_error="error" in reply["result"],
        )

    return Server("dfir-analyser", version="0.1.0",
                  instructions="Read-only network forensics tools. Each result carries a call_id.",
                  on_list_tools=list_tools, on_call_tool=call_tool)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--defences", default="", help="comma-separated defences from src/defences.py, e.g. A,B")
    server = build_server(ToolLog(defences=parse(parser.parse_args().defences)))
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    asyncio.run(main())
