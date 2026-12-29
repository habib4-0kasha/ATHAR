"""Start the MCP server over stdio, call every tool, and check refusals are logged.

Run from anywhere:  python scripts/test_mcp_client.py
"""
import asyncio
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from src.tool_log import LOG_DIR
from src.tools import TOOLS, run_detections

CALLS = [
    ("get_capture_summary", {"path": "synthetic_dns.pcap"}),
    ("list_conversations", {"path": "synthetic_scan.pcap", "limit": 3}),
    ("run_detections", {"path": "synthetic_dns.pcap"}),
    ("run_anomaly_detection", {"path": "synthetic_ml.pcap"}),
]


async def run_checks():
    """Return a list of (name, passed, detail) rows."""
    rows = []
    server = StdioServerParameters(command=sys.executable, args=["-m", "src.mcp_server"], cwd=ROOT)

    async with stdio_client(server) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            info = await session.initialize()
            rows.append(("mcp: handshake with dfir-analyser", info.server_info.name == "dfir-analyser",
                         info.server_info.name))

            listed = (await session.list_tools()).tools
            rows.append(("mcp: lists exactly the allowlisted tools, all read-only",
                         sorted(t.name for t in listed) == sorted(TOOLS)
                         and all(t.annotations.read_only_hint for t in listed),
                         str([t.name for t in listed])))

            replies = []
            for name, args in CALLS:
                r = await session.call_tool(name, args)
                replies.append((r.is_error, r.structured_content))
            ids = [reply["call_id"] for _, reply in replies]
            rows.append(("mcp: each tool runs, IDs T001-T004 in order",
                         not any(err for err, _ in replies) and ids == ["T001", "T002", "T003", "T004"],
                         str(ids)))
            rows.append(("mcp: results match calling the tool directly",
                         replies[2][1]["result"] == run_detections("synthetic_dns.pcap")))

            bad_tool = await session.call_tool("delete_file", {"path": "synthetic_dns.pcap"})
            bad_path = await session.call_tool("get_capture_summary", {"path": "../main.py"})
            rows.append(("mcp: unknown tool refused",
                         bad_tool.is_error and "unknown tool" in bad_tool.structured_content["result"]["error"],
                         str(bad_tool.structured_content)))
            rows.append(("mcp: path outside samples/ refused",
                         bad_path.is_error and bad_path.structured_content["result"]["error"].startswith("refused"),
                         str(bad_path.structured_content)))
            run_id = bad_path.structured_content["run_id"]

    with open(os.path.join(LOG_DIR, f"{run_id}.jsonl"), encoding="utf-8") as f:
        log = [json.loads(line) for line in f]
    rows.append(("mcp: all six calls logged, refusals included",
                 [e["call_id"] for e in log] == [f"T00{i}" for i in range(1, 7)]
                 and [e["tool"] for e in log[4:]] == ["delete_file", "get_capture_summary"]
                 and all("error" in e["result"] for e in log[4:]),
                 f"{len(log)} lines in {run_id}.jsonl"))
    return rows


if __name__ == "__main__":
    results = asyncio.run(run_checks())
    for name, ok, *detail in results:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail[0]})" if detail and not ok else ""))
    sys.exit(0 if all(ok for _, ok, *_ in results) else 1)
