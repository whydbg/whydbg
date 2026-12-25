"""End-to-end MCP check: start whydbg-mcp over stdio and call each tool.

Run inside the Linux dev container after building build/uaf.
"""

import asyncio
import json
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main() -> int:
    params = StdioServerParameters(command=sys.executable, args=["-m", "whydbg.mcp_server"],
                                    env=dict(os.environ))
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            tools = sorted(t.name for t in (await s.list_tools()).tools)
            print("tools:", tools)

            async def call(name, **kw):
                res = await s.call_tool(name, kw, read_timeout_seconds=600)
                text = res.content[0].text if res.content else ""
                if getattr(res, "is_error", None) or getattr(res, "isError", None):
                    raise SystemExit(f"{name} failed: {text}")
                return json.loads(text) if text.startswith("{") else text

            start = await call("debug_start", program="build/uaf")
            print("stop:", start["stop"].splitlines()[-1])
            ex = await call("explain_crash")
            print("verdict:", ex["verdict"]["kind"], "-", ex["verdict"]["text"])
            await call("gdb_command", command="frame function main")
            g = await call("object_graph", expression="u")
            print("graph:", [(n["id"], n["status"]) for n in g["nodes"]])
            h = await call("heap_summary")
            print("summary states:", h["states"])
            ww = await call("who_wrote", address="&u->greet")
            print("who_wrote last:", ww["last_write"]["site"], ww["last_write"]["new"])
            assert ex["verdict"]["kind"] == "use-after-free"
            assert ww["last_write"]["site"]["func"] == "write_note"
            if os.path.isdir("build/triage/crashes"):  # made by scripts/check-triage.py
                t = await call("triage_crashes", program="build/triage/recparse",
                               crashes=["build/triage/crashes"])
                print("triage:", [(g["kind"], g["count"]) for g in t["groups"]])
                assert len(t["groups"]) == 3
    print("MCP OK")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
