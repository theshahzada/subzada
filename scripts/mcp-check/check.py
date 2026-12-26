"""Checks "subzada mcp" with the official MCP Python SDK, as an agent host would.

    python3 -m venv .venv && .venv/bin/pip install mcp
    .venv/bin/python scripts/mcp-check/check.py ./subzada [domain [standard]]

It starts the server with a temporary SUBZADA_HOME and --allow <domain>, does
the handshake, lists the tools and calls each of them once. scan_domain runs in
passive mode, so only public data sources are asked and nothing is sent to the
domain itself. The default domain is example.com. With "standard", it also
starts the server with --allow-active and proposes a real and an invented name,
which DNS has to tell apart: only for a domain that you may scan.
"""

import asyncio
import json
import os
import sys
import tempfile
import time

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


def attr(obj, snake, camel):
    """Version 2 of the SDK names fields in snake_case, version 1 in camelCase."""
    return getattr(obj, snake) if hasattr(obj, snake) else getattr(obj, camel)


def failed(result):
    return attr(result, "is_error", "isError")


def text(result):
    return "".join(getattr(c, "text", "") for c in result.content)


async def main(binary, domain, standard):
    home = tempfile.mkdtemp(prefix="subzada-mcp-")
    params = StdioServerParameters(command=binary, args=["mcp", "--allow", domain] + (["--allow-active"] if standard else []),
                                   env={**os.environ, "SUBZADA_HOME": home})
    checks = []

    def check(name, ok, detail=""):
        checks.append((name, ok))
        print(("PASS " if ok else "FAIL ") + name + (": " + detail if detail else ""), flush=True)

    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            info = attr(init, "server_info", "serverInfo")
            check("initialize", info.name == "subzada",
                  f"protocol {attr(init, 'protocol_version', 'protocolVersion')}, server {info.name} {info.version}")
            check("instructions", bool(init.instructions))
            await session.send_ping()
            check("ping", True)

            tools = {t.name: t for t in (await session.list_tools()).tools}
            check("tools/list", {"list_scans", "get_overview", "get_hosts", "get_report", "learn_patterns", "explain_host",
                                 "scan_domain", "start_scan", "scan_status", "scan_result", "cancel_scan"} | ({"check_names"} if standard else set()) == set(tools),
                  ", ".join(sorted(tools)))
            for t in tools.values():
                check(f"schema of {t.name}", attr(t, "input_schema", "inputSchema").get("type") == "object")

            r = await session.call_tool("get_overview", {"domain": domain})
            check("get_overview before any scan is an error", failed(r), text(r)[:80])

            r = await session.call_tool("scan_domain", {"domain": "not-allowed.example"})
            check("scan of a domain that was not allowed is refused", failed(r), text(r)[:100])

            r = await session.call_tool("scan_domain", {"domain": domain, "mode": "destroy"})
            check("an unknown mode is refused", failed(r), text(r)[:100])

            r = await session.call_tool("scan_domain", {"domain": domain, "scan_mode": "passive"})
            check("a misspelled argument is refused", failed(r), text(r)[:100])

            if not standard:
                r = await session.call_tool("scan_domain", {"domain": domain, "mode": "auto"})
                check("an active mode needs --allow-active", failed(r), text(r)[:100])

            progress = []

            async def heard(done, total, message):
                progress.append(message)

            start = time.time()
            r = await session.call_tool("scan_domain", {"domain": domain, "mode": "passive"}, progress_callback=heard)
            overview = json.loads(text(r)) if not failed(r) else {}
            check("scan_domain passive", not failed(r) and overview.get("domain") == domain,
                  f"{time.time() - start:.0f}s, {overview.get('stats', {}).get('reported', '?')} hosts")

            r = await session.call_tool("list_scans", {})
            scans = json.loads(text(r))["domains"]
            check("list_scans", any(s["domain"] == domain for s in scans), text(r)[:100])

            r = await session.call_tool("get_hosts", {"domain": domain, "limit": 5})
            hosts = json.loads(text(r))
            check("get_hosts", not failed(r) and "hosts" in hosts, f"{hosts.get('matching')} matching")

            if hosts.get("hosts"):
                name = hosts["hosts"][0]["host"]
                r = await session.call_tool("explain_host", {"host": name})
                check("explain_host", not failed(r) and name in text(r), text(r).splitlines()[0] if text(r) else "")

            took = time.time() - start
            check("progress during a long scan", took < 11 or len(progress) > 0, f"{len(progress)} messages")

            r = await session.call_tool("start_scan", {"domain": domain, "mode": "passive"})
            job = json.loads(text(r))["job"]
            await session.call_tool("cancel_scan", {"job": job})
            for _ in range(100):
                r = await session.call_tool("scan_status", {"job": job})
                state = attr(r, "structured_content", "structuredContent")["state"]
                if state != "running":
                    break
                await asyncio.sleep(0.1)
            check("a scan in the background can be cancelled", state == "cancelled", state)
            r = await session.call_tool("scan_result", {"job": job})
            check("a cancelled scan has no result", failed(r), text(r)[:100])

            r = await session.call_tool("get_report", {"domain": domain})
            check("get_report", not failed(r) and domain in text(r), text(r).splitlines()[0] if text(r) else "")

            r = await session.call_tool("learn_patterns", {"domain": domain, "limit": 5})
            guesses = json.loads(text(r)) if not failed(r) else {}
            check("learn_patterns", not failed(r) and len(guesses["unchecked_guesses"]) <= 5, str(guesses.get("unchecked_guesses")))

            if standard:
                fake = f"invented-{os.getpid()}.{domain}"
                r = await session.call_tool("scan_domain", {"domain": domain, "mode": "standard", "names": ["www." + domain, fake]})
                r2 = await session.call_tool("get_hosts", {"domain": domain, "limit": 200})
                found = {h["host"] for h in json.loads(text(r2)).get("hosts", [])}
                check("DNS accepts a real proposed name and rejects an invented one",
                      not failed(r) and "www." + domain in found and fake not in found
                      and json.loads(text(r))["proposed_names"] == {"exist": ["www." + domain], "not_confirmed": [fake]},
                      f"{len(found)} hosts")

                r = await session.call_tool("check_names", {"domain": domain, "names": ["www." + domain, fake]})
                got = json.loads(text(r)) if not failed(r) else {"exist": [], "not_confirmed": []}
                check("check_names tells them apart", [h["host"] for h in got["exist"]] == ["www." + domain]
                      and [h["host"] for h in got["not_confirmed"]] == [fake], text(r)[:100])

            try:
                r = await session.call_tool("no_such_tool", {})
                check("unknown tool is an error", failed(r))
            except Exception as e:  # a JSON-RPC error is also correct
                check("unknown tool is an error", True, type(e).__name__)

    bad = [n for n, ok in checks if not ok]
    print(f"\n{len(checks) - len(bad)} of {len(checks)} checks passed")
    return 1 if bad else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(asyncio.run(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "example.com", "standard" in sys.argv[3:])))
