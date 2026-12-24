# AI agents

`subzada mcp` lets an AI agent work with your scans through the
[Model Context Protocol](https://modelcontextprotocol.io). It is a local program
that talks over standard input and output. It opens no port and sends nothing by itself,
but what the agent reads goes to the model that the agent uses.

In Claude Code, register it once:

```
claude mcp add subzada -- subzada mcp --allow example.com
```

Then ask, for example: "Scan example.com with subzada and tell me what to look at first."

Most other clients take a configuration like this one:

```json
{
  "mcpServers": {
    "subzada": {
      "command": "subzada",
      "args": ["mcp", "--allow", "example.com"]
    }
  }
}
```

On Windows, give the full path of `subzada.exe` unless its folder is in `PATH`.

| Tool | What it does |
|---|---|
| `list_scans` | domains with stored scans |
| `get_overview` | statistics, conclusions, cloud storage, related domains, coverage and changes of the latest scan |
| `get_hosts` | hosts, with search (several texts separated by commas), priority filter and pages |
| `get_report` | a report with the function and environment of each host, and the naming patterns |
| `explain_host` | the evidence for one host |
| `learn_patterns` | names that follow the target's naming patterns but were not seen; unchecked guesses |
| `scan_domain` | a new scan; only with `--allow` |

`scan_domain` also takes up to 500 host names that the agent thinks may exist. So the agent can
read the naming patterns, propose names and learn which are real: DNS checks each one, the
answer lists which exist and which were not confirmed, and names outside the domain are ignored. This needs no AI settings in Subzada and no API key.

A scan can take minutes. A client that sends a progress token hears every 10 seconds that the
scan is still running. When the client closes the connection, the scan stops without an answer.

## Checking the connection

`scripts/mcp-check/check.py` calls every tool with the official MCP Python SDK, as an agent's
client does. Its scan is passive: only public data sources are asked about the domain.

```
python -m pip install mcp
python scripts/mcp-check/check.py ./subzada example.com
```

With `standard` after the domain, it also lets DNS check a real and an invented name. Use that
only for a domain that you may scan.

## Limits

- Without `--allow`, an agent can only read. With it, an agent can scan exactly the
  domains you list, one at a time, in the modes `passive`, `standard`, `learn`, `probe` or `auto`.
  Allow only what you own or may test.
- Page titles and names come from strangers, and could contain text that tries to
  instruct the agent. The server says so to the agent, but that is no guarantee. Give an
  agent that reads scan results no rights that such a text could abuse.
- API keys never appear in the answers.
