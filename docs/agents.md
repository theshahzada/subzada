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
| `get_overview` | statistics, conclusions, cloud storage, related domains, coverage, changes and `next_steps` (techniques not used yet, with their cost) of the latest scan |
| `get_hosts` | hosts, with search (several texts separated by commas), priority filter and pages |
| `get_report` | a report with the function and environment of each host, and the naming patterns |
| `explain_host` | the evidence for one host |
| `learn_patterns` | names that follow the target's naming patterns but were not seen; unchecked guesses |
| `scan_domain` | a new scan, and waits for it; only with `--allow` |
| `start_scan`, `scan_status`, `scan_result`, `cancel_scan` | the same in the background; only with `--allow` |
| `check_names` | which of up to 500 host names exist, by DNS alone and within seconds; only with `--allow-active` |

All but `get_report` and `explain_host` also answer with structured data and describe it in a schema.
A tool refuses arguments that it does not have, so a misspelled mode does not start another scan than the one meant.

## What an agent may do

| Started with | The agent can |
|---|---|
| `subzada mcp` | read stored scans |
| `--allow example.com` | also scan this domain in the modes `passive` and `standard`: data sources and DNS checks |
| `--allow example.com --allow-active` | also guess names and contact web servers: the modes `learn`, `probe` and `auto`, and names it proposes |
| `--exclude pay.example.com` with either | the same, but never this host |

With `--no-page-text`, answers leave out what strangers can write freely, so that nobody can address your agent that way: page titles, headers,
the paths of redirects, TXT and CAA records, and what a certificate says apart from its host names. Host names stay, because they are the
result, and so does the network's name in public routing data.

The `exclude` list in the [configuration](configuration.md#hosts-that-no-scan-may-touch) applies as well. The other defaults in
your configuration do not change which stages a mode has.

With `--allow-active`, the scan tools also take up to 500 host names that the agent thinks may exist. So the agent can
read the naming patterns, propose names and learn which are real: DNS checks each one, the
answer lists which exist and which were not confirmed, and names outside the domain are ignored. This needs no AI settings in Subzada and no API key.

A scan can take minutes. A client that sends a progress token hears every 10 seconds that the
scan is still running. When the client closes the connection, scans stop, also those in the background.
A scan that was interrupted is marked as `partial` in every answer.

## Checking the connection

`scripts/mcp-check/check.py` calls every tool with the official MCP Python SDK, as an agent's
client does. Its scan is passive: only public data sources are asked about the domain.

```
python -m pip install mcp
python scripts/mcp-check/check.py ./subzada example.com
```

With `standard` after the domain, it adds `--allow-active` and also lets DNS check a real and an invented name. Use that
only for a domain that you may scan.

## Limits

- An agent can scan exactly the domains you list, one at a time. Allow only what you own or may test.
- Page titles and names come from strangers, and could contain text that tries to
  instruct the agent. The server says so to the agent, but that is no guarantee. Give an
  agent that reads scan results no rights that such a text could abuse.
- API keys never appear in the answers.
