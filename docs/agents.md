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
| `get_hosts` | hosts, with search, priority filter and pages |
| `get_report` | a report with the function and environment of each host, and the naming patterns |
| `explain_host` | the evidence for one host |
| `scan_domain` | a new scan; only with `--allow` |

`scan_domain` also takes up to 500 host names that the agent thinks may exist. So the agent can
read the naming patterns, propose names and learn which are real: DNS checks each one, and
names outside the domain are ignored. This needs no AI settings in Subzada and no API key.

## Limits

- Without `--allow`, an agent can only read. With it, an agent can scan exactly the
  domains you list, one at a time, in the modes `passive`, `standard`, `learn`, `probe` or `auto`.
  Allow only what you own or may test.
- Page titles and names come from strangers, and could contain text that tries to
  instruct the agent. The server says so to the agent, but that is no guarantee. Give an
  agent that reads scan results no rights that such a text could abuse.
- API keys never appear in the answers.
