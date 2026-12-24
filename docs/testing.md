# What was tested, and how

`go test ./...` needs no network. It uses a DNS server and web servers on the
local machine. Every source is run against prepared responses, including errors
that a service hides in a successful answer.

## Checked on 2026-12-24

| Check | Result |
|---|---|
| Test suite on Windows 11 and Linux (WSL 2) | passed |
| Build for FreeBSD | compiles, not run |
| Scans of test domains (`vulnweb.com`, `zonetransfer.me`) | worked, including a zone transfer |
| Probing compared with `curl` on six hosts | same services and status codes |
| Screenshots with Chrome on Windows | worked |
| HTML report in a browser, light and dark | worked |
| Completion in bash and PowerShell | worked |
| Completion in zsh and fish | not tried |
| Hidden key input in a Linux terminal | worked, the key is not shown |
| Sources without a key | 12 of 13 returned names; crt.sh was failing |
| Unclaimed addresses | texts taken from unused names at each service; no real unclaimed alias was available to test |
| Sources with a key | simulated only, except those that also work without one |
| Networks | live, for the practice domains |
| Virtual hosts, `--auto`, conclusions | offline DNS and web servers; `--auto` also live |
| Cloud storage | prepared answers, and the real providers with public research data and names that nobody has (`SUBZADA_LIVE=1 go test ./internal/probe -run RealProviders`). Azure: only a missing account |
| Language models | one real local model (Qwen3 4B) in the evaluation, a live scan and a report, see [ai.md](ai.md#real-models). Ollama, OpenAI and Claude: stand-in servers only; the Claude API was reached, but only refused a wrong key and an account without credits |
| Agent interface | Claude Code connects and lists the tools; a live scan, a refused scan and queries with a small test client. The official MCP Python SDK passed 18 of 18 checks on Linux, with the build before the merge of the current AI layer; not repeated since. Not yet a whole conversation with a model |
| Webhooks | tested with a local server, not with Discord or Slack |
| Test suite on Linux, Windows and macOS (Apple and Intel chips), race detector on Linux | runs on GitHub for every push |

## Speed

Measured with `go test -bench` on one 16-thread Windows computer, against a DNS
server on the same machine. These numbers show the cost of the program, not the
speed of a real scan, which the resolvers and the default of 300 queries per
second determine.

| Measurement | Result |
|---|---|
| Lookup with shared sockets | 14.6 µs |
| Lookup with one socket per query, same library | 117 µs |
| Brute force with 200,000 words, whole pipeline | 56,000 names/s, 29 MB of heap at the peak |

See [comparison.md](comparison.md) for a comparison with other tools.

```
go test -run xxx -bench . ./internal/resolve ./internal/engine
```
