# What was tested, and how

`go test ./...` needs no network. It uses a DNS server and web servers on the
local machine. Every source is run against prepared responses, including errors
that a service hides in a successful answer.

## Checked on 2026-12-24

| Check | Result |
|---|---|
| Test suite on Windows 11 and Linux (WSL 2) | passed |
| Builds for Linux, Windows, macOS (each Intel and ARM) and FreeBSD | all compile; the one for FreeBSD was never run. The tests also pass as a 32-bit Windows program |
| Race detector on Linux | no races |
| Known vulnerabilities (`govulncheck`) | none |
| Same settings on Windows, on Linux and through the agent interface | the same hosts for three practice domains |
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
| Faults: rate limits, server errors, answers that hang, break off or are garbage, dead resolvers or proxy, Ctrl+C, damaged configuration and history | the scan goes on or ends with a clear message; what was found is kept |
| API keys in output, reports, history and errors | searched for with made-up keys: none |
| Networks | live, for the practice domains |
| Virtual hosts, `--auto`, conclusions | offline DNS and web servers; `--auto` also live |
| Cloud storage | prepared answers, and the real providers with public research data and names that nobody has (`SUBZADA_LIVE=1 go test ./internal/probe -run RealProviders`). Azure: only a missing account |
| Language models | two real local models, Qwen3 4B through llama.cpp and Llama 3.2 3B through Ollama: evaluation, live scan and report, see [ai.md](ai.md#real-models). Claude Haiku 5.5, Sonnet 5.6 and Opus 5.6: evaluation through the real API; no live scan with them yet. OpenAI: stand-in servers only |
| Agent interface | Claude Code connects. The official MCP Python SDK passed 23 of 23 checks on Windows, with every tool. A real local model (Qwen3 4B) worked alone with the tools: it scanned, found out that one proposed name exists and the other does not, read the report, and declined a domain that was not allowed. **Not yet with a Claude model** |
| Webhooks | tested with a local server, not with Discord or Slack |
| Test suite on Linux, Windows and macOS (Apple and Intel chips), race detector on Linux | runs on GitHub for every push |

## Checked on 2026-12-26, for the changes after 0.3.0

| Check | Result |
|---|---|
| Test suite on Windows 11 and Linux (WSL 2) | passed |
| Builds for Linux, Windows, macOS (each Intel and ARM) and FreeBSD | all compile; only the ones for Windows and Linux on Intel were run |
| Race detector on Linux (WSL 2) | no races in 19 packages |
| Known vulnerabilities (`govulncheck`) | none |
| Checking names in the lab | 5,000 of 5,000 hosts right among 6,751 names, none wrong |
| Agent interface with the official MCP Python SDK on Windows | 30 of 30 checks, passive and with `standard`; no language model was involved |
| Scans in the background: start, status, cancel | live, for a practice domain; more cases offline |
| Screenshots that load nothing outside the scope | live, for the eight hosts of a practice site; refusing other hosts is tested offline |
| Web checks when the computer has no free ports | 3,773 of 3,773 services found on Windows, where 0.3.0 found between 9 and 623 without a word. The warning itself was seen in tests only |
| Wildcards with changing addresses, resolvers that lie or fail | in the [lab](benchmark.md#discover-finding-hosts-with-ground-truth), not at a real domain |
| Delegated sub-zones | offline zone only |
| Real hosts behind a wildcard, by other records or DNSSEC signature | offline DNS servers only, not at a real signed domain |
| Real hosts behind a wildcard, by certificate | offline with four kinds of server, and live on `badssl.com` |

## Checked on 2027-01-01, for 0.5.0

| Check | Result |
|---|---|
| Test suite on Linux, Windows and macOS, each on Intel and ARM | passed on GitHub on 2026-12-30, and runs there for every push. It was the first time on Linux and Windows on ARM |
| Builds for FreeBSD | compile, never run |
| Race detector on Linux (WSL 2) | no races |
| Known vulnerabilities (`govulncheck`) | none |
| Large domains, reverse DNS, search next to known addresses | live, see [comparison.md](comparison.md#four-very-large-domains) |
| Asking the name servers of a zone directly | invented zones, and live on `badssl.com`, where it found nothing |
| `--no-page-text` | a stored scan with hostile text in every field that a stranger can write; no agent tool repeats it. No language model was involved |
| Sources with a key | most of them still with prepared answers only |

## Own code

`python scripts/similarity/check.py DIRECTORY` looks for passages that Subzada shares with the source code of other
tools, also when names were changed. Run on 2026-12-26 against Subfinder, Amass, httpx, Assetfinder, alterx, dnsgen,
Findomain, BBOT, Sublist3r, theHarvester and SubdomainX:

- without names, texts and numbers, at most 0.6 % of the code matches any one of them. Outside of tests these are lists of
  words, which look the same in every program
- word for word, matches are found only with Subfinder, Amass and httpx (0.1 to 0.6 %) and one line with alterx. They are standard Go for tests, such as
  starting a local web server

This finds copied passages. It cannot tell where an idea came from; [research.md](research.md) lists what was learned from whom.

## Speed

Measured with `go test -bench` on one 16-thread Windows computer, against a DNS
server on the same machine. These numbers show the cost of the program, not the
speed of a real scan, which the resolvers and the query rate (300 to 1,500
per second unless set) determine.

| Measurement | Result |
|---|---|
| Lookup with shared sockets | 14.6 µs |
| Lookup with one socket per query, same library | 117 µs |
| Brute force with 200,000 words, whole pipeline | 56,000 names/s, 29 MB of heap at the peak |

See [comparison.md](comparison.md) for a comparison with other tools.

```
go test -run xxx -bench . ./internal/resolve ./internal/engine
```
