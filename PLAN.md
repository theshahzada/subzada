# Plan: making Subzada a serious competitor

Status: **approved on 2026-12-25 with all ten essential items, O1 and O2; built on 2026-12-26.** What was measured
afterwards is in [docs/comparison.md](docs/comparison.md). The evidence for the plan is in
[AUDIT.md](AUDIT.md); numbers such as A1 or M2 refer to the defects listed there.

The order is by value: measure first, then stop reporting wrong things, then find more.
Expected benefits are **estimates** unless they say "measured". An item that does not reach its
target in the measurement is taken out again or stays off by default.

Sizes: S is a small change in one or two files, M touches one package, L touches several.

## What "best" will mean

| Goal | Target | How it is shown |
|---|---|---|
| False hosts, lab | 0, with rotating wildcards too | lab with known truth |
| Real hosts lost through a bad resolver, lab | under 1 %, and a warning | lab with one lying server of four |
| Hosts found, passive, without keys | at least as many as every other tool in every round | real domains, 3 or more rounds |
| Time, passive | no slower than Subfinder with DNS checks | same runs |
| Memory | under 100 MB on ordinary targets | Linux, `time` |
| Install and first scan | under 5 minutes, no configuration | a timed try on a clean machine |

Being first everywhere is not promised. The final report will name the places where another tool wins.

## Essential

### E1. A benchmark that can be trusted (L)

- **Problem:** today's lab tests only whether given names are judged correctly, not discovery. It gives
  a program that does nothing "0 missed" (B1). `real` ignores `-bin subfinder-nW=`, keeps no names,
  runs once and always starts with Subzada (B2, B3). Every later claim depends on this.
- **Approach:**
  - A local DNS zone with a known answer list, served to all tools: about 2,000 hosts, nested, rotating
    and alias wildcards, real hosts inside wildcard zones, server errors, packet loss, one lying
    resolver, delegated zones. Active methods of each tool run against it with the same word list.
  - `real`: rounds with changing order, clean home folder for every tool, names saved, three
    independent resolvers, a third verdict "unverified", several wildcard probes per name.
  - Mean and spread, precision, recall (lab only), time, CPU, peak memory, errors. Raw files are kept.
- **Benefit:** numbers others can repeat. Measured by itself: a do-nothing tool must score 0 % recall
  and a tool that reports everything must score low precision.
- **Costs:** the largest test code in the repository; Linux needed for BBOT, Amass, CPU and memory. No
  new Go dependency, no keys. Nothing changes for users.

### E2. Correct wildcard decisions (M)

**Partly done, uncommitted:** rotating wildcards and record types (A1, A4). In the test, 0 false hosts instead of 1,604 of 2,000.
Still open: a failed probe as its own state (A7), "unverified" as a result, and judging earlier names again.

- **Problem:** rotating wildcards produce false hosts: **241 of 2,000** invented names with 32
  addresses, **1,557** with 256 (A1, measured). Provably real hosts are dropped (A4). A failed probe
  counts as "no wildcard" (A7).
- **Approach:**
  - Three states per zone: no wildcard, wildcard, unknown. Unknown is probed again and never treated as "no".
  - If probes keep bringing new addresses, the zone is marked rotating. A name there counts as real only
    if its answer stays the same over repeated questions to different resolvers and lies outside the
    pool's networks, or if an independent source supports it. Otherwise it is "unverified".
  - Compare the record type too: an explicit alias under an address wildcard is real.
  - Judge earlier names again when more of the pool becomes known.
- **Benefit:** target 0 false hosts at pool sizes 4 to 256, and no loss of the explicit records in the lab.
- **Costs:** a few more queries, only in wildcard zones. No dependency.

### E3. A second opinion before a host is thrown away (M)

- **Problem:** with one of four resolvers wrongly saying "does not exist", **672 of 2,000** real hosts
  disappeared without a warning (A2, measured).
- **Approach:** a name that a source reported is dropped only when two different resolvers agree.
  Disagreements are counted per resolver; one that is often outvoted is taken out, with a warning.
- **Benefit:** target under 1 % lost in the same test.
- **Costs:** one more query for each dead sourced name. Many sourced names are dead (548 of 564 from
  Subfinder in one round), so DNS queries in the default mode could nearly double. At 300 queries a
  second that is about 2 seconds for 550 names. Guessed names are not asked twice.

### E4. Better guesses on larger targets (S)

- **Problem:** the candidate list fills up in alphabetical order. From **250** known hosts on, `web01`
  no longer led to `web02` (A3, measured).
- **Approach:** score every candidate first and keep the best with a bounded heap; leave out names
  already tried before the limit applies.
- **Benefit:** the best guesses are made at any size. Measured by hidden hosts found per 1,000 queries
  in the lab, at 100, 1,000 and 10,000 known hosts.
- **Costs:** slightly more CPU for generating; memory stays bounded.

### E5. Use the names Subzada already sees (M)

- **Problem:** alias targets of guessed hosts and names in MX, NS and TXT records of sub-hosts are lost
  (A5). Guesses that ended in a server error disappear (A6). Servers that answer "no data" for
  everything cause pointless recursion: 400 guesses became 10,473 queries (A12).
- **Approach:** one queue for new names, whatever stage they come from, with a limit on depth and size.
  Failed guesses get one late retry and are counted. The wildcard test also covers "no data" answers.
- **Benefit:** every in-scope name seen in an answer is checked. Measured in the lab.
- **Costs:** few extra queries.

### E6. Steadier free sources, and one more (M)

- **Problem:** the Web Archive answered about one request in three during the tests and crt.sh returned false
  404s; 0.3.0 gave up too early and found 20 to 22 of 25 hosts depending on the round, and only 1 of 8 for one domain in a run on Linux. Some sources stop at a page limit
  and call that success (A9).
- **Approach:**
  - Finish the uncommitted change (22 hosts in each of 3 rounds, measured), but retry only server errors
    and not refused connections (A8), and give it a time limit, because it took longer
    (about 210, 149 and 148 seconds against 82, 103 and 104).
  - Simplify the scheduler while at it; it is the densest code in the project.
  - Add **`subdomain.app`**: no key, 1 to 2 seconds, and it knew three real hosts of `zonetransfer.me`
    that Subzada had missed in three runs (measured, one request per domain). theHarvester found them too. Its terms page could not be
    read (403), so its terms have to be read before it goes in.
  - Say "stopped at the page limit" in the source report.
- **Benefit:** target 25 of the 25 known hosts on the three practice domains without a zone transfer, and
  a passive scan no slower than 0.3.0. Measured in E1.
- **Costs:** one more free service that can change or vanish. No key.

### E7. A confidence for every host (M)

- **Problem:** results carry their sources and a priority but no confidence, and a host found by guessing
  loses its origin in the next scan: sources become only `history` and the score drops from 10 to 0 (A10).
- **Approach:** `confirmed`, `likely`, `unverified`, each with a one-line reason, from fixed rules (DNS
  agreement, wildcard state, number of independent sources). New fields in JSON, CSV, HTML and MCP; the
  plain list stays as it is. History keeps the original sources, and interrupted scans no longer push
  out complete ones (A11).
- **Benefit:** users can see what to trust. Measured: in the lab, `confirmed` must be at least 99.9 % right.
- **Costs:** new output fields, which add to the format without breaking it.

### E8. AI agents and automation stay inside the scope (M)

- **Problem:** with `subzada mcp --allow example.com`, an agent can start brute force and zone-transfer
  attempts through `mode: auto` (**2,368 queries against 45** in standard mode, measured), and there is no way to
  exclude hosts (M1, M2). Misspelled arguments are ignored: asking for passive with a wrong key ran an
  ordinary scan (M3). `--auto` overrides `--brute=false` (A13). Screenshots can load pages outside the scope (A14).
- **Approach:**
  - `mcp --exclude`, and an exclusion list in the configuration that applies to every command.
  - `mcp --allow-active`: without it, `auto` and `learn` are refused with a clear message.
  - Unknown arguments are refused; the user's defaults no longer change what a mode means; incomplete
    scans are marked; results also come as structured data with a schema.
  - Long scans run as jobs: start, status, result, cancel.
  - `--auto` respects what was switched off. The screenshot browser is limited to scope hosts.
- **Benefit:** no request outside the scope in a test that tries every tool and argument.
- **Costs:** **this changes behaviour:** people who use `auto` or `learn` through MCP must add one
  option. Screenshots of pages that load content from other hosts can look incomplete.

### E9. No silent failures in web checks and AI cost (S)

- **Problem:** in repeated tests with 5,000 hosts on Windows, Subzada once found 10 of 3,773 services
  without a warning (W1; httpx had the same trouble). `max_cost` has no effect for model names with a date (I1).
- **Approach:** reuse connections, notice when the system has no free ports, slow down and warn. Match
  prices by model family and stop when a price is unknown and a limit is set.
- **Benefit:** three lab runs in a row all find 3,773 of 3,773, or say why not.
- **Costs:** none for users.

### E10. Honest documentation and the release (S)

- **Problem:** `docs/comparison.md` leads with version 0.1.0, and `docs/research.md` has seven mistakes (section 5
  of the audit).
- **Approach:** one table for the newest version at the top, older results under "History", only numbers from E1.
  Correct `research.md`, README, changelog and release notes. Say that `--learn` also turns on variations.
- **Costs:** time only. Nothing is pushed without a yes.

## Optional

Ranked. Each one goes in only if E1 shows a gain.

| | Item | Problem and approach | Expected benefit, and the measure | Costs |
|---|---|---|---|---|
| O1 | Check delegated sub-zones (S) | Zone transfer, NSEC and SRV are tried only for the main domain. Do the same for each sub-zone, in active mode. | Whole hidden zones on larger organizations; hosts per 100 queries in the lab | a few queries per zone, active only |
| O2 | Repeat learned patterns until nothing is new (M) | `--learn` makes one pass per round. Loop while the yield is good, stop early otherwise. | More than the 42 of 94 hidden names found today, with fewer queries | more DNS queries, active only |
| O3 | AI only where it wins (S) | In the invented zones, models found 24 to 38 more names than the 42 without AI (measured before). Not measured on real domains. Test on and off, and keep it an option. | New real hosts per 100 guesses against `--learn` with the same number of guesses | **paid calls**; about $0.01 to $0.17 per evaluation run so far. I will give the price and ask first |
| O4 | Second archive (S) | Arquivo.pt as a stand-in when the Web Archive fails; Common Crawl by year instead of the three newest. | Steadier results; no new hosts on the practice domains (measured) | two more services |
| O5 | More names from public texts (S) | SPF includes, `robots.txt`, `sitemap.xml`, MTA-STS, inside the scope. | Small | web requests, active only |
| O6 | Neighbouring addresses (M) | Reverse DNS for ranges the organization owns; never for cloud and CDN ranges. | Forgotten hosts on own networks | many queries; opt-in |
| O7 | Longer SRV list (S) | 40 service names today. | Small, mostly for companies | a few queries per zone |
| O8 | Easier installation (S) | Container image, Scoop, Homebrew. | First scan in less time; timed on clean machines | more to maintain; publishing needs a yes |

## Not recommended

- **Hudson Rock and VantaPrism as sources:** the data comes from malware-infected computers.
- **Reading search engine pages:** breaks their terms and stops working often.
- **crt.sh's database port:** needs a driver, and the port is often blocked. E6 covers most of the gain.
- **Bundling other programs, a database or a server:** would cost the single binary its main advantage.
- **ScanMalware, Shodan CT, Hexawatch, bgp.he.net now:** they answered but added nothing new on the practice domains.

## Order of work

1. E1, then a full "before" measurement of 0.3.0.
2. E2, E3 and E4: accuracy and guessing.
3. E5, E6 and E9.
4. E7 and E8: output and scope.
5. O1 and O2, then O3 once its cost is approved.
6. Full comparison, E10, then stop before any push.

Each item gets its own commit with tests. After each: `gofmt`, `go vet`, `go test ./...`, the race test
(on Linux) and builds for Windows, Linux and macOS.

## Decisions needed

1. **Approve the plan:** all ten Essential items plus O1 and O2 are recommended.
2. **The uncommitted change** in `internal/source` stays as it is until then and becomes part of E6.
3. **E8 changes the MCP default.** Recommended: safe by default, with `--allow-active` to get today's behaviour.
4. **Real domains for the comparison.** Before any scan I will propose a list of bug bounty programs, with a
   link to the rule that allows it for each, and wait for a yes. Until then only the practice domains are scanned.
