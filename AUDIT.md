# Audit: Subzada 0.3.0 and eight reference tools

2026-12-25, commit `a5566cc` (tag `v0.3.0`). The findings describe that version. A1 and A4 have been fixed since then,
in the working copy and not yet committed (see the note below the defects). The proposals are in
[PLAN.md](PLAN.md).

How far each statement goes:

- **measured**: run for this audit, with the result shown
- **repeated**: found by an audit helper (a second AI agent) and confirmed by a separate test or by reading the code again
- **helper**: found by an audit helper in an experiment, not repeated
- **read**: from the source code only

## 1. Summary

**Strong:** in three rounds on small practice domains Subzada found the most existing hosts, reported no dead name, needed
the least memory, and does it as one file without configuration. All tests pass.

**Not strong enough yet:**

1. With `--brute`, wildcards that answer with changing addresses produce false hosts: 1,557 of 2,000 invented names in the worst test.
2. One resolver of four that wrongly says "does not exist" hides a third of the real hosts, without a warning.
3. On targets with about 250 or more known hosts, some of the best guesses are never tried.
4. An AI agent can start active techniques through MCP although the user only allowed the domain.
5. When free sources fail, it can miss nearly everything: 1 of 8 hosts in one run, while Subfinder found 7.
6. The benchmark cannot show any of this. It does not test discovery, and it gives a program that does nothing "0 missed".

The practice domains are too small to show points 1 to 3. **A lead there does not make Subzada the best tool.**

## 2. Comparison matrix

Versions read: BBOT `a12d40c` (3.1.1), Subfinder `2197094` (2.17.0), Amass `a284d25` (5.1.3), Assetfinder `4e95d87`,
Sublist3r `729d649`, theHarvester `c755034`, reconFTW `3925211`, Web-check `e1c4b2a` (2.4.10). Ideas only were noted.
No code was copied.

| Tool | Discovery | DNS and wildcards | Accuracy safeguards | Performance | Architecture and use | Best at | Slow, noisy or wrong | **Opportunity for Subzada** |
|---|---|---|---|---|---|---|---|---|
| **BBOT** (Python, AGPL) | 48 subdomain modules, about 14 without a key; brute force with 5,000 words, mutations learned from the target, SRV, certificates, page content; results feed back | 10 random labels per parent and record type, nested; separate resolvers for brute force | 100 invented names mixed into brute force; the batch is dropped if more than 5 resolve | many modules at once; heavy | event pipeline with the origin path of each result; Linux only, wants system packages | recursion across sources, mutations, nested wildcards | "passive" preset still contacts Microsoft and the target's mail policy host; one shared address counts as wildcard; a failed probe counts as "no wildcard" (read) | repeat learned patterns until they stop paying; three wildcard states; show confidence, which BBOT lacks; no installation |
| **Subfinder** (Go, MIT) | 53 passive sources, 15 usable without a key, 7 of those off by default | only with `-nW`: three random names at the top domain; one shared address drops the host | strict matching of the domain | all sources at once, light | one package per source, JSON, key rotation; one file | number and care of sources | without `-nW` most output can be dead; no guessing | match its source upkeep, verify by default, report page limits |
| **Amass** (Go, Apache-2.0) | 9 free and 7 keyed name sources, NS and MX at each label, reverse DNS, certificates (`-active`) | about 50 fixed resolvers; the `-r` option is stored but not used | exact label matching; only names with DNS records | hit a 180 s limit in every run | engine plus asset database | relations between hosts, networks and owners | crt.sh registers under HackerTarget's name, so one of the two appears to be skipped; SRV answers are dropped; `-alts` needs `-brute` (repeated by reading) | same accuracy in a fraction of the time |
| **Assetfinder** (Go, MIT) | 6 free sources, several gone | none | without `-subs-only` no domain filter at all; with it only the end of the text | no HTTP time limit; reached the 3-minute limit twice | tiny | simplicity | silent failures | equally short first command, honest status |
| **Sublist3r** (Python, GPL-2.0) | 11 engines, mostly search pages; optional 129,407 words | brute force only: up to nine probes, target zone only | end of the text only | 5 s pause per Google page | script | history | mostly broken scrapers; on Windows results of its processes seem to get lost (read) | nothing to add |
| **theHarvester** (Python, GPL-2.0) | very many sources, also mail and people; 4,988 words | optional check; strict agreement of three resolvers in recursive mode | brute force without a wildcard test | three sources at a time | typed status for every source; needs Python 3.14 | breadth beyond DNS, honest source status | many low-yield sources, some built on breach data | resolver agreement for sourced names, in the default mode |
| **reconFTW** (Bash, MIT) | runs many other tools: passive, brute force, permutation, a language model for names, NOERROR, SRV, reverse DNS, sub-zone transfers, scraping | from the tools it calls | some lists are added without a wildcard check | long runs, heavy | shell pipeline, dozens of programs | coverage by combination, monitoring | installation, noise | its best steps in one file: sub-zone transfers, NOERROR, repeated permutation |
| **Web-check** (TypeScript, MIT) | certificate and DNS lookups for one site | none | none | quick | web page | presentation | not an enumeration tool | mining `robots.txt`, `sitemap.xml`, SPF and MTA-STS |

reconFTW and Web-check were read, not run: the first installs dozens of programs with administrator rights, the second
does not enumerate.

## 3. What the tools really found

Passive mode, no API keys, practice domains only (`vulnweb.com`, `testfire.net`, `zonetransfer.me`), one home connection,
24 and 25 December 2026. A host counts when at least two of three independent resolvers return an address.

**Windows, three rounds, order changed each round (measured).** All tools together know 25 hosts (8 + 8 + 9).

| Tool | Hosts, round 1 / 2 / 3 | Dead names, per round | Seconds for all three domains |
|---|---|---|---|
| Subzada with the uncommitted source change | 22 / 22 / 22 | 0 | 210 / 149 / 148 |
| **Subzada 0.3.0** | 20 / 20 / 22 | 0 | 82 / 103 / 104 |
| SubdomainX 2.0.0, without its zone transfer | 19 / 19 / 21 | 605 to 607 | 476 / 333 / 345 |
| Amass (in Linux) | 19 / 19 / 17 | 0 | 573 / 560 / 558, stopped by a limit of 180 s per domain |
| Subfinder | 16 / 16 / 13 | 546 to 548 | 137 / 159 / 188 |
| Subfinder `-nW` | 10 / 13 / 10 | 0 | 237 / 284 / 125; two of nine scans hit the 3-minute limit, one was empty |
| Sublist3r | 10 / 10 / 6 | 2 | 73 / 48 / 78 |
| Assetfinder | 8 / 8 / 8 | 0 | 34 / 68 / 8 |

Not all runs were at the same time: Subfinder `-nW`, four Amass scans and two others of round 3 were made up hours later, when
sources may have been better or worse. In an earlier test the same day Subfinder `-nW` found 16 / 17 / 16. Treat small
differences as noise.

**Linux, one run (measured).** Hosts found on `vulnweb.com` / `testfire.net` / `zonetransfer.me`:

| Tool | Hosts | Reported | Seconds | CPU seconds, sum | Most memory |
|---|---|---|---|---|---|
| theHarvester, 15 free sources | 7 / 7 / **8** = 22 | 98 | 132 / 122 / 122 | 5.8 | 95 MB |
| BBOT, passive preset | 8 / 8 / 3 = 19 | 19 | 300 / 129 / 300, two stopped by the limit | 25.6 | 222 MB |
| Subfinder | 6 / 7 / 3 = 16 | 563 | 127 / 47 / 46 | 0.8 | 51 MB |
| Subfinder `-nW` | 6 / 7 / 2 = 15 | 15 | 65 / 50 / 17 | 3.9 | 53 MB |
| **Subzada 0.3.0** | 8 / **1** / 4 = 13 | 13 | 21 / 101 / 20 | 1.1 | **22 MB** |
| Sublist3r | 6 / 4 / 0 = 10 | 12 | 13 / 26 / 13 | 1.1 | 40 MB |

**What this shows**

- Subzada 0.3.0 led in each of the three Windows rounds, by 1 host at the least, and used the least memory.
- It is **not** reliably first. In the Linux run it found 1 of 8 hosts of `testfire.net` after 101 seconds, while Subfinder
  found 7. It depends on a few unsteady free sources.
- theHarvester found `home`, `owa` and `vpn.zonetransfer.me`, which Subzada never did without a zone transfer.
- Subfinder's speed and CPU use are on the same level as Subzada's.

BBOT ran without its optional system packages, which its passive sources do not need.

## 4. State of Subzada

| Check | Result |
|---|---|
| `gofmt`, `go vet` | clean (measured) |
| `go test ./...` | all packages pass; coverage 76 to 98 %, `scripts/bench` 32 % (measured, with the uncommitted change) |
| `go test -race` | cannot run on this PC (no C compiler); passes on GitHub for this commit |
| Builds | Windows, Linux, macOS and FreeBSD (measured) |
| Release 0.3.0 | published; the checksum of the Windows file matches (measured) |
| Size | 22,632 lines of Go with tests; 4 direct dependencies |
| Uncommitted | 5 files in `internal/source` (+122/−16): more patience for unsteady sources. Tests pass, one flaw (A8). Also `internal/resolve/wildcard.go` and its test: the fix for A1 and A4 |

### Do the features work?

| Feature | Verdict |
|---|---|
| Passive sources | 14 without a key. They work, but the Web Archive answered about one request in three and crt.sh sent false errors (measured) |
| Sources with a key | tested against prepared answers only; most have never been used with a real key |
| DNS, wildcards, brute force, permutation, recursion | work in ordinary zones; see A1 to A7 for the limits |
| `--auto` | works; ignores some switches (A13) |
| Web checks | correct when they finish: 3,773 of 3,773 with status and title; can fail silently on Windows (W1) (helper) |
| `--learn` | works and is economical: 16 of 94 hidden names with 778 queries. On top of `--active` it adds only 2 (42 instead of 40). It also turns on permutation, which its help does not say (helper) |
| AI layer | technically sound: real domain hidden from the model by default, bad answers rejected, keys not shown (helper, with a stand-in model). Real models were tested on 24 December with invented zones only. **Its gain on real domains is unknown** |
| MCP server | reliable: 23 of 23 checks, cancel and progress work (helper). Scope rules are too weak (M1 to M4) |
| Benchmark | not good enough (B1 to B4) |

### Defects

**Accuracy and coverage**

| | Severity | Defect | Evidence |
|---|---|---|---|
| A1 | high | Rotating wildcards: names answered with an address not seen before count as real (`resolve/wildcard.go:33`, `:90`). With `--brute` and 2,000 invented names: 0 false hosts with 8 addresses, **241** with 32, **1,557** with 256 | repeated |
| A2 | high | A single "does not exist" drops a sourced host (`engine.go:343`). With one lying resolver of four, **1,328 of 2,000** real hosts were reported, no warning | repeated |
| A3 | high | Permutation: the candidate list is capped before scoring (`permute.go:71`). From 250 other hosts on, `web01` no longer leads to `web02`; with 100 it does | repeated |
| A4 | high | Wildcard comparison ignores the record type (`wildcard.go:106`): an explicit alias below an address wildcard was dropped | repeated |
| A5 | medium | Names in alias targets of guessed hosts, and in MX, NS and TXT records of sub-hosts, are not followed (`engine.go:596`, `:827`) | helper |
| A6 | medium | Guesses that end in a server error vanish without a count (`engine.go:559`) | helper |
| A7 | medium | A failed wildcard probe counts as "no wildcard" for the whole scan (`wildcard.go:131`): 10 of 10 junk names were reported | helper |
| A8 | medium | *Uncommitted change:* refused connections are retried as well; the source step took 32.0 s instead of 3.9 s | helper |
| A9 | medium | Some sources stop at a page limit and report success | read |
| A10 | medium | A guessed host loses its origin in the next scan (sources only `history`, score 0 instead of 10); there is no confidence value | helper |
| A11 | medium | Interrupted scans push complete ones out of the history | helper |
| A12 | medium | A server that answers "no data" for everything turned 400 guesses into 10,473 queries | helper |
| A13 | medium | `--auto` overrides `--brute=false` and `--probe=false` (`stages.go:53`) | repeated, by reading |
| A14 | medium | The screenshot browser follows links to hosts outside the scope, against the documentation | read |

**Fixed after the audit, uncommitted: A1 and A4.** A reader's comment on the Hashnode article described the same problem, and
Shahriar asked for the fix. Invented names reported with 32 and 256 addresses: 384 and 1,604 of 2,000 before, **0 and 0** after
(random draws, so "before" differs a little from the table). The explicit alias is kept. The new test covers seven kinds of
wildcards and passed 160 times in a row. What DNS cannot tell apart: a real host in the wildcard's own network if the wildcard
gives every name a fixed address.

**AI, MCP, web checks, benchmark**

| | Severity | Defect | Evidence |
|---|---|---|---|
| M1 | high | `mcp` has no way to exclude hosts: "unknown option --exclude" | repeated |
| M2 | high | With only `--allow`, `mode: auto` ran brute force, zone-transfer attempts and web checks: **2,368 DNS queries against 45** in standard mode; `learn` turns on permutation (996) | repeated |
| M3 | medium | Unknown arguments are ignored: `scan_mode: passive` ran a standard scan with 45 queries | repeated |
| M4 | medium | Defaults in the user's configuration change what the MCP modes do; an interrupted scan is served as the latest without a mark | helper |
| I1 | medium | `max_cost` has no effect when the service returns a model name with a date | helper |
| W1 | medium | Three web checks of 5,000 hosts in a row on Windows found 745, 10 and 290 of 3,773 services, without a warning. httpx found 19, 86 and 3,773. Probably no free ports; not proven | helper |
| B1 | high | The lab gives a program that does nothing "ok, 0 wrong, 0 missed" (`lab.go:326`), and it does not test discovery | repeated, by reading |
| B2 | medium | `real` ignores `-bin subfinder-nW=PATH` | measured |
| B3 | medium | `real` stores counts but no names, runs once, always starts with Subzada, and gives the others the user's own settings | read |
| B4 | medium | `real` accepts rotating wildcards as existing hosts, which favours tools that do not filter | helper |

Small ones: `--learn --permute=false` does nothing; scans in the same second overwrite each other; MX-only names are left out
without a count; a wildcard certificate can count as proof for the bare name; prose in a model's answer can become a guess.

### Bottlenecks and complexity

- The engine is not the limit: about 47,000 guesses a second against a local server (helper). With the default of 300 queries a
  second, 100,000 words take at least 5.5 minutes.
- Passive scans wait mostly for slow sources, not for the program.
- One million sourced names need about 1 GB (helper). Ordinary scans stay far below.
- Little is superfluous. The source scheduler has too many rules that affect each other and should be simplified first.

### Largest gaps against the others

1. Repeated learned mutations (BBOT).
2. Zone transfer, NSEC and SRV for delegated sub-zones (reconFTW). Subzada tries only the main domain.
3. Number of sources: Subfinder has 53. More important here is how steady the free ones are.
4. No measurement on large real domains, for any tool.

### Free sources Subzada does not use

One request per practice domain, 25 December (measured):

| Source | Answer | Verdict |
|---|---|---|
| **subdomain.app** | 1.3 to 1.9 s; 8 live hosts of `zonetransfer.me`, **3 of them missed by Subzada in three runs** (`home`, `owa`, `vpn`) | add, after reading its terms (the page returned 403). Contains wildcard noise: 10,000 names for `badssl.com` |
| Arquivo.pt | about 1 s, nothing new | possible stand-in for the Web Archive |
| Shodan CT, bgp.he.net, Hexawatch, ScanMalware | answered; nothing new or empty | not now |
| VantaPrism, Hudson Rock | VantaPrism answered; Hudson Rock was not asked | leave out: data from malware-infected computers |

## 5. Mistakes in `docs/research.md`

1. Amass has three broken alteration functions, not two.
2. SRV records are not a strength of Amass: it asks, but drops the answers.
3. Amass permutes only with `-brute` and `-alts` together.
4. Assetfinder has no domain filter at all by default.
5. Sublist3r checks some names by DNS (DNSdumpster and brute force).
6. Subfinder's recursion is off by default.
7. Amass does tell "does not exist" from "could not check" internally, but only logs it.

`docs/comparison.md` starts with version 0.1.0 and has no numbers for 0.3.0 against the others.

## 6. What this audit does not cover

- No scan of a real organization, no active run of another tool, no API keys, no paid AI model.
- Three small domains say little about large ones. "Known hosts" are those that any tool found, not all that exist.
- Services were unsteady, and earlier tests had used up the free quotas of HackerTarget and CertSpotter on this connection. That
  affects every tool that uses them.
- FreeBSD and ARM builds were compiled, not run.
