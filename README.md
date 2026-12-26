<p align="center">
  <img src="docs/images/subzada.svg" alt="Subzada: every domain has its heirs" width="800">
</p>

<p align="center">
  <a href="https://github.com/theshahzada/subzada/releases/latest"><img src="https://img.shields.io/github/v/release/theshahzada/subzada?label=release&amp;style=flat&amp;labelColor=111318&amp;color=ff2a3d" alt="Latest release"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/theshahzada/subzada?label=go&amp;style=flat&amp;labelColor=111318&amp;color=ff2a3d" alt="Go version"></a>
  <a href="docs/getting-started.md"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-ff2a3d?style=flat&amp;labelColor=111318" alt="Platforms: Linux, macOS, Windows"></a>
  <a href="https://github.com/theshahzada/subzada/commits/main"><img src="https://img.shields.io/github/last-commit/theshahzada/subzada?label=last%20commit&amp;style=flat&amp;labelColor=111318&amp;color=ff2a3d" alt="Last commit"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/theshahzada/subzada?label=license&amp;style=flat&amp;labelColor=111318&amp;color=ff2a3d" alt="MIT License"></a>
</p>

<p align="center">
  <a href="https://github.com/theshahzada"><img src="https://img.shields.io/badge/author-Shahriar%20Khan-ff2a3d?style=flat&amp;labelColor=111318" alt="Author: Shahriar Khan"></a>
  <a href="https://www.theshahzada.com/"><img src="https://img.shields.io/badge/website-theshahzada.com-ff2a3d?style=flat&amp;labelColor=111318" alt="Website: theshahzada.com"></a>
  <a href="https://www.linkedin.com/in/theshahzada/"><img src="https://img.shields.io/badge/linkedin-theshahzada-ff2a3d?style=flat&amp;labelColor=111318" alt="LinkedIn: theshahzada"></a>
  <a href="https://blog.theshahzada.com/2026/12/introducing-subzada-subdomain-enumeration-tool.html"><img src="https://img.shields.io/badge/blog-blog.theshahzada.com-ff2a3d?style=flat&amp;labelColor=111318" alt="Blog: blog.theshahzada.com"></a>
  <a href="https://youtu.be/P94woXkmXSs"><img src="https://img.shields.io/badge/video-YouTube-ff2a3d?style=flat&amp;labelColor=111318" alt="Video on YouTube"></a>
</p>

# Subzada

**Every domain has its heirs.** Subzada finds the subdomains of a domain, proves
which ones are real, and shows what runs on them. It is one program with no
runtime dependencies for Linux, macOS and Windows.

```
subzada -d example.com
```

[Get started](docs/getting-started.md) ·
[Workflows](docs/workflows.md) ·
[Documentation](docs/README.md) ·
[Sources and keys](docs/sources.md) ·
[Comparison](docs/comparison.md) ·
[The story](docs/story.md)

## The story

*Shahzada* is Persian for prince: born of the shah. **Subzada** is born of the
domain.

Every root domain is a throne, and its subdomains are the heirs. `www` is known
to everyone. `api` and `mail` have their duties. But somewhere there is also a
`staging-old` that nobody has visited in years, with its door still open. The
family tree on the wall shows five names, while the kingdom has fifty.

Subzada is the genealogist. It reads the public records, questions up to 42 witnesses,
turns away the impostors, and puts a family tree on the table with evidence
for every name, and an honest estimate of how many are still missing.

[Read the whole tale](docs/story.md), and what each part of it means in the tool.

## How it works

It asks public data sources, checks every name with DNS, filters wildcard
answers, compares the result with your last scan and says what is new. With
more options it also guesses names, looks into the name servers and probes web
services.

> Scan only domains that you own or are authorized to test.

## What it does

- **49 passive sources.** 15 work without an API key. If one fails, slower
  reserve sources of the same kind take its place, and a source that keeps
  failing is paused for a while.
- **DNS checks** over several tested resolvers, with retries on another
  resolver and a speed that adapts to each one. A name is given up only when a second resolver
  agrees, and a resolver that keeps being outvoted is no longer used.
- **Wildcard filtering per zone**, not only at the top. A name that looks like a
  wildcard answer is kept only when independent evidence says it is real. Wildcards that
  give changing addresses are recognized too.
- **A confidence for every host:** confirmed, likely or unverified, with the reason.
- **Active discovery** when you ask for it: brute force, permutations, zone
  transfer, NSEC walking, SRV records and recursion into busy sub-zones. Every
  find feeds the next guesses until nothing new turns up or the limit is reached.
- **Builds on what you have.** `--known hosts.txt` takes the output of any other
  tool, checks every name and guesses from it. `subzada check` only checks a list, for
  use in a pipe, and says for each name whether it is live, dead or just a wildcard.
- **HTTP probing:** status, title, server, technology, redirects, certificate,
  icon hash, CDN and optional screenshots.
- **Networks and hosting:** who announces each address, which cloud it belongs to, and
  what reverse DNS adds.
- **Pages and scripts:** host names in the target's pages and, with `--scripts`, in its JavaScript.
- **Cloud storage:** buckets that the target uses at Amazon, Google, Azure and DigitalOcean, and with
  `--cloud` whether they are open to everyone or missing.
- **Related domains** that share a certificate with the target, listed but not scanned.
- **Virtual hosts:** sites that a server still delivers although their DNS entry is gone.
- **`--auto`** picks the stages that fit what it finds, and gives a reason for each.
- **Learns naming patterns:** `--learn` sees that `api-dev` and `web-prod` exist and tries
  `api-prod` and `web-dev`. No AI model needed.
- **[Optional AI](docs/ai.md):** a model on your own machine or a service of your choice can add
  guesses, which DNS checks, and an assessment to `subzada report`. Off by default. `subzada ai eval`
  measures what your model really adds.
- **Conclusions across hosts:** public copies of the production site, hosts outside the usual
  network, certificates about to end, one application on many hosts.
- **Ready for AI agents:** [`subzada mcp`](docs/agents.md) lets an agent read your scans, propose
  names that DNS checks, and scan only the domains you allow. Guessing and web checks need a
  second permission, and hosts you exclude stay untouched.
- **History:** every scan is compared with the last one. A host that a source
  simply missed this time is not reported as removed and later as new.
- **An estimate of what is missing.** From how much the sources overlap,
  Subzada estimates how many public hosts there are at least, so you can tell a
  thorough scan from a thin one.
- **Evidence for every host.** `subzada explain www.example.com` shows who named
  it, what DNS said, how it changed and why it has its priority.
- **Priorities with reasons**, for example "alias to a missing host", "alias to a
  hosting service that says nobody uses this address" or
  "administration name", so you know where to look first.
- **Reports** as text, JSON, JSON Lines, CSV, Markdown, or one HTML file with
  search, filters and sorting that works offline.
- **Your own sources** as a small YAML file, no code needed.

## Install

With Go 1.26 or newer:

```
go install github.com/theshahzada/subzada/cmd/subzada@latest
```

Or from a copy of this repository: `go build -o subzada ./cmd/subzada` (on
Windows `-o subzada.exe`). Released versions come as archives for each system on
the [releases page](https://github.com/theshahzada/subzada/releases), with a
`SHA256SUMS` file to check them against.

Screenshots need Chrome, Chromium or Edge. Nothing else has to be installed.

## First steps

```
subzada -d example.com                        # passive sources, checked with DNS
subzada -d example.com --passive              # sends nothing to the target at all
subzada -d example.com --active --probe       # guess names, then probe web services
subzada -d example.com --auto                 # let the findings decide what to do
subzada -d example.com --all -o report.html   # everything, with a report
subzada -l domains.txt -o results.json        # many domains
subzada -d example.com --known old.txt        # also check and use names you have
subzada -d example.com --watch 12h --notify   # keep looking, report changes
```

More sources need an API key, and many offer a free one. This asks for the keys
one by one, hides what you type and can try each one:

```
subzada setup
subzada sources test
```

Before the first scan, or when results look thin, `subzada doctor` tests the
resolvers, every source and every key in one go, and says what to fix.

Results go to standard output, one host per line, and progress goes to standard
error, so pipes work: `subzada -d example.com --silent | sort`.

## What each mode contacts

| Mode | Third-party sources | Public resolvers | The target |
|---|---|---|---|
| `--passive` | yes | no | nothing |
| default | yes | yes | its name servers, through the resolvers |
| `--active` | yes | many guesses | its name servers, also directly |
| `--probe` | yes | yes | its web servers |
| `--network` | yes, also Team Cymru and Shodan InternetDB | yes | nothing more |
| `--vhosts` | yes | yes | its web servers, with up to 100 names each |
| `--scripts` | yes | yes | its web servers, up to 10 files for each host |
| `--cloud` | yes, also the storage providers | yes | like `--probe` |
| `--auto` | yes, also Team Cymru, and storage providers if used | many guesses | like `--active --probe --scripts`, and `--vhosts` if useful |

Defaults are moderate: 300 DNS queries and 40 HTTP requests per second.
`--profile gentle` uses 30 and 3.

## See the evidence

```
$ subzada explain demo.testfire.net
demo.testfire.net
  In scans     1 of 1 stored, last in 20261223T224013Z
  First seen   2026-12-24 02:40
  DNS          live  65.61.137.117
  Named by     anubis, rapiddns, subdomaincenter, thc, urlscan
  Also found   mentioned by a web server or certificate
  Web          https://demo.testfire.net/  200  Altoro Mutual
  Web          http://demo.testfire.net/  200  Altoro Mutual
  Priority     medium (45 points)
               + non-production name
               + runs Apache Tomcat
               + expired certificate
```

This is real output for a public practice site.

## Documentation

New here? Read [Getting started](docs/getting-started.md). Everything else,
from all options to writing your own source, is in the
[documentation index](docs/README.md).

## Author

Created by **Shahriar Khan** ([@theshahzada](https://github.com/theshahzada)).

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Subzada is released under the [MIT License](LICENSE). The code was written for
this project. The tools discussed in the research document were studied for
ideas, and no code was copied from them.
