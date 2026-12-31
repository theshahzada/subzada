<p align="center">
  <img src="docs/images/subzada.svg" alt="Subzada: every domain has its heirs" width="100%">
</p>

<h1 align="center">Find every subdomain. Keep only the real ones.</h1>

<p align="center">
  Subzada is a reconnaissance tool for red teams, bug hunters and defenders.<br>
  It searches 49 public sources, checks every name with DNS and shows you the proof.<br>
  <b>One program for Linux, macOS and Windows. Works without an API key.</b>
</p>

<p align="center">
  <a href="https://github.com/theshahzada/subzada/releases/latest"><img src="https://img.shields.io/github/v/release/theshahzada/subzada?label=release&amp;style=flat&amp;labelColor=111318&amp;color=ff2a3d" alt="Latest release"></a>
  <a href="go.mod"><img src="https://img.shields.io/github/go-mod/go-version/theshahzada/subzada?label=go&amp;style=flat&amp;labelColor=111318&amp;color=ff2a3d" alt="Go version"></a>
  <a href="docs/getting-started.md"><img src="https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-ff2a3d?style=flat&amp;labelColor=111318" alt="Platforms: Linux, macOS, Windows"></a>
  <a href="https://github.com/theshahzada/subzada/commits/main"><img src="https://img.shields.io/github/last-commit/theshahzada/subzada?label=last%20commit&amp;style=flat&amp;labelColor=111318&amp;color=ff2a3d" alt="Last commit"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/theshahzada/subzada?label=license&amp;style=flat&amp;labelColor=111318&amp;color=ff2a3d" alt="MIT License"></a>
</p>

<p align="center">
  <a href="#install"><img src="https://img.shields.io/badge/01-INSTALL-111318?style=for-the-badge&amp;labelColor=ff2a3d" alt="Install"></a>
  <a href="#quick-start"><img src="https://img.shields.io/badge/02-QUICK%20START-111318?style=for-the-badge&amp;labelColor=ff2a3d" alt="Quick start"></a>
  <a href="#field-tested"><img src="https://img.shields.io/badge/03-RESULTS-111318?style=for-the-badge&amp;labelColor=ff2a3d" alt="Results"></a>
  <a href="#arsenal"><img src="https://img.shields.io/badge/04-ARSENAL-111318?style=for-the-badge&amp;labelColor=ff2a3d" alt="Arsenal"></a>
  <a href="docs/README.md"><img src="https://img.shields.io/badge/05-DOCS-111318?style=for-the-badge&amp;labelColor=ff2a3d" alt="Docs"></a>
</p>

<p align="center">
  <img src="docs/images/signal.svg" alt="744 dots, one for each name that public sources gave for vulnweb.com. Only 8 light up red: the hosts that exist" width="100%">
</p>

**In our tests, most names in public sources were dead.** For this practice site they named 744 hosts, and 736 of them do not
exist. A plain list leaves you to find that out. Subzada checks every name, throws out the noise and tells you where to look first.

```
subzada -d example.com
```

> [!IMPORTANT]
> Scan only domains that you own or are authorized to test.

<p align="center"><img src="docs/images/line.svg" alt="" width="100%"></p>

## See it work

<p align="center">
  <img src="docs/images/terminal.svg" alt="The same scan in the terminal: sources answer, DNS is checked, and 8 live hosts remain with their web services" width="100%">
</p>

<p align="center"><i>The same scan, shortened. Nothing here is made up.</i></p>

<p align="center"><img src="docs/images/line.svg" alt="" width="100%"></p>

## Install

With [Go](https://go.dev/dl/) 1.26 or newer:

```
go install github.com/theshahzada/subzada/cmd/subzada@latest
```

**Without Go:** download the archive for your system from the
[releases page](https://github.com/theshahzada/subzada/releases/latest), check it against `SHA256SUMS` and unpack it.

<details>
<summary><b>Build it from source</b></summary>

```
git clone https://github.com/theshahzada/subzada
cd subzada
go build -o subzada ./cmd/subzada
```

On Windows, use `-o subzada.exe`.

</details>

Screenshots need Chrome, Chromium or Edge. Nothing else has to be installed.

## Quick start

`subzada -d example.com` is all you need to begin. When you want more:

| I want to… | Command |
|---|---|
| send nothing to the target at all | `subzada -d example.com --passive` |
| see which web services run | `subzada -d example.com --probe` |
| guess names nobody has published | `subzada -d example.com --active` |
| let Subzada decide what is worth doing | `subzada -d example.com --auto` |
| do everything and get a report | `subzada -d example.com --all -o report.html` |
| hear about new hosts, through [your webhook](docs/configuration.md) | `subzada -d example.com --watch 12h --notify` |
| scan many domains | `subzada -l domains.txt -o results.json` |
| check a list from another tool | `subzada check -l names.txt` |
| know why a host is listed | `subzada explain www.example.com` |

**Find even more with keys.** 34 of the 49 sources need an API key, and many offer a free one. `subzada setup` asks for them one
by one and hides what you type. Results look thin? `subzada doctor` tests the resolvers, every source and every key, and says what to fix.

<p align="center"><img src="docs/images/line.svg" alt="" width="100%"></p>

## Field tested

<p align="center">
  <img src="docs/images/results.svg" alt="Real hosts found, of 340: Subzada 340, Subfinder 301, Findomain 185. Names that do not exist: Subzada 0, Subfinder 1,987, Findomain 1,616" width="100%">
</p>

We ran these tests ourselves, on seven small domains, so treat them as an indication. In fairness:

- The 340 are the hosts that **these tools found together**. There may be more that none of them saw.
- Subfinder and Findomain print names **without checking them** unless you ask, and were faster in this test. In another test, on four of these
  domains and with their own DNS checks on, both reported no dead names, but were slower than Subzada and found fewer hosts.
- **Subzada does not always win.** In a single round on the same domains, Subdominator found 339 hosts and Subzada 331, although Subdominator
  took five times as long and also listed 987 names that do not exist.
- **On very large domains the others know nearly as many hosts.** On `google.com`, `apple.com`, `facebook.com` and `instagram.com`, in their better
  rounds, Subfinder and Findomain found about 99 % as many existing hosts as a version of Subzada shortly before 0.5.0, and sooner. But about four of five names in
  their lists do not exist. In Subzada's list it was 1 of 250.

[All results, losses included](docs/comparison.md) · [Repeat them yourself](docs/benchmark.md)

<p align="center"><img src="docs/images/line.svg" alt="" width="100%"></p>

## Arsenal

<table>
<tr>
<td width="50%" valign="top">

### 🎯 01 · Discover
- **49 passive sources**, 15 without a key, with reserves when one fails
- Brute force, permutations and recursion
- Zone transfers, NSEC walking, SRV records
- Host names in web pages, JavaScript and certificates
- Learns naming patterns: sees `api-dev` and `web-prod`, tries `api-prod`
- [Your own sources](docs/plugins.md) as a small YAML file

</td>
<td width="50%" valign="top">

### 🧪 02 · Verify
- Several resolvers, tested first, with retries on another one
- An estimate of how many public hosts are still missing
- Resolvers that lie are outvoted, then dropped
- Wildcards recognized in every zone, also with changing addresses
- Each host is **confirmed**, **likely** or **unverified**, with the reason
- `subzada check` for lists from any other tool

</td>
</tr>
<tr>
<td valign="top">

### 🛰️ 03 · Map
- Web services: title, technology, certificate, screenshots
- Networks, cloud providers and CDNs
- Cloud storage that is open or gone
- Virtual hosts that DNS no longer knows
- Related domains that share a certificate

</td>
<td valign="top">

### 🚩 04 · Prioritize
- Priorities with reasons, such as "alias to a missing host"
- History: every scan is compared with the last one
- `--watch` keeps looking and reports changes
- Text, JSON, JSON Lines, CSV, Markdown and HTML
- Ready-made profiles for bug bounties, pentests and red teams
- Hosts you exclude are never touched

</td>
</tr>
</table>

### One report you can open anywhere

<p align="center">
  <img src="docs/images/report.png" alt="The HTML report of vulnweb.com with totals, a searchable host table, priorities and technologies" width="100%">
</p>

`-o report.html` writes a single file with search, filters and sorting. It works offline.

### Evidence for every host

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

Who named it, what DNS said, and why it matters. This is real output for a public practice site.

<p align="center"><img src="docs/images/line.svg" alt="" width="100%"></p>

## How it works

<p align="center">
  <img src="docs/images/flow.svg" alt="Names from 49 public sources, and guesses if you ask, go to a DNS check. Dead names and wildcards are dropped. Real hosts are described, new names go back in, and you get a report" width="100%">
</p>

Every find can lead to the next one, until nothing new turns up or the limit is reached. [Architecture](docs/architecture.md) explains
the parts and the reasons behind them.

<details>
<summary><b>What each mode contacts</b></summary>

| Mode | Third-party sources | Public resolvers | The target |
|---|---|---|---|
| `--passive` | yes | no | nothing |
| default | yes | yes | its name servers, through the resolvers |
| `--active` | yes | many guesses | its name servers, also directly |
| `--probe` | yes | yes | its web servers |
| `--network` | yes, also Team Cymru and Shodan InternetDB | yes, also for the names of neighbouring addresses | nothing more |
| `--vhosts` | yes | yes | its web servers, with up to 100 names each |
| `--scripts` | yes | yes | its web servers, up to 10 files for each host |
| `--cloud` | yes, also the storage providers | yes | like `--probe` |
| `--auto` | yes, also Team Cymru, and storage providers if used | many guesses | like `--active --probe --scripts`, and `--vhosts` if useful |

A scan starts with 300 DNS queries per second. While the resolvers answer, it goes up to 1,500; when answers go
missing, it halves the rate at once. `--dns-rate 300` sets a lower limit. Web servers get 40 requests per second at most.
`--profile gentle` uses 30 and 3.

</details>

## Works with your tools

Results go to standard output, one host per line, and progress goes to standard error. So pipes just work:

```
subzada -d example.com --silent | sort                  # into any other tool
cat names.txt | subzada check                           # keep only the names that exist
subzada -d example.com --known names.txt                # check another tool's finds and build on them
```

## For AI agents

[`subzada mcp`](docs/agents.md) lets an AI agent read your scans, run new ones and check its own ideas with DNS, through the
Model Context Protocol. In Claude Code:

```
claude mcp add subzada -- subzada mcp --allow example.com
```

Then ask: *"Scan example.com with subzada and tell me what to look at first."*

**You stay in control.** An agent can scan only the domains you allow. Guessing and web checks need a second permission, and hosts you
exclude stay untouched.

[AI inside Subzada](docs/ai.md) is optional and off by default. A model on your own machine, or a service of your choice, can suggest names,
which DNS then checks. `subzada ai eval` measures whether your model really helps.

<p align="center"><img src="docs/images/line.svg" alt="" width="100%"></p>

## Questions

<details>
<summary><b>Is it free?</b></summary>

Yes. It is open source under the MIT License, for private and commercial use. Some data sources sell keys of their own, but you need none to start.

</details>

<details>
<summary><b>Does the target notice a scan?</b></summary>

With `--passive`, nothing is sent to the target. A normal scan asks its name servers through public resolvers. Only options such as `--probe` and
`--active` contact its servers directly. The table under [How it works](#how-it-works) lists it for each mode.

</details>

<details>
<summary><b>Why does another tool show more names?</b></summary>

Probably because it does not check them. Pipe its list into `subzada check` to see how many exist. If it knows real hosts that Subzada missed,
please [open an issue](https://github.com/theshahzada/subzada/issues): that is how the next source gets added.

</details>

<details>
<summary><b>Does Subzada collect data about me?</b></summary>

No. There is no telemetry. The sources you use see the domain you ask about, and your keys stay in your configuration file.

</details>

<details>
<summary><b>Where does the name come from?</b></summary>

*Shahzada* is Persian for prince: born of the shah. **Subzada** is born of the domain. Every root domain is a throne, and its subdomains are
the heirs. `www` is known to everyone. But somewhere there is also a `staging-old` that nobody has visited in years, with its door still open.
Subzada is the genealogist: it questions the witnesses, turns away the impostors and puts a family tree on the table, with evidence for every
name. [Read the whole tale](docs/story.md).

</details>

## Documentation

| Start | Use | Extend | Check |
|---|---|---|---|
| [Getting started](docs/getting-started.md) | [All options](docs/usage.md) | [Source plugins](docs/plugins.md) | [Comparison](docs/comparison.md) |
| [Workflows](docs/workflows.md) | [Configuration](docs/configuration.md) | [AI agents](docs/agents.md) | [Benchmark](docs/benchmark.md) |
| [Sources and keys](docs/sources.md) | [Output formats](docs/output.md) | [Architecture](docs/architecture.md) | [What was tested](docs/testing.md) |

## Take part

- ⭐ **Star the repository** if Subzada saves you time. It helps others find it.
- 🐛 Found a bug, or a host that Subzada missed? [Open an issue](https://github.com/theshahzada/subzada/issues).
- 🔧 Want to add a source or a feature? See [CONTRIBUTING.md](CONTRIBUTING.md) and the [roadmap](docs/roadmap.md).
- 🔒 Found a security problem? Please report it as [SECURITY.md](SECURITY.md) describes.

## Author and license

<p align="center">
  <a href="https://github.com/theshahzada"><img src="https://img.shields.io/badge/author-Shahriar%20Khan-ff2a3d?style=flat&amp;labelColor=111318" alt="Author: Shahriar Khan"></a>
  <a href="https://www.theshahzada.com/"><img src="https://img.shields.io/badge/website-theshahzada.com-ff2a3d?style=flat&amp;labelColor=111318" alt="Website: theshahzada.com"></a>
  <a href="https://www.linkedin.com/in/theshahzada/"><img src="https://img.shields.io/badge/linkedin-theshahzada-ff2a3d?style=flat&amp;labelColor=111318" alt="LinkedIn: theshahzada"></a>
  <a href="https://blog.theshahzada.com/2026/12/introducing-subzada-subdomain-enumeration-tool.html"><img src="https://img.shields.io/badge/blog-blog.theshahzada.com-ff2a3d?style=flat&amp;labelColor=111318" alt="Blog: blog.theshahzada.com"></a>
  <a href="https://youtu.be/P94woXkmXSs"><img src="https://img.shields.io/badge/video-YouTube-ff2a3d?style=flat&amp;labelColor=111318" alt="Video on YouTube"></a>
</p>

Created by **Shahriar Khan** ([@theshahzada](https://github.com/theshahzada)) and released under the [MIT License](LICENSE).
The code was written for this project. [Other tools were studied](docs/research.md) for ideas, and no code was copied from them.

<p align="center"><b>Every domain has its heirs.</b></p>
