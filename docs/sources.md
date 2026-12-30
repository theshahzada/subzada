# Sources and API keys

`subzada sources` lists the sources with their state and `subzada sources test`
asks each one once. Respect the terms of every service you use: a key and its
quota are an agreement between you and that service.

## How sources are chosen

- Without options, Subzada uses every source that works without a key and every
  source you have a key for.
- *Reserve* sources are slow or noisy. They join in when another source of the
  same kind fails, when no other source of that kind is usable, or when the
  others found fewer than 25 names. `--all-sources` always uses them.
- When the first sources have found fewer than 25 names after 8 seconds, the
  reserve sources start without waiting for the slow ones.
- **Subzada stops waiting when the sources agree.** From 6 seconds on it estimates from the overlap of their answers how many hosts are still
  missing. If that is at most one, or one in twenty, the sources that are still running are not waited for, and the output names them. This needs
  answers from four sources, one of them a certificate source (or, after 15 seconds, from any six), at least five hosts, every name checked, no new host for 3 seconds, and on a domain with fewer than 25 hosts two sources for each. When the
  sources know different hosts, the slow ones get their time. The estimate is no proof: `--all-sources` waits for everything.
- A source without a single name after 30 seconds is given up if others had
  names. If fewer than a third of the sources have answered by then, the
  connection is probably slow, and they get 30 more seconds. The wait is shorter, 10 seconds, for a source that also failed the last time. `--sources`,
  `--all-sources` and `--source-timeout` turn this off.
- The slow services (crt.sh, the Web Archive, Common Crawl, RapidDNS) end 30 seconds after the start of the search when no source
  has said anything new for 15 seconds, or after 45 seconds while fewer than 25 names are known. In 14 traced scans nothing
  that exists came later than after 37 seconds, while some of these services went on for 98.
- None of these limits applies while DNS still has work for more than 10 seconds, because the wait costs nothing then. A source
  gets up to 5 minutes in that case, unless you set `--source-timeout`.
- A source that failed in three scans in a row is paused for an hour, then for
  longer, up to a day. If it failed for only one or two domains, it is still asked about others. `--sources <name>` or `--all-sources` uses it anyway.

The column WORKED of `subzada sources` shows in how many of your scans a source
answered, and how long it usually took.

## subdomain.app

`subdomainapp` is a free service of one operator, on by default. [Its terms](https://subdomain.app/terms) (June 2026) allow lawful security
research, asset inventory and defensive analysis within fair use. So Subzada asks once for each domain, at most 10 times a minute, and
leaves the service alone for an hour when it answers "too many requests". What you have to respect yourself:

- do not get around its limits with proxies, VPNs or a higher rate in the configuration
- no bulk collection: leave it out for very long lists of domains
- do not republish its data

It logs which domains are asked for, according to its terms without IP addresses. To leave it out: `--exclude-sources subdomainapp`.

## Sources with limits of their own

- `shodan`: the official API, which takes one query credit per lookup; a large domain can need up to 20 requests. Shodan showed 11 existing hosts
  in the [comparison with Subdominator](comparison.md#subdominator-on-the-same-seven-domains) that Subzada did not find without a key, so this key is worth having.
- `dnsdumpster`: a free account gets at most 50 records for a domain and 50 requests a day. It belongs to HackerTarget, so expect many names
  that `hackertarget` lists too.
- `whoisfreaks`: a page of 100 names costs 2 credits, a new account has 500, and Subzada reads at most ten pages for a domain. Their free
  credits come with a license for use inside your own organization only; showing the data to customers needs another one.

- `driftnet`: free access is for network admins and independent researchers and not for commercial use. One request per domain.
- `onyphe`: up to 20 pages of 100 results from the last 30 days. Their plans are sold on request.
- `validin`: how many names an account gets depends on its plan; Subzada says when the list was cut off.

## Looked at and left out

Checked on 2026-12-26: AbuseIPDB (asks not to be scraped, and its API lists no subdomains), Digitorus (its search blocks programs), Reconeer
(could not be reached), Hudson Rock (data from stolen credentials), Criminal IP and Modat (the documentation we could open does not say enough to
ask for subdomains), BinaryEdge (discontinued), and Shodan's public domain page, which other tools read without a key: its robots.txt excludes that page for programs.
Use `shodan` with a key instead.

## What each source is worth

`subzada sources stats` reads your stored scans and asks nobody. For each source it shows the existing hosts it named in the newest
complete scan of every domain, how many of them no other source had, how often it failed, how long it usually takes, and which other source
knows mostly the same hosts. `-d` limits it to one domain, `--json` gives it to other programs. Names from earlier scans and from guessing are not counted as sources.

A source with nothing of its own is not useless: it can be the only one that answers when others fail.

## Adding keys

`subzada setup` asks for them one by one. See
[configuration.md](configuration.md#api-keys) for the other ways. Get a key on
the web site in the table.

## All sources

"Live" means that the source returned names in a real request on 2026-12-24.
"Simulated" means that it was tested only against prepared responses, because no
key was available. Run `subzada sources test` after adding a key.

| Source | Kind | Key | Tested | Web site | Format of the key |
|---|---|---|---|---|---|
| `alienvault` | passive DNS | required | simulated | <https://otx.alienvault.com> |  |
| `anubis` | passive DNS | none | live | <https://anubisdb.com> |  |
| `bevigil` | passive DNS | required | simulated | <https://bevigil.com/osint-api> |  |
| `brave` | search engine | required | simulated | <https://brave.com/search/api> |  |
| `bufferover` | certificates | required | simulated | <https://tls.bufferover.run> |  |
| `builtwith` | internet scanner | required | simulated | <https://api.builtwith.com/domain-api> |  |
| `c99` | passive DNS | required | simulated | <https://api.c99.nl> |  |
| `censys` | certificates | required | simulated | <https://platform.censys.io> | `TOKEN` or `TOKEN:ORGANIZATION_ID` |
| `certspotter` | certificates | optional | live | <https://sslmate.com/certspotter> |  |
| `chaos` | passive DNS | required | simulated | <https://chaos.projectdiscovery.io> |  |
| `chinaz` | passive DNS | required | simulated | <http://my.chinaz.com/ChinazAPI/DataCenter/MyDataApi> |  |
| `commoncrawl` | web archive, reserve | none | live | <https://commoncrawl.org> |  |
| `crtname` | passive DNS | none | live | <https://crt.name> |  |
| `crtsh` | certificates | none | answered live, but without names (the service was failing) | <https://crt.sh> |  |
| `dnsdb` | passive DNS | required | simulated | <https://api.dnsdb.info> |  |
| `dnsdumpster` | passive DNS | required | simulated | <https://dnsdumpster.com/developer/> |  |
| `dnsrepo` | passive DNS | required | simulated | <https://dnsrepo.noc.org> | `TOKEN:APIKEY` |
| `driftnet` | internet scanner | required | simulated | <https://driftnet.io/api-docs> |  |
| `fofa` | internet scanner | required | simulated | <https://fofa.info/api> | `EMAIL:KEY` |
| `fullhunt` | internet scanner | required | simulated | <https://fullhunt.io> |  |
| `github` | source code | required | simulated | <https://github.com> |  |
| `hackertarget` | passive DNS | optional | live | <https://hackertarget.com> |  |
| `hunter` | internet scanner | required | simulated | <https://hunter.qianxin.com> |  |
| `intelx` | search engine | required | simulated | <https://intelx.io> | `HOST:KEY`, such as `2.intelx.io:KEY` |
| `leakix` | internet scanner | required | simulated | <https://leakix.net> |  |
| `merklemap` | certificates | required | simulated | <https://www.merklemap.com> |  |
| `myssl` | passive DNS, reserve | none | live | <https://myssl.com> |  |
| `netlas` | passive DNS | required | live, without a key, which is soon refused; not with one | <https://netlas.io> |  |
| `odin` | internet scanner | required | simulated | <https://docs.odin.io> |  |
| `onyphe` | internet scanner | required | simulated | <https://search.onyphe.io/docs> |  |
| `profundis` | passive DNS | required | simulated | <https://docs.profundis.io/api/subdomain-enumeration/> |  |
| `quake` | internet scanner | required | simulated | <https://quake.360.net> |  |
| `racent` | certificates, reserve | none | live | <https://www.racent.com> |  |
| `rapiddns` | passive DNS | none | live | <https://rapiddns.io> |  |
| `robtex` | passive DNS | required | simulated | <https://www.robtex.com/api/> |  |
| `securitytrails` | passive DNS | required | simulated | <https://securitytrails.com> |  |
| `shodan` | internet scanner | required | live | <https://www.shodan.io> |  |
| `sitedossier` | passive DNS, reserve | none | live | <http://www.sitedossier.com> |  |
| `subdomainapp` | passive DNS | none | live, 2026-12-26 | <https://subdomain.app> |  |
| `subdomaincenter` | passive DNS, reserve | optional | live | <https://www.subdomain.center> |  |
| `thc` | passive DNS | none | live | <https://ip.thc.org> |  |
| `threatbook` | passive DNS | required | simulated | <https://x.threatbook.cn/en> |  |
| `urlscan` | internet scanner | optional | live | <https://urlscan.io> |  |
| `virustotal` | passive DNS | required | simulated | <https://www.virustotal.com> |  |
| `wayback` | web archive | none | live | <https://web.archive.org> |  |
| `validin` | passive DNS | required | simulated | <https://docs.validin.com> |  |
| `whoisfreaks` | passive DNS | required | simulated | <https://whoisfreaks.com/products/subdomains-api> |  |
| `whoisxmlapi` | passive DNS | required | simulated | <https://whoisxmlapi.com> |  |
| `zoomeye` | internet scanner | required | simulated | <https://www.zoomeye.ai> | `zoomeye.ai:KEY` worldwide, `zoomeye.org:KEY` in China |

`crtsh` is often overloaded. Its certificates also reach Subzada through other
certificate sources, and `racent` stands in when it fails.

`crtname` allows 100 requests a day from one address without a key. A scan needs one.
Its names come from certificates and other places, some of them from guessing. So where a wildcard
answers for every name, this source alone is not taken as proof of a host.
