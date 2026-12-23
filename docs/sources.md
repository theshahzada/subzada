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
- A source without a single name after 30 seconds is given up if others had
  names, and after 10 seconds if it also failed the last time. `--sources`,
  `--all-sources` and `--source-timeout` turn this off.
- A source that failed in three scans in a row is paused for an hour, then for
  longer, up to a day. `--sources <name>` or `--all-sources` uses it anyway.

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
| `crtsh` | certificates | none | answered live, but without names (the service was failing) | <https://crt.sh> |  |
| `dnsdb` | passive DNS | required | simulated | <https://api.dnsdb.info> |  |
| `dnsrepo` | passive DNS | required | simulated | <https://dnsrepo.noc.org> | `TOKEN:APIKEY` |
| `fofa` | internet scanner | required | simulated | <https://fofa.info/api> | `EMAIL:KEY` |
| `fullhunt` | internet scanner | required | simulated | <https://fullhunt.io> |  |
| `github` | source code | required | simulated | <https://github.com> |  |
| `hackertarget` | passive DNS | optional | live | <https://hackertarget.com> |  |
| `hunter` | internet scanner | required | simulated | <https://hunter.qianxin.com> |  |
| `intelx` | search engine | required | simulated | <https://intelx.io> | `HOST:KEY`, such as `2.intelx.io:KEY` |
| `leakix` | internet scanner | required | simulated | <https://leakix.net> |  |
| `merklemap` | certificates | required | simulated | <https://www.merklemap.com> |  |
| `profundis` | passive DNS | required | simulated | <https://docs.profundis.io/api/subdomain-enumeration/> |  |
| `quake` | internet scanner | required | simulated | <https://quake.360.net> |  |
| `rapiddns` | passive DNS | none | live | <https://rapiddns.io> |  |
| `robtex` | passive DNS | required | simulated | <https://www.robtex.com/api/> |  |
| `securitytrails` | passive DNS | required | simulated | <https://securitytrails.com> |  |
| `shodan` | internet scanner | required | simulated | <https://www.shodan.io> |  |
| `sitedossier` | passive DNS, reserve | none | live | <http://www.sitedossier.com> |  |
| `subdomaincenter` | passive DNS, reserve | optional | live | <https://www.subdomain.center> |  |
| `thc` | passive DNS | none | live | <https://ip.thc.org> |  |
| `threatbook` | passive DNS | required | simulated | <https://x.threatbook.cn/en> |  |
| `urlscan` | internet scanner | optional | live | <https://urlscan.io> |  |
| `virustotal` | passive DNS | required | simulated | <https://www.virustotal.com> |  |
| `wayback` | web archive | none | live | <https://web.archive.org> |  |
| `whoisxmlapi` | passive DNS | required | simulated | <https://whoisxmlapi.com> |  |
| `zoomeye` | internet scanner | required | simulated | <https://www.zoomeye.ai> | `zoomeye.ai:KEY` worldwide, `zoomeye.org:KEY` in China |

Notes:

- `zoomeye`: the worldwide address used to be `api.zoomeye.hk`, which no longer
  exists. The service now uses `api.zoomeye.ai`.
- `bufferover` was tested only against prepared responses, like every source
  with a key. Check it with `subzada sources test` before relying on it.
- `crtsh` is often overloaded. Its certificates also reach Subzada through other
  certificate sources.

## Services that no longer exist

Other tools and guides still list these. Subzada has no source for them and says
so when it finds a key for one.

| Service | What happened |
|---|---|
| BinaryEdge | [shut down on March 31, 2025](https://help.coalitioninc.com/?article=binaryedge-transition-faq-34383910057371) |
| PassiveTotal (RiskIQ) | [merged into Microsoft Defender Threat Intelligence](https://learn.microsoft.com/en-ca/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti), its own API is offline |
| Facebook Certificate Transparency | [removed with version 24.0 of the Graph API](https://developers.facebook.com/docs/graph-api/changelog/version24.0/) in October 2025 |
