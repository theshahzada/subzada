# Comparison with other tools

Measured by the Subzada project itself, on four very large and several small domains. Treat it as an indication and not as a
ranking. Corrections are welcome, and [benchmark.md](benchmark.md) says how to repeat it.

Where nothing else is said, "New" is the code between 0.3.0 and 0.4.0; the commit is given with each table.

## Four very large domains

Runs on 2026-12-29 with `bench real`, on Ubuntu in WSL 2 (16 threads, home connection): `google.com`, `apple.com`, `facebook.com` and `instagram.com`, two rounds, one tool
after the other in a changing order, 15 minutes at most for each run, without keys, settings or earlier results. **Public sources and DNS lookups only**: Subzada
guessed no names and contacted no web server. "New" is the code between 0.4.0 and 0.5.0.

A separate DNS client checked the names about 20 to 36 hours later with 1.1.1.1, 8.8.8.8 and 9.9.9.9: every name of the two versions of Subzada that check
names, every list of up to 5,000 names, and 5,000 random names per domain of the rest. **So the numbers for Subfinder, Findomain and the raw list are partly
estimates** (`instagram.com`: all names checked). The tools together know about 60,900 existing hosts.

| Tool | Existing hosts, round 1 / 2 | Names that do not exist | Precision | Seconds, all four | Most memory |
|---|---|---|---|---|---|
| **Subzada, new** | **59,817 / 59,834** | **232 / 247** | **99.6 %** | 691 / 982 | 220 MB |
| Subzada 0.4.0 | 49,666 / 49,672 | 229 / 231 | 99.5 % | 1,967 / 2,019, `google.com` stopped by the limit | 250 MB |
| Findomain 11.0.0 | 48,400 / 59,300 | 165,300 / 225,800 | 23 % / 21 % | 228 / **145** | 114 MB |
| Subfinder 2.17.0 | 59,000 / 37,200 | 225,100 / 96,200 | 21 % / 28 % | 291 / 237 | 210 MB |
| Amass 5.1.3 | 787 / 1,199 | 0 / 1 | 100 % | 2,762 / 2,768, `apple.com` stopped by the limit | 91 MB |
| Assetfinder | 223 / 842 | 152 / 2,074 | 59 % / 29 % | **48** / 89 | **88 MB** |
| Subzada, new, without its DNS check | 59,600 / 59,700 | 242,800 / 244,100 | 20 % | 166 / 167 | 179 MB |

Existing hosts and seconds for each domain, round 1 / 2:

| Tool | `instagram.com` | `facebook.com` | `apple.com` | `google.com` |
|---|---|---|---|---|
| Known to all tools together | 118 | 11,855 | 25,205 | 23,728 |
| **Subzada, new** | 112 / 114 in 31 / 28 s | 11,200 / 11,210 in 135 / 128 s | 25,159 / 25,163 in 112 / 187 s | 23,346 / 23,347 in 413 / 640 s |
| Subzada 0.4.0 | 112 / 112 in 68 / 74 s | 11,200 / 11,195 in 610 / 629 s | 25,158 / 25,160 in 389 / 415 s | 13,196 / 13,205, stopped after 900 s |
| Findomain | 107 / 102 in 34 / 24 s | 112 / 10,861 in 109 / 20 s | 24,952 / 24,917 in 38 / 79 s | 23,266 / 23,454 in 48 / 22 s |
| Subfinder | 105 / 103 in 54 / 54 s | 10,865 / 10,877 in 75 / 72 s | 24,917 / 24,927 in 58 / 11 s | 23,111 / 1,275 in 104 / 99 s |
| Amass | 17 / 17 in 547 / 544 s | 749 / 811 in 618 / 603 s | 10 / 357, stopped after 900 s | 11 / 14 in 696 / 720 s |
| Assetfinder | 48 / 0 in 1 / 1 s | 52 / 34 in 1 / 74 s | 51 / 806 in 1 / 9 s | 72 / 2 in 44 / 5 s |

- **When their sources answer, Subfinder and Findomain know nearly as many existing hosts.** Subzada's lead is then 1 % on `apple.com` and 3 % on `facebook.com`.
  On `google.com` it is a tie: Findomain was slightly behind in one round and slightly ahead in the other, within the error of the sample.
- **What Subzada adds is a clean list.** Four of five names in the other two long lists do not exist. And both tools missed most of one domain in one
  of the two rounds, `facebook.com` for Findomain and `google.com` for Subfinder. Subzada's two rounds differ by at most 33 names on any domain. Two rounds are few to judge that.
- **Subzada is slower.** Findomain gives its unchecked list in 20 to 109 seconds. Subzada's needs 30 to 45, and the checked one 28 seconds to 11 minutes.
- **Amass found 607 hosts of `facebook.com` that Subzada missed.** Of 60 of them, all 60 are the name in the reverse DNS record of their address, which
  Subzada did not look up in its standard mode then. This was its largest gap here.
- **It has become smaller, but is not closed.** Since 2026-12-30 every scan looks up the addresses it found. Three such scans of `facebook.com` had 214 to 239 hosts
  that no source named, in about 25 seconds more. All 216 of one scan exist, and none is a wildcard answer. But at most 69 of the hosts that Amass
  found are on addresses that Subzada knows; most others are next to them. `--network` searches there:
- **With `--network`, one scan of `facebook.com` found 21,642 hosts** instead of about 11,490, on 2026-12-30. 10,133 of them were in none of eight earlier scans, nearly all from
  reverse DNS, and 9,744 were unknown to all tools here. A separate DNS client checked a random 1,500 of the 10,133 with two resolvers, and all exist. Of the hosts that Amass knows, 160 instead of 561
  are missing. The scan took 407 seconds and about 83,000 reverse DNS queries. It reached the limit of 256 ranges, so there are probably more. It is one scan of a company that names its
  servers in reverse DNS; a domain on rented servers will gain little or nothing.
  The tables above are from before these changes.
- **It has become faster since**, on 2026-12-30, in alternating scans of the old and the new code. `facebook.com`: 136, 146 and 170 instead of 219 and 174 seconds. `instagram.com`: 27 and 27
  instead of 38 and 48. In an earlier round with an unfinished version, the network was bad for a while, and single scans of both versions took 347 and 638 seconds.
  50 combinations of language codes, which only the wildcard answers, are no longer reported.
- **All 644 existing hosts that Subzada missed on the four domains pass its own check** (`subzada check`). Its sources did not name them, except for two that were in its unchecked list.
- None of Subzada's wrong names is dead. They answer like the wildcard of their zone, which is most frequent on `instagram.com`: 6 of 118 names.
- The first check of the names asked too fast, and the resolvers stopped answering: 10,206 names of `google.com` in Subzada's list stayed unclear. Those were asked again slowly, and about 30 are left.
- A day lies between the runs and the check. Hosts that vanished in between count as dead, which is unfair to every tool alike.

## Only checking names: `subzada check`, dnsx and puredns

Measured on 2026-12-27 with `bench verify`, on Ubuntu in WSL 2: Subzada `08da12e`, dnsx 1.3.1, and puredns 2.1.1 with massdns 1.1.0.

**Real names.** 5,881 names that four tools had reported for the seven domains below, and 100 invented ones under `badssl.com`, which answers for
every name. All tools used 1.1.1.1, 8.8.8.8, 9.9.9.9 and 8.8.4.4 at a limit of 300 queries a second. An independent DNS client found that 338 of the names exist.

| Tool | Runs | Existing hosts kept | Wildcard names reported, of 100 | Dead names reported | Seconds | Most memory |
|---|---|---|---|---|---|---|
| **`subzada check`** | 3 | **338 / 338 / 338** | **0** | 0 | **56 ± 5** | 27 MB |
| puredns | 3 | 333 / 333 / 333 | 0 | 0 | 81 ± 63 | 43 MB |
| dnsx | 3 | 295 / 199 / 308 | 86 / 59 / 91 | 0 | 188 ± 35 | 55 MB |
| dnsx `-auto-wildcard` | 3 | 208 / 209 / 164 | 0 / 1 / 0 | 0 | 300, always stopped by the limit | 56 MB |

- **puredns was as accurate as Subzada for hosts with an IPv4 address.** The five that it lost have only IPv6 addresses, and it asks for IPv4 only.
  It was faster than Subzada in two of three rounds (45 and 43 seconds) and slower in one (153).
- **dnsx lost hosts because lookups failed**, 411 to 1,738 in each run. One more run with what it advises then, more retries and fewer threads
  (`-retry 5 -t 25`), was stopped after 12 minutes, both with and without the wildcard filter. It may do better with other resolvers or another limit.
- 63 names could not be judged and 16 are aliases without an address. They are left out; Subzada reported 21 of them and puredns 19.

**Lab.** Five invented companies with 3,740 hosts, 1,200 names that only a wildcard answers and 5,000 dead ones, and eight resolvers. The table shows
the sum of five runs. No tool reported a dead name.

| Tool | Resolvers work: hosts lost / wildcard names reported | They lose answers | One of them lies |
|---|---|---|---|
| **`subzada check`** | 0 / **0** | 0 / 0 | **0 / 0** |
| puredns | 0 / 360 | 0 / 334 | 819 / 359 |
| dnsx `-auto-wildcard` | 0 / 132 | 6 / 153 | 60 / 357 |
| dnsx `-wd` | 0 / 884 | 1 / 884 | 0 / 893 |
| dnsx | 0 / 1,200 | 4 / 1,197 | 58 / 1,179 |

- **The lab was built together with Subzada's checks, so it favours them.** Its wildcards are difficult on purpose: some give changing addresses.
- puredns expects trusted resolvers for its last step. Here the lying one was among them, which is hard on it.
- **Subzada was not perfect here.** With only four resolvers, one of them lying, it reported a wildcard name in 2 of 40 other companies, because two
  resolvers can give the same of 64 addresses by chance. With eight resolvers, its default number, it reported none in 40. Since then such a host is
  marked `likely` instead of `confirmed`. The chance itself remains: it cannot be told from a real host with so few resolvers.
- Seconds and queries: with working resolvers all but puredns (3.6 seconds) took 0.1 to 0.2 seconds. Subzada sent 4,900 queries, puredns 4,800 and dnsx 6,000 to 12,600.
- With 100,000 hosts, Subzada alone kept 35,048 of 35,048 and reported nothing wrong, in 1.2 to 52.5 seconds.

## Not waiting for sources that add nothing

Measured on 2026-12-27 with `bench real` on the seven domains below: public sources and DNS lookups only, no keys, three rounds, in a changing
order, 340 existing hosts. Since then Subzada stops waiting for slow sources when the others agree ([how](sources.md#how-sources-are-chosen)).

| | Existing hosts, round 1 / 2 / 3 | Names that do not exist | Seconds for all seven |
|---|---|---|---|
| **With the rule** | 340 / 340 / 339 | 0 | **183 ± 5** |
| Before | 340 / 339 / 340 | 0 | 249 ± 11 |

- It helps where the sources agree: `nsf.gov` took 16 instead of 32 seconds, `ftc.gov` 16 instead of 32. `get.gov`, `vulnweb.com` and
  `zonetransfer.me` still take 31 to 58 seconds, because single sources know hosts there that the others do not.
- The host missed in round 3 was probably not lost through the rule: that scan of `zonetransfer.me` ran for 49 seconds, as long as without it.
  The version without the rule missed the same host once in another run.
- A free service had used up its hourly limit during these tests, which costs about 9 seconds a scan. Without that, scans of the domains
  where the sources agree took 7 seconds.
- Two looser versions of the rule were tried first. One needed 146 seconds and missed `data.get.gov` in all three rounds, so it was dropped.
- With the first version, on the same day and next to the others: Subzada 187 ± 32 seconds and 338 of 339 hosts in every round, Subfinder
  267 ± 22 seconds and 300 to 302, Findomain 161 ± 8 seconds and 127 to 226.

## The closest rivals on seven domains

Measured on 2026-12-26 with `bench real`: the four government sites and three practice sites of the sections below, three rounds, one
tool after the other in a changing order, on Ubuntu in WSL 2, without API keys, with public sources and DNS lookups only. Subfinder and
Findomain are the two tools that found the most in the larger comparison below. A separate DNS client checked every name afterwards, and
once more later, because it could not judge the names of two domains the first time. The tools together found 340 existing hosts.

| Tool | Existing hosts, round 1 / 2 / 3 | Names that do not exist | Precision | Recall | F1 | Seconds | CPU seconds | Most memory |
|---|---|---|---|---|---|---|---|---|
| **Subzada, new** (`833cb4f`) | **340 / 340 / 340** | **0** | **100 %** | **100 %** | **100 %** | 260 ± 16 | 3.0 | 27 MB |
| The same without `subdomainapp` (`430a877`) | 320 / 320 / 319 | 0 | 100 % | 94.0 % | 96.9 % | 258 ± 13 | 2.8 | 28 MB |
| Subzada 0.3.0 | 320 / 319 / 318 | 0 | 100 % | 93.8 % | 96.8 % | 261 ± 25 | 2.1 | 24 MB |
| Subfinder 2.17.0 | 301 / 300 / 301 | 1,987 ± 288 | 14 % | 88.4 % | 24 % | 222 ± 20 | 1.0 | 50 MB |
| Findomain 11.0.0 | 235 / 212 / 107 | 1,616 ± 228 | 11 % | 54.3 % | 18 % | 153 ± 5 | 1.0 | 95 MB |

- **The whole gain over 0.3.0 in this test comes from one source**, `subdomainapp`: 20 or 21 hosts in each round, of which the other tools
  knew 4 or 5. Without it the new version finds as much as 0.3.0. The other improvements concern guessing, wildcards and resolvers that lie,
  which a passive scan of these domains does not show.
- **Recall compares with what these tools found together**, not with every host there is, so it is too high for all of them. The 100 % means
  that none of these tools found a host that Subzada missed. Subdominator did, see the next section.
- The new version is as fast as 0.3.0 here. **Subfinder and Findomain were faster**, because they print unchecked names. With their own DNS
  checks both were slower than Subzada and found fewer hosts; see the next section.
- Findomain found less in every round. Its free sources had probably reached their limits, which shows how much such results depend on the day.
- `nsf.gov` has 247 of the 340 hosts, so it weighs most.

## Subdominator on the same seven domains

Measured later on 2026-12-26, **one round only**, so without a spread. Subdominator 3.0.3 ran with 20 of its 22 sources that need no key; AbuseIPDB
(asks not to be scraped) and Hudson Rock (stolen data) were left out. The same separate DNS check judged all names. Together the two found 342 existing hosts.

| Tool | Existing hosts | Names that do not exist | Precision | Recall | Seconds |
|---|---|---|---|---|---|
| Subzada, new (`2ef28ac`) | 331 | **0** | **100 %** | 96.8 % | **228** |
| Subdominator 3.0.3 | **339** | 987 | 27 % | **99.1 %** | 1,218 |

- **Subdominator found more existing hosts here**: 11 that Subzada missed, 9 of them on `zonetransfer.me`. Subzada found 3 that Subdominator missed.
- All 11 came from its `shodanx` source, which reads Shodan's public domain page. Shodan's robots.txt excludes that page for programs, so Subzada
  does not use it. The official Shodan API with a key does: scans on 2026-12-27
  found all 11 (`zonetransfer.me` with that source alone, `get.gov` and `nsf.gov` with all sources). **With a Shodan key Subzada therefore knows
  all 342 hosts**, without a name that does not exist. That is no equal contest: Subdominator had no key, and the scans ran some hours later.
- Five scans of Subdominator were repeated after a limit of three minutes had stopped them, so they ran up to half an hour after those of Subzada.
- Precision leaves out one name that could not be judged and counts 19 aliases of each tool as correct, as below.

## Nine setups on four government sites

Measured on 2026-12-26 with `bench real`: `get.gov`, `usds.gov`, `nsf.gov` and `ftc.gov`, with
public sources and DNS lookups only. Three rounds, one tool after the other in a changing order, on Ubuntu in WSL 2, without API keys,
with a limit of three minutes per domain. All names were checked afterwards with a separate DNS client. The tools together found 307 existing hosts.
This is the state **before** the two changes behind the table above.

An *alias* is a real DNS record whose target has no address (any more). Subzada marks such hosts as "dangling". Precision counts
existing hosts and aliases, and leaves out names that could not be judged.

| Tool | Existing hosts, round 1 / 2 / 3 | Aliases | Names that do not exist | Precision | Seconds | CPU seconds | Most memory |
|---|---|---|---|---|---|---|---|
| **Subzada** (`ceeb0e0`) | 299 / 302 / 302 | 17 | 0 | 100 % | 255 ± 33 | 2.8 | 27 MB |
| Subzada with `--source-timeout 10s` | 300 / 300 / 299 | 17 | 0 | 100 % | 80 ± 1 | 3.1 | 25 MB |
| Findomain 11.0.0 | 294 / 295 / 290 | 14 | 1,564 ± 405 | 17 % | 117 ± 46 | 1.7 | 105 MB |
| Subfinder 2.17.0 | 285 / 289 / 284 | 14 | 1,180 ± 76 | 20 % | 90 ± 31 | 1.3 | 50 MB |
| BBOT 3.1.1 | 263 / 203 / 252 | 12 | 20 ± 2 | 93 % | 536 ± 65 | 85.6 | 231 MB |
| Findomain with DNS checks (`-r`) | 236 / 232 / 231 | 0 | 0 | 100 % | 353 ± 4 | 6.5 | 108 MB |
| Subfinder with DNS checks (`-nW`) | 287 / 277 / 62 | 0 | 0 | 100 % | 299 ± 31 | 12.3 | 53 MB |
| Amass 5.1.3 | 10 / 10 / 4 | 0 | 0 | 100 % | 721, always stopped by the limit | 6.9 | 76 MB |
| Assetfinder | 10 / 1 / 1 | 0 | 0 | 100 % | 170 ± 92 | 0.2 | 13 MB |

- The time limit stopped every scan of Amass, 6 of 12 of BBOT, 3 of Findomain with DNS checks and one each of Subfinder with DNS checks and
  Assetfinder. With more time they may find more. The result of 62 comes from such a stopped scan of `nsf.gov`.
- The hosts that Subzada missed came from free services that had reached their daily limit or give a random selection.
- `nsf.gov` has 241 of the 307 hosts, so it weighs most.
- Other programs ran on the computer at the same time, so the times are a little less exact than in the table below.

## Seven tools on real domains

Measured in the night of 2026-12-25 to 26 with `bench real`: three rounds on `vulnweb.com`, `testfire.net` and
`zonetransfer.me`, which exist for practice. All tools ran one after the other on the same computer (Ubuntu in WSL 2,
16 threads, home connection), in a changing order, without API keys, settings or earlier results, in their passive modes, and with a
limit of three minutes per domain. Afterwards a separate DNS client checked every name with 1.1.1.1, 8.8.8.8
and 9.9.9.9. A host counts when two of them give it an address that is no wildcard answer.

The tools together found 21 existing hosts. Seconds are for all three domains; ± is the standard deviation.

| Tool | Existing hosts, round 1 / 2 / 3 | Names that do not exist | Seconds | CPU seconds | Most memory |
|---|---|---|---|---|---|
| **Subzada, new** (`d1ec6be`) | 21 / 21 / 21 | 0 | 155 ± 43 | 1.5 | 23 MB |
| Subzada 0.3.0 | 21 / 19 / 19 | 0 | 110 ± 11 | 1.0 | 22 MB |
| BBOT 3.1.1 | 19 / 19 / 19 | 0 | 299 ± 7 | 22.0 | 211 MB |
| Amass 5.1.3 | 17 / 12 / 12 | 0 | 540, always stopped by the limit | 4.8 | 75 MB |
| Subfinder 2.17.0 | 15 / 14 / 15 | 534 ± 15 | 107 ± 38 | 0.8 | 49 MB |
| Subfinder with DNS checks (`-nW`) | 8 / 15 / 15 | 0 | 223 ± 86 | 3.4 | 52 MB |
| Assetfinder | 8 / 8 / 8 | 0 | 5 ± 2 | 0.3 | 13 MB |

How to read it:

- Subzada, old and new, and BBOT found all 16 hosts of `vulnweb.com` and `testfire.net`. The whole difference is
  `zonetransfer.me`: 5 of 5 hosts for the new version, 3 for BBOT, and 5, 3 and 3 for version 0.3.0. **Two hosts on one domain
  are a small lead**, and 21 of 21 does not mean that Subzada finds everything.
- **The new version was slower than 0.3.0.** Nearly all of the time is waiting for slow public sources, to which it gives more tries. This was
  improved afterwards; see the first section.
- The limit cost BBOT the end of its scan on `vulnweb.com` in two rounds, `subfinder -nW` one whole result, and Amass
  every scan. With more time they may find more. Of a BBOT scan that was stopped, the names found until then count.
- BBOT ran without the installation of its optional system packages, which needs administrator rights.
- Sublist3r and SubdomainX were not part of this run.
- Two small changes for wildcard domains came after this measurement; see the next section.

## Guessing names of real organizations

Measured on 2026-12-26 with [`bench names`](benchmark.md#names-guessing-real-host-names): 300 organizations from a public list of
popular host names, none of them used while the rules were made. Each tool knows about half of an organization's names and
guesses the others. A local DNS server answers, so nobody was scanned.

| Tool | Found of 5,806 hidden names | Mean share per organization | Names without digits, of 2,225 | DNS queries |
|---|---|---|---|---|
| **Subzada, new** (`--active --recursive --learn`) | **2,471** (42.6 %) | **43.0 %** | **828** | 1,131,600 |
| Subzada 0.3.0 | 2,221 (38.3 %) | 36.9 % | 661 | 1,137,279 |
| Subzada's word list, then dnsgen 1.0.4 | 764 (13.2 %) | 22.3 % | not counted | the same number of guesses |
| Subzada's word list, then alterx 0.1.0 with learned patterns | 727 (12.5 %) | 21.6 % | not counted | the same number of guesses |
| dnsgen alone | 363 (6.3 %) | 9.3 % | not counted | the same number of guesses |
| alterx alone, with learned patterns / default | 304 / 157 | 8.4 % / 5.4 % | not counted | the same number of guesses |

- Compared with 0.3.0 the new version was better for 105 organizations, worse for 10 and equal for 185. The gain in the mean share is
  6.0 points (95 % interval by resampling: 4.7 to 7.5).
- **Earlier figures were too high.** This page used to say 2,452 of 6,178 against 2,116 for 0.3.0, a gain of 7.6 points. The list
  turned out to contain every level above a name (`eu.example.com` for `api.eu.example.com`), host or not, and those
  counted as hosts. They are left out now, and everything was measured again.
- **More than 60 % of the hidden names without digits stay hidden.** Guessing does not replace good sources.
- **The other two tools only write lists.** They cannot learn from an answer, as Subzada does after each batch, and they do
  not order their guesses by chance, so a limit cuts them off anywhere. With far more queries they would find more.
  They are made to be combined with other programs, which this does not show.
- An earlier version (`400d90b`) was much better than 0.3.0 in the invented lab below, and no better on real names.
  A first run of this test also counted reverse DNS zones as organizations, which made Subzada look better than it is. They are excluded now.

## Finding hosts in a lab with known answers

Invented companies, for each of which Subzada is told a part of the hosts among names that do not exist
([how it works](benchmark.md#discover-finding-hosts-with-ground-truth)). Measured on 2026-12-26 on Windows with a company that was
not used during development (seed 31), three runs each, one for 10,000 hosts. "Hidden" are existing hosts that nobody told it,
"false" are reported names that do not exist. F1 combines precision and recall.

| Hosts | Resolvers | Task | 0.3.0: kept / hidden / false | F1 | New: kept / hidden / false | F1 |
|---|---|---|---|---|---|---|
| 300 | all good | check the given names | 153 / 1 / 92 | 0.52 | 153 / 1 / **0** | **0.61** |
| 300 | all good | guess and learn | 153 / 60 / 2,240 | 0.15 | 153 / **104** / **0** | **0.85** |
| 2,000 | all good | guess (`--active`) | 748 / 484 / 227 | 0.70 | 748 / **723** / **0** | **0.84** |
| 2,000 | all good | guess and learn | 748 / 560 / 420 | 0.69 | 748 / **723** / **0** | **0.84** |
| 2,000 | one of four lies | guess | 485 / 119 / 187 | 0.43 | **748** / **723** / 1 | **0.84** |
| 2,000 | one of four lies | guess and learn | 649 / 417 / 458 | 0.58 | **748** / **723** / 1 | **0.84** |
| 10,000 | all good | check the given names | 3,548 / 2 / 88 | 0.52 | 3,548 / 2 / **0** | 0.52 |
| 10,000 | all good | guess and learn | 3,548 / 2,028 / 163 | 0.71 | 3,548 / **2,832** / **0** | **0.78** |

- **The one false name** is always the same: with one resolver lying, the three others happened to give the same address of a changing
  wildcard for it. Six more companies (seeds 32 to 37, two runs each) gave no false name.
- **The new version works more.** With 10,000 hosts it took 8.3 seconds instead of 1.3 and 14 CPU seconds instead of 3, and asked
  39,000 instead of 30,000 queries. A later change to `--learn` brought this down to 1.4 seconds and 2.6 CPU seconds, with the same hosts. In a real scan the limit of 300 queries per second takes far longer than that.
- **Even the best mode finds only about 60 to 75 % of all hosts**, the given ones included. Most of the rest have names that nobody can guess.
- The author of Subzada wrote the lab, and the other tools are not in it. It compares the two versions and nothing else. For
  guessing, the section above with real names says more.

In the separate [lab for checking names](benchmark.md) the new version judged all 5,000 hosts among 6,751 names right and found all 3,773 web
services.

## A domain with a wildcard

`badssl.com` answers for every name, and its certificates list thousands of invented ones. Measured on 2026-12-26, one scan each with
`--probe` and the same list of 130 names:

| Version | Hosts with a web service | Seconds |
|---|---|---|
| without the certificate check | 48 | 10 |
| with it | 56, none lost | 26 |

Nobody knows the full list of this domain, so this shows no precision.

Version 0.5.0 also compares web sites. Three scans each on 2026-12-28, in turn:

| Version | Hosts with a web service | Seconds |
|---|---|---|
| 0.4.0 | 87 / 87 / 87 | 47 / 63 / 48 |
| after it | 88 / 83 / 87 | 75 / 88 / 66 |

- One more host, `ssl-v3.badssl.com`, in all three scans. `curl` confirms it: the server sends it to a port of its own, and invented names elsewhere.
- **It costs time**: the comparison took 19 seconds in the last scan, and 40 in the one before, when it asked for fewer names at once.
- The five hosts missing in the second scan and the one in the third are names that count only when several sources know them, and some sources
  did not answer then: `thc`, Common Crawl and the Wayback Machine in the second scan, crt.sh in the third.

## After 0.4.0: three practice domains

Measured on 2026-12-28 with `bench real` on Windows 11, two rounds, without keys, on `vulnweb.com`, `testfire.net` and `zonetransfer.me`.
The tools together found 25 existing hosts, so this is a check that nothing got worse and no ranking.

| Tool | Existing hosts, round 1 / 2 | Names that do not exist | Seconds |
|---|---|---|---|
| Subzada, after 0.4.0 | 25 / 25 | 0 | 88 ± 9 |
| Subzada 0.4.0 | 25 / 25 | 0 | 72 ± 0 |
| Subfinder 2.17.0 | 16 / 16 | 548 | 116 ± 10 |
| Assetfinder | 8 / 8 | 0 | 85 ± 75 |

The two versions of Subzada sent about as many DNS queries, and what they waited for were Common Crawl, crt.sh and the Wayback Machine. Two rounds are too few
to say more about the time.

## Where others are better

- **Assetfinder** answers in a second or two, with the least CPU time and memory, when a rough list is enough.
- **Subfinder** and **Findomain** give an unchecked list sooner. Subfinder used less CPU time, and has more sources and years of use behind it.
- **BBOT** does far more than finding hosts, with a large collection of modules.
- **Amass** records how assets relate to each other, and found 607 hosts of `facebook.com` through reverse DNS that Subzada missed. Most of them it still misses without `--network`.
- **httpx** recognizes far more technologies when probing a known list.

## Limits of this comparison

Except for the four very large domains, only one has more than 200 hosts, and other ones may give another picture. Free sources
fail and limit requests, which moves the results of every tool between rounds.
Sources with API keys were not used at all. "Existing hosts" means those that at
least one of the tools found. Active methods of the other tools were not measured.

## History

Earlier measurements, with older versions and partly other methods. They are kept so that nothing is hidden.
Unless a section says otherwise, they are from 2026-12-24.

### Method

- Domains: `vulnweb.com`, `testfire.net` and `zonetransfer.me`, which exist for
  practice, and `badssl.com`, which is discussed separately.
- Every tool ran without API keys, with a limit of 100 seconds per domain (Amass
  200), on one computer and connection. The order was staggered, so that two
  tools did not ask about the same domain at once.
- Subfinder, Amass, httpx, Assetfinder and Sublist3r were built from the versions
  named in [research.md](research.md). Amass ran under Linux, because its engine
  cannot create its log file on Windows. It was run once, the others three times.
- A separate script with another DNS library checked every reported name with up
  to three resolvers. A host counts when two of them return an address.

### Hosts found with passive sources

The tools together found 19 or 20 existing hosts on the three practice domains
in each round. "Dead" are reported names that do not exist.

| Tool | Found, round 1 / 2 / 3 | Dead | Seconds for all three domains |
|---|---|---|---|
| **Subzada** | 18 / **19** / **18** | 0 / 0 / 0 | 245 / 110 / 112 |
| Subfinder with DNS checks (`-nW`) | 16 / 16 / 16 | 0 / 0 / 0 | 203 / 83 / 86 |
| Subfinder | 13 / 16 / 10 | 21 / 549 / 520 | 107 / 113 / 92 |
| Assetfinder | 13 / 8 / 3 | 0 / 0 / 0 | 12 / 43 / 28 |
| Sublist3r | 10 / 10 / 4 | 2 / 2 / 0 | 99 / 53 / 112 |
| Amass (one run) | 19 | 0 | 600, stopped by the limit each time |

Subzada was improved between the rounds: round 1 used the version before, rounds
2 and 3 the one after. A further fix came after round 3, for scans in which
no source knows anything. With it, repeated scans of `vulnweb.com` and
`zonetransfer.me` took 11 and 19 seconds.

### With active methods

`subzada --active --recursive` found all 17 hosts of `zonetransfer.me`, because
the zone allows transfers, and all 8 on both other domains. The other tools were
run in their default, passive mode. Amass has active methods too, and they were
not measured, so this shows what the mode adds and not that Amass cannot do it.

### Version 0.2.0

One more run on the same day, with two scans at a time and the same independent
check. The sources were unsteady: crt.sh failed throughout, and in an attempt with
four scans at a time nearly every source stalled, so that attempt is not counted.

| Tool | `vulnweb.com` | `testfire.net` | `zonetransfer.me` | Dead | Seconds, sum |
|---|---|---|---|---|---|
| **Subzada 0.2.0** | 8 | 8 | 5 | 0 | 147 |
| Subzada 0.1.0 | 8 | 8 | 3 | 0 | 121 |
| Subfinder with DNS checks (`-nW`) | 6 | 7 | 3 | 0 | 94 |
| Subzada 0.2.0, `--active --recursive` | 8 | 8 | 17 | 0 | 149 |
| Subzada 0.1.0, `--active --recursive` | 8 | 8 | 17 | 0 | 153 |

This is a single run. The two extra hosts depend on which sources answered in that
minute and do not prove a better version. The new version took longer in the
default mode, mostly in one scan of 85 seconds. With active methods both versions find
everything there is, so these domains cannot show better guessing.

SubdomainX was read but not run, so there are no numbers for it.

### After version 0.2.0: speed, memory and automatic mode

Measured on 2026-12-24 on Windows with two scans at a time, without API keys, and with the
same independent check of every name. Each default scan ran twice, everything else once.
No tool reported a dead name.

| Tool | Hosts (`vulnweb.com` / `testfire.net` / `zonetransfer.me`) | Seconds | CPU seconds, sum | Most memory |
|---|---|---|---|---|
| **Subzada, new** | 8 / 8 / 3 | first 93, second 57 | 2.1, 2.2 | 33 MB |
| Subzada 0.2.0 | 8 / 8 / 3 | first 122, second 69 | 1.7, 2.7 | 72 MB |
| Subfinder with DNS checks (`-nW`) | 6 / 7 / 3 | 125 | 7.8 | 59 MB |
| Assetfinder | 5 / 2 / 2 | 53 | 0.6 | 61 MB |
| **Subzada, new, `--auto`** | 8 / 8 / 17 | 185 | not measured | not measured |
| Subzada 0.2.0, `--active --recursive --probe` | 8 / 8 / 17 | 149 | 4.9 | 78 MB |

What this shows, and what not:

- The hosts are the same as with 0.2.0. These domains leave nothing more to find.
- The default scan took less time in both rounds, but on `vulnweb.com` the new version was
  faster once and slower once. Which sources hang in a given minute matters more than
  the version, so this does not prove that it is faster.
- `--auto` took longer than the similar set of options in 0.2.0, because it also searches
  virtual hosts and networks. It found no virtual hosts here.
- The first version of the virtual host search reported four sites on `vulnweb.com` that
  do not exist: answers of two servers had been mixed up. Checking them by hand showed it. The
  cause is fixed and has a test, and the `--auto` row was measured afterwards.

### With the benchmark harness

Measured on 2026-12-24 with `bench real` from [benchmark.md](benchmark.md) on Windows: one run,
two domains at a time, passive, no API keys. crt.sh failed for Subzada. Existing hosts, of 8, 8 and 4
that the tools found together:

| Tool | `vulnweb.com` | `testfire.net` | `zonetransfer.me` | Dead names | Seconds, sum |
|---|---|---|---|---|---|
| **Subzada** | 8 | 8 | 3 | 0 | 102 |
| Subfinder with DNS checks (`-nW`) | 6 | 7 | 3 | 0 | 97 |
| Subfinder | 6 | 7 | 3 | 549 | 60 |
| Sublist3r | 6 | 4 | 0 | 2 | 46 |
| Assetfinder | 5 | 2 | 1 | 0 | 67 |

Amass was not run again. One of Sublist3r's sources failed with a program error. The host that
Subzada missed is `email.zonetransfer.me`. In a check afterwards only `crtname` named it, a source
that Subfinder has and Subzada did not. The source was added after this run, and the next scan found
the host. The table shows the state before.

### Guessing, before and after

To measure guessing, a test serves an invented zone with 10 known and 39 hidden
names, three of which nobody could guess. The zone was written before the change,
by the same author, so the result shows the direction and not what a real domain will
give. One detail, counting on past ten, was changed after seeing the result, and
gave one more name.

| Limit for generated names | 0.1.0: found / queries | New: found / queries |
|---|---|---|
| 300 | 22 / 407 | 28 / 409 |
| 600 | 23 / 749 | 31 / 715 |
| 1200 | 23 / 1014 | 32 / 1317 |
| 5000 (default) | 23 / 1600 | 32 / 2928 |

At about the same number of queries the new version finds more. With the default
limit it also asks more. Repeat it with
`go test -run TestGuessingYield -v ./internal/engine`.

### A domain with a wildcard

`badssl.com` answers for every name, and certificates list about 20,000 invented
ones such as `san1234`. In rounds 2 and 3 Subfinder reported more than 10,000
names. With `-nW` it did not finish within the limit. Subzada reported 1 and 65:
the 65 include real test hosts such as `dh512.badssl.com`, for which there were
certificates. In round 2 the certificate sources were unavailable, and Subzada
left those real hosts out. DNS alone cannot tell which names are real there, so
nobody gets a score for this domain.

### Web probing, compared with httpx

On 14 hosts, both tools reported the same status codes and titles wherever both
reported a page. Subzada checks HTTP and HTTPS, while httpx by default tries HTTP
only when HTTPS fails, so Subzada listed more addresses. httpx recognizes far
more technologies overall.

### Names in pages

Measured on the same day, one scan each with `--probe`, against the build just before this change.
The new build also ran with `--scripts --cloud`.

| Domain | Before | After |
|---|---|---|
| `badssl.com` | 31 hosts | 67 hosts, none lost |
| `vulnweb.com` | 8 hosts | 8 hosts |

`badssl.com` is a favourable case: its front page links to its subdomains, and the domain
answers for every name, so a link is the evidence that tells a real host from the wildcard.
All 36 further hosts were already named by a data source and had been left out as possible wildcard answers.
Scripts, storage and related domains found nothing on either domain. They are tested with
prepared pages, and storage also with the real providers.
