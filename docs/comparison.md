# Comparison with other tools

Measured by the Subzada project itself, on small domains. Treat it as an indication and not as a
ranking. Corrections are welcome, and [benchmark.md](benchmark.md) says how to repeat it.

"New" is the code after 0.3.0, which is not released yet.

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
- **The new version was slower than 0.3.0.** Nearly all of the time is waiting for slow public sources, to which it gives more tries.
- The limit cost BBOT the end of its scan on `vulnweb.com` in two rounds, `subfinder -nW` one whole result, and Amass
  every scan. With more time they may find more. Of a BBOT scan that was stopped, the names found until then count.
- BBOT ran without the installation of its optional system packages, which needs administrator rights.
- Sublist3r and SubdomainX were not part of this run.
- Two small changes for wildcard domains came after this measurement; see the next section.

## Guessing names of real organizations

Measured on 2026-12-26 with [`bench names`](benchmark.md#names-guessing-real-host-names): 300 organizations from a public list of
popular host names, none of them used while the rules were made. Each tool knows about half of an organization's names and
guesses the others. A local DNS server answers, so nobody was scanned.

| Tool | Found of 6,178 hidden names | Mean share per organization | Names without digits, of 3,046 | DNS queries |
|---|---|---|---|---|
| **Subzada, new** (`--active --recursive --learn`) | **2,452** (39.7 %) | **40.7 %** | **1,081** | 1,114,356 |
| Subzada after 0.3.0, before this change (`400d90b`) | 2,119 (34.3 %) | 33.2 % | 813 | 1,085,283 |
| Subzada 0.3.0 | 2,116 (34.3 %) | 33.1 % | 812 | 1,117,512 |
| Subzada's word list, then dnsgen 1.0.4 | 831 (13.5 %) | 21.2 % | not counted | the same number of guesses |
| Subzada's word list, then alterx 0.1.0 with learned patterns | 705 (11.4 %) | 20.3 % | not counted | the same number of guesses |
| dnsgen alone | 421 (6.8 %) | 9.0 % | not counted | the same number of guesses |
| alterx alone, with learned patterns / default | 250 / 169 | 7.5 % / 6.0 % | not counted | the same number of guesses |

- Compared with 0.3.0 the new version was better for 135 organizations, worse for 5 and equal for 160. The gain in the mean share is
  7.6 points (95 % interval by resampling: 6.3 to 8.9).
- **Two of three hidden names without digits stay hidden.** Guessing does not replace good sources.
- **The other two tools only write lists.** They cannot learn from an answer, as Subzada does after each batch, and they do
  not order their guesses by chance, so a limit cuts them off anywhere. With far more queries they would find more.
  They are made to be combined with other programs, which this does not show.
- The row `400d90b` has a lesson: that version was much better than 0.3.0 in the invented lab below, and no better here.
  A first run of this test also counted reverse DNS zones as organizations, which made Subzada look better than it is. They are excluded now.

## Finding hosts in a lab with known answers

An invented company with 2,000 hosts, 748 of which Subzada is told among names that do not exist
([how it works](benchmark.md#discover-finding-hosts-with-ground-truth)). Three runs each on a company that was not used during
development. "Hidden" are existing hosts that nobody told it, "false" are reported names that do not exist.

| Resolvers | Task | 0.3.0: kept / hidden / false | New: kept / hidden / false |
|---|---|---|---|
| all good | check the given names | 748 / – / 91 | 748 / – / **0** |
| all good | guess (`--active`) | 748 / 526 / 251 | 748 / **629** / **0** |
| all good | guess and learn | 748 / 591 / 483 | 748 / **683** / **0** |
| 2 % lost, 2 % errors | guess | 748 / 526 / 235 | 748 / **629** / **0** |
| 2 % lost, 2 % errors | guess and learn | 748 / 591 / 448 | 748 / **683** / **0** |
| one of four lies | check the given names | 656 ± 156 / – / 82 | **748** / – / **0** |
| one of four lies | guess | 599 ± 131 / 145 ± 41 / 112 | **748** / **629** / **0** |
| one of four lies | guess and learn | 677 ± 113 / 425 ± 251 / 315 | **748** / **680 ± 6** / **0** |

- With all good resolvers, guessing took 15,406 queries instead of 13,840, and with learning 17,164 instead of 16,849.
- With lost queries the new version takes longer: 52 seconds instead of 46, and with learning 69 instead of 51.
- **Even the best mode found only about 70 % of all hosts**, the given ones included. Most of the rest have names that nobody can guess.
- After this table two checks for wildcard look-alikes were added. On another company (two runs) they
  changed no result and cost 3 to 4 % more queries when guessing, and 14 % more when only checking.
- The author of Subzada wrote the lab, and the other tools are not in it. It compares the two versions and nothing else.

## A domain with a wildcard

`badssl.com` answers for every name, and its certificates list thousands of invented ones. Measured on 2026-12-26, one scan each with
`--probe` and the same list of 130 names:

| Version | Hosts with a web service | Seconds |
|---|---|---|
| without the certificate check | 48 | 10 |
| with it | 56, none lost | 26 |

Nobody knows the full list of this domain, so this shows no precision.

## Where others are better

- **Assetfinder** answers in a second or two, with the least CPU time and memory, when a rough list is enough.
- **Subfinder** used less CPU time, and has more sources and years of use behind it.
- **BBOT** does far more than finding hosts, with a large collection of modules.
- **Amass** records how assets relate to each other.
- **httpx** recognizes far more technologies when probing a known list.

## Limits of this comparison

The domains are small, and large ones may give another picture. Free sources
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
