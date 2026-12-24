# Comparison with other tools

Measured on 2026-12-24 by the Subzada project itself, on a small scale. Treat it as a
first indication and not as a ranking. Corrections are welcome.

## Method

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

## Hosts found with passive sources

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

## With active methods

`subzada --active --recursive` found all 17 hosts of `zonetransfer.me`, because
the zone allows transfers, and all 8 on both other domains. The other tools were
run in their default, passive mode. Amass has active methods too, and they were
not measured, so this shows what the mode adds and not that Amass cannot do it.

## Version after 0.1.0

One more run on the same day, with two scans at a time and the same independent
check. The sources were unsteady: crt.sh failed throughout, and in an attempt with
four scans at a time nearly every source stalled, so that attempt is not counted.

| Tool | `vulnweb.com` | `testfire.net` | `zonetransfer.me` | Dead | Seconds, sum |
|---|---|---|---|---|---|
| **Subzada, new** | 8 | 8 | 5 | 0 | 147 |
| Subzada 0.1.0 | 8 | 8 | 3 | 0 | 121 |
| Subfinder with DNS checks (`-nW`) | 6 | 7 | 3 | 0 | 94 |
| Subzada, new, `--active --recursive` | 8 | 8 | 17 | 0 | 149 |
| Subzada 0.1.0, `--active --recursive` | 8 | 8 | 17 | 0 | 153 |

This is a single run. The two extra hosts depend on which sources answered in that
minute and do not prove a better version. The new version took longer in the
default mode, mostly in one scan of 85 seconds. With active methods both versions find
everything there is, so these domains cannot show better guessing.

SubdomainX was read but not run, so there are no numbers for it.

## Guessing, before and after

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

## A domain with a wildcard

`badssl.com` answers for every name, and certificates list about 20,000 invented
ones such as `san1234`. In rounds 2 and 3 Subfinder reported more than 10,000
names. With `-nW` it did not finish within the limit. Subzada reported 1 and 65:
the 65 include real test hosts such as `dh512.badssl.com`, for which there were
certificates. In round 2 the certificate sources were unavailable, and Subzada
left those real hosts out. DNS alone cannot tell which names are real there, so
nobody gets a score for this domain.

## Web probing, compared with httpx

On 14 hosts, both tools reported the same status codes and titles wherever both
reported a page. Subzada checks HTTP and HTTPS, while httpx by default tries HTTP
only when HTTPS fails, so Subzada listed more addresses. httpx recognizes far
more technologies overall.

## Where others are better

- Assetfinder answers fastest when a rough list is enough.
- Subfinder with `-nW` was about a quarter faster than Subzada, has more sources
  and years of use behind it.
- Amass found as much and records how assets relate to each other.
- httpx is the better choice for detailed probing of a known list.

## Limits of this comparison

The domains are small, and large ones may give another picture. Free sources
fail and limit requests, which moved the results of every tool between rounds.
Sources with API keys were not used at all. "Existing hosts" means those that at
least one of the tools found.
