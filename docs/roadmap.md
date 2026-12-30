# Roadmap

A change goes in when it finds more real hosts, reports fewer false ones, or saves
time, and when that can be measured. Nothing here is a promise.

## Done after 0.1.0

| Weakness | Change | Measured |
|---|---|---|
| Guessing stopped after two rounds and never tried `web` or `mail2` | rounds until nothing new turns up, better series | see [comparison.md](comparison.md#guessing-before-and-after) |
| Zones that only guessing reveals were not searched | a second visit after guessing | test with an offline zone |
| Results of other tools could not be used | `--known` | test with an offline zone |
| An alias to an unused address at a live service went unnoticed | `unclaimed` | tests with the texts the services send |
| No stand-in for crt.sh without a key | `racent` | live |
| On a slow connection, nearly all sources were given up | they get a second period | test, and seen in a real scan |

## Done in 0.3.0

See the [changelog](../CHANGELOG.md), and [comparison.md](comparison.md) for the measurements.

## Done in 0.4.0

Better wildcard detection, resolvers that check each other, better guessing, a confidence level for every host, and scans in the
background for agents. See 0.4.0 in the [changelog](../CHANGELOG.md); the effect is measured in [comparison.md](comparison.md).

## Done since 0.4.0

Three AI reviews of the project were checked against the code in December 2026. Many of their points were already solved or did not hold;
the ones below did. Each fault has a test that fails with the code of 0.4.0. See Unreleased in the [changelog](../CHANGELOG.md).

| Weakness | Change | Measured |
|---|---|---|
| One resolver of four that invents addresses for some names | a second opinion for every "yes" | 200 old names, 10 runs: 83 of 2,000 reported before, 0 now |
| A resolver that denies part of the real hosts while guessing | audits with known hosts, and asking again | [benchmark.md](benchmark.md#faults-of-single-resolvers) |
| Truncated answers, broken signatures, an own address next to the wildcard's | see the changelog | tests with offline zones |
| Real sites behind a wildcard | comparing the site with that of invented names | test, and one more host on `badssl.com` |
| Nobody could see what a source is worth | `subzada sources stats` | test |
| Very large domains took most of an hour | an adaptive query rate, and no questions below names that do not exist | `google.com` in 7 and 11 minutes, while 0.4.0 was not done after 15 ([all four](comparison.md#four-very-large-domains)) |
| Hosts that only reverse DNS knows were missed without `--network` | every scan looks up the addresses that it found | `facebook.com`, three scans: 214 to 239 more hosts, for about 25 seconds and 10,000 to 15,000 queries. All 216 of one scan exist |
| After a short network failure, a scan stayed slow for minutes | the query rate recovers faster | simulated outage of 10 seconds: back to 1,000 queries per second after 52 instead of 195 seconds |
| Signed zones that say of every name that it exists | the signed denial is read (NSEC, RFC 9824) | one scan each, with the same hosts: `nsf.gov` 1,083 instead of 231 names recognized as dead and 8 % fewer queries, `usds.gov` 29 instead of 0 and 27 % fewer |
| Hosts that look exactly like the wildcard | `--zone-checks` compares the TTL at the zone's own servers | tests with invented zones only. On `badssl.com` it finds nothing, because all names have the same TTL there |
| Slow sources were given up while DNS was still busy | they are waited for | test |

## Next

1. **Neighbouring addresses.** Most of the 607 hosts of `facebook.com` that Amass found and Subzada missed are next to known addresses. `--network`
   searches those now. That is tested with an invented zone, but not measured on a large domain.
2. **Larger measurements.** Four very large and seven small domains are measured. What is missing is the middle, and more than two rounds.
3. **Sources with keys.** Most are tested against prepared answers only. Reports
   from people who have keys are welcome.
4. **Measure language models.** A small local model found nothing that the built-in guessing did not. Larger
   models have not been measured since the guessing improved.
5. **More technologies** in probing, as long as each has a specific mark.
6. **Guesses from history:** words that worked in earlier scans of the same
   domain could go first.
7. **Asking the zone's own name servers** when public resolvers disagree. It would settle such cases, but the servers see the scanner.

## Not planned

- Work spread over several machines, or a graph of all assets. Both need a server, and nothing measured so far asks for them.
- Switching off sources by themselves because they found nothing new for a while. One that adds nothing for one domain can matter for the next.
  `subzada sources stats` shows the numbers, and you decide.
- A database or a server. Plain files are enough for one person's scans.
- Attempts to register an unclaimed address or to exploit anything.
- Reading search engine pages, which breaks their terms.
