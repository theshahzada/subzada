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

## Done, not released yet

Better wildcard detection, resolvers that check each other, better guessing, a confidence level for every host, and scans in the
background for agents. See "Unreleased" in the [changelog](../CHANGELOG.md); the effect is measured in [comparison.md](comparison.md).

## Next

1. **Larger measurements.** The comparison uses seven domains, one of them with more than 200 hosts. A larger set
   needs domains whose owners agree.
2. **Sources with keys.** Most are tested against prepared answers only. Reports
   from people who have keys are welcome.
3. **Measure language models.** A small local model found nothing that the built-in guessing did not. Larger
   models have not been measured since the guessing improved.
4. **Guessing on very large targets** takes several seconds of computing with 10,000 hosts.
5. **More technologies** in probing, as long as each has a specific mark.
6. **Guesses from history:** words that worked in earlier scans of the same
   domain could go first.

## Not planned

- A database or a server. Plain files are enough for one person's scans.
- Attempts to register an unclaimed address or to exploit anything.
- Reading search engine pages, which breaks their terms.
