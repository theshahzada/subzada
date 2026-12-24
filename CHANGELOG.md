# Changelog

This project follows [semantic versioning](https://semver.org).

## [0.2.0] - 2026-12-24

- `--known <file>`: check names you already have and use them for guessing
- guessing goes on in rounds until nothing new turns up, tries the word without its
  number (`web03` gives `web`) and starts series (`mail` gives `mail2`)
- recursion also visits zones that only guessing revealed
- `unclaimed` marks aliases to a hosting service that says the address is unused
- new sources `racent`, `myssl` and `netlas`
- `subzada sources` shows how often and how fast each source worked for you
- sources get more time when nearly all of them are slow
- removed the list of closed services from the program and the documentation

## [0.1.0] - 2026-12-24

First version:

- 38 passive sources with fallback, limits, key rotation, and YAML plugins
- DNS checks over several resolvers, wildcard detection for every zone
- brute force, permutations, zone transfer, NSEC walking, SRV records, recursion
- HTTP probing with technology, certificates and screenshots
- history, comparison, `--watch`, `--new-only` and webhooks
- text, JSON, JSON Lines, CSV, Markdown and HTML output
- estimate of how many public hosts are still missing
- `explain`, which shows the evidence for a host
- guided setup of API keys, `sources test` and tab completion
