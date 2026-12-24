# Changelog

This project follows [semantic versioning](https://semver.org).

## [0.3.0] - 2026-12-25

This version closes security gaps, so please update.

Security:

- pages can no longer make the browser for screenshots contact your computer or private network,
  and it no longer receives API keys from the environment
- screenshots use `--proxy`; before, they went past it
- zone transfers contact public addresses only, unless `--probe-private` is set, and are limited in size and time
- private targets behind redirects are also refused with `--proxy`, and hidden forms of private IPv6 addresses are recognized
- sources do not follow a redirect from https to http, which could show an API key
- more invisible control characters are removed from terminal output
- releases contain the licences of the libraries

New:

- `--auto` chooses the stages from what is found, and says why
- `--learn` guesses names from the patterns the target uses, such as
  `{service}-{env}.{region}`, without any model
- `--ai` adds guesses from a language model: Ollama on your machine, an
  OpenAI-compatible service or Anthropic. DNS checks every guess. Off by default
- `subzada report` writes a report of the last scan with hosts grouped by function and
  environment; with `--ai`, a model adds an assessment
- `subzada ai test` checks that the model answers in a usable form, and `subzada ai eval` measures
  and compares models: names only they find, classification, assessment, time, tokens and cost
- when a Claude model declines a question and another one answers, reports and totals name that
  model, and the cost includes the declined attempt
- a model learns from DNS which of its guesses exist, in up to three rounds
- reports list hosts that belong to one application and the next useful scans, without any model
- claims of a model about hosts that the scan does not have are removed or marked
- `--network` finds the network of each address, the hosting service, and more hosts through
  reverse DNS
- host names in the pages of the target are used, and `--scripts` reads its JavaScript files too
- the cloud storage that the target uses is listed, and `--cloud` checks whether it is open or missing
- other domains on the same certificates are listed
- `--known -` reads names from a pipe
- `--vhosts` finds sites that a server delivers although DNS does not lead there
- "Worth a look" in the summary and reports: conclusions from comparing hosts
- `subzada mcp` lets AI agents read scans and reports, scan the domains you allow, and
  propose names that DNS then checks
- agents can ask for likely names with `learn_patterns`, and hear from long scans while they run
- new source `crtname`, which needs no key
- long series of numbered names that answer like the wildcard no longer cost a query each
- `scripts/bench` compares Subzada with other tools: a lab with known answers, and real domains
  with an independent check of every name
- sources that usually answer fast are given up sooner when they are stuck
- CSV has the new columns `hosting` and `asn` at the end
- `--no-history=false` now overrides `history: false` in the configuration
- an IP address as the target is refused with an explanation, instead of a scan that finds nothing
- a warning when every source failed, and no estimate of the coverage after an interrupted scan
- names in coloured output of other tools are read correctly
- reports say "not checked" instead of 0 when a scan did not look for addresses or web services

`--all` and the profile `deep` now include `--network`, `--vhosts`,
`--learn`, `--scripts` and `--cloud`.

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
