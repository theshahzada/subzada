# Research: five existing tools

Subzada started with a reading of the source code of five tools, as of
December 2026. No code was copied from any of them. Sizes count the lines of Go
or Python, and dependencies are direct and total entries in `go.mod`.

| Tool | Version read | Files / lines | Dependencies | License |
|---|---|---|---|---|
| [Subfinder](https://github.com/projectdiscovery/subfinder) | `2197094`, 2026-12 | 187 / 13,900 | 19 / 102 | MIT |
| [Amass](https://github.com/owasp-amass/amass) | `a284d25` | 224 / 31,900 | 35 / 92 | Apache-2.0 |
| [httpx](https://github.com/projectdiscovery/httpx) | `9b06ece` | 227 / 17,500 | 52 / 168 | MIT |
| [Assetfinder](https://github.com/tomnomnom/assetfinder) | `4e95d87`, 2020-04 | 16 / 695 | | MIT |
| [Sublist3r](https://github.com/aboul3la/Sublist3r) | `729d649`, 2020-07 | 11 / 1,677 | | GPL-2.0 |

## Subfinder

*How it works.* One Go package per source, each with its own goroutine and
channel. Names are merged and deduplicated. DNS checks are optional (`-nW`).

*Strong:* many maintained sources; key rotation on 401, 403 and 429; limits per
provider shared by a whole batch; protection against sending keys along with
redirects; recursion into the busiest zones.

*Weak:* the same request code is repeated in every source. Wildcards are tested
only at the top of the domain, and a host is dropped if any one of its addresses
matches. Only A and AAAA records are used.

*In Subzada:* rotation, shared limits and busy zones as ideas; request handling
moved to one place; wildcards for every zone; DNS checks by default.

## Amass

*How it works.* An event-driven engine. Handlers are ordered by priority and
write to a graph database of assets, with a lifetime for cached results.

*Strong:* the broadest discovery: zone transfers, NSEC, SRV, certificates,
alterations, and relations between assets.

*Weak:* heavy to run and to understand for the question "which subdomains
exist?". Two of its functions for alterations return wrong names: running
`deletions("abcd")` gave `bcd bdd bdd bdd`, because slices share memory.

*In Subzada:* the active techniques and an awareness of earlier results, in a
fixed order of stages and with plain files instead of a database.

## Assetfinder

*How it works.* A function per source, results printed as they arrive.

*Strong:* very small and easy to use.

*Weak:* errors are ignored, so an empty result can mean failure. Requests have no
time limit. The test for "belongs to the domain" compares only the end of the
text, so `notexample.com` passes for `example.com`. Several of its services are
gone.

*In Subzada:* the simple first command. Every source reports its result, and
names are compared by label.

## Sublist3r

*How it works.* It reads the result pages of search engines and a few services,
with a separate brute-force module and 129,000 words.

*Strong:* it made the combination of search engines and brute force popular.

*Weak:* reading result pages breaks whenever a page changes, often leads to
CAPTCHAs and conflicts with the terms of the search engines. Errors are hidden by
`except` without a type.

*In Subzada:* the search category uses official APIs only.

## httpx

*How it works.* It probes a list of hosts and collects a wide set of facts.

*Strong:* the richest description of a web service: technology, icon hash,
certificates, titles, screenshots, and names found in certificates and policies.

*Weak:* it does not discover names by itself. Its central file has almost 4,000
lines, with one function of about 1,000.

*In Subzada:* the most useful facts, collected in a small package, and names
found in certificates and headers go back into the search.

## What was missing in all five

1. Telling "does not exist" apart from "could not be checked".
2. Replacing a failed source by others of the same kind.
3. A comparison with the last scan that such gaps do not disturb.
4. A stated reason for every priority.

Amass keeps earlier assets, and other tools can be combined with scripts, but
none of the five does all of this in one command.
