# Research: other tools

Subzada started with a reading of the source code of five tools, as of
December 2026. SubdomainX was read after version 0.1.0, and Findomain, BBOT, alterx and dnsgen after 0.3.0. No code was
copied from any of them; [testing.md](testing.md#own-code) says how that is checked. Sizes count the lines of Go,
Python or Rust, and dependencies are direct and total entries in `go.mod`.

| Tool | Version read | Files / lines | Dependencies | License |
|---|---|---|---|---|
| [Subfinder](https://github.com/projectdiscovery/subfinder) | `2197094`, 2026-12 | 187 / 13,900 | 19 / 102 | MIT |
| [Amass](https://github.com/owasp-amass/amass) | `a284d25` | 224 / 31,900 | 35 / 92 | Apache-2.0 |
| [httpx](https://github.com/projectdiscovery/httpx) | `9b06ece` | 227 / 17,500 | 52 / 168 | MIT |
| [Assetfinder](https://github.com/tomnomnom/assetfinder) | `4e95d87`, 2020-04 | 16 / 695 | | MIT |
| [Sublist3r](https://github.com/aboul3la/Sublist3r) | `729d649`, 2020-07 | 11 / 1,677 | | GPL-2.0 |
| [SubdomainX](https://github.com/elementalsouls/SubdomainX) | `fdc46c0`, 2026-07 | about 3,000 lines | | README says MIT, no license file |
| [Findomain](https://github.com/Findomain/Findomain) | 11.0.0, `d4b0ad4`, 2026-11 | about 13,000 lines | 21 direct | GPL-3.0 |
| [BBOT](https://github.com/blacklanternsecurity/bbot) | 3.1.1 | more than 100 modules | | AGPL-3.0 |
| [alterx](https://github.com/projectdiscovery/alterx) | `685e823`, 2026-12 | about 7,200 lines | | MIT |
| [dnsgen](https://pypi.org/project/dnsgen/1.0.4/) | 1.0.4 | 254 lines | | MIT |

## Subfinder

*How it works.* One Go package per source, each with its own goroutine and
channel. Names are merged and deduplicated. DNS checks are optional (`-nW`).

*Strong:* many maintained sources; key rotation on 401, 403 and 429; limits per
provider shared by a whole batch; protection against sending keys along with
redirects; recursion into the busiest zones, off by default.

*Weak:* the same request code is repeated in every source. Wildcards are tested
only at the top of the domain, and a host is dropped if any one of its addresses
matches. Only A and AAAA records are used.

*In Subzada:* rotation, shared limits and busy zones as ideas; request handling
moved to one place; wildcards for every zone; DNS checks by default.

## Amass

*How it works.* An event-driven engine. Handlers are ordered by priority and
write to a graph database of assets, with a lifetime for cached results.

*Strong:* the broadest view: certificates, alterations, reverse DNS,
networks, companies, and relations between assets.

*Weak:* heavy to run and to understand for the question "which subdomains
exist?". Alterations run only with `-brute` and `-alts` together, and three of the
functions for them return wrong names: running
`deletions("abcd")` gave `bcd bdd bdd bdd`, because slices share memory. The help for
`-active` mentions zone transfers, but the version read contains no code for them. It
asks for SRV records and then drops the answers. Inside, it tells "does not exist"
from "could not be checked", but says so only in its log.

*In Subzada:* alterations, service records and an awareness of earlier results, in a
fixed order of stages and with plain files instead of a database.

## Assetfinder

*How it works.* A function per source, results printed as they arrive.

*Strong:* very small and easy to use.

*Weak:* errors are ignored, so an empty result can mean failure. Requests have no
time limit. By default it prints names of other domains as well. With `--subs-only`, the
test for "belongs to the domain" compares only the end of the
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

## SubdomainX

*How it works.* Python with asyncio. Fixed phases: 26 sources without and 9 with
a key, zone transfer, brute force, permutations, recursion, repeated mutation
rounds, then DNS, HTTP and takeover checks.

*Strong:* it keeps mutating until several rounds find nothing, learns words from
the target, accepts names from outside (as a library), tries the word without its
number, and can hand DNS work to massdns. Hits are checked again on trusted
resolvers.

*Weak, from reading the code:* scope is tested by the end of the text, so
`notexample.com` passes for `example.com`. Certificate checks are off for all
requests, including those that carry API keys. Source errors are mostly hidden.
Wildcards are tested per zone in a function that the scan does not use for
guesses. Mutations are cut off in alphabetical order and not by plausibility.
Names that do not resolve stay in the total. Some takeover texts, such as "404 Not
Found", also fit healthy sites. There is no history. Of the additional services it
asks without a key, three answered when tried once.

*In Subzada:* since that reading, rounds of guesses until nothing new turns up,
ordered by plausibility and within one limit; the bare word and the first numbers of
a series; `--known`; an unclaimed-service check that needs the alias and a
specific text; and the three services that answered. All of it was written anew.

## Findomain

*How it works.* A Rust program that asks its sources in parallel and can look the names up afterwards.

*Strong:* fast, a single program file, and made for monitoring: it keeps results in a database and
sends a message when something new appears.

*Weak:* it takes the addresses of 19 random names as the wildcard and drops every host with one of these addresses. A real
host on the same server is lost, and a wildcard with changing addresses can pass.

*In Subzada:* nothing was taken over. It is a measure for speed in [comparison.md](comparison.md).

## BBOT

*How it works.* A Python framework in which every discovery is an event that modules pick up and turn into new ones.

*Strong:* by far the widest: hosts, web pages, storage, code, e-mail addresses and more. It learns
words and number patterns from the names it finds.

*Weak, for this one question:* it needs much more time and memory. It stops brute force for a domain with a wildcard.

*In Subzada:* `--auto` also reacts to what was found, but in a fixed and short list of stages with a stated reason.

## alterx and dnsgen

*How they work.* Both turn a list of known names into a longer list of possible ones, alterx from patterns, dnsgen from a few
fixed rules. alterx can also learn patterns from the names it is given.

*Strong:* small, and easy to combine with any resolver.

*Weak:* they do not know what an answer was, unless a script feeds it back, and they do not order the guesses by chance.

*In Subzada:* learning patterns as an idea, with other rules, an order by measured success rates, and feedback after every
batch. See the [measurement](comparison.md#guessing-names-of-real-organizations).

## Chaos

A data set by the makers of Subfinder, and not a program that searches. It needs a key, so its data was not compared. Subzada can
use it as one of its sources when you have a key.

## Side by side

From the source code, for the versions above. "Part" means with limits described
in the sections above.

| | Subzada | Subfinder | Amass | SubdomainX | Assetfinder | Sublist3r | httpx |
|---|---|---|---|---|---|---|---|
| Passive sources | yes | yes | yes | yes | yes | yes | no |
| DNS check of results | yes | option | yes | yes | no | part | yes |
| Wildcards per zone | yes | no | not judged | part | no | part | no |
| Brute force with a word list | yes | no | options, but no code found | yes | no | yes | no |
| Permutation | yes | no | with `-brute -alts` | yes | no | no | no |
| Recursion | yes | option | option, but no code found | yes | no | no | no |
| Zone transfer | yes | no | option, but no code found | yes | no | no | no |
| HTTP probing | yes | no | part, with `-active` | yes | no | no | yes, the most detailed |
| Technology detection | 64 marks | no | no | part | no | no | far more |
| Takeover hints | yes | no | no | yes | no | no | no |
| Sources in a file, no code | YAML | no | no | no | no | no | |
| Comparison with earlier scans | yes | no | yes, `track` | no | no | no | no |
| Reports which sources failed | yes | with `-v`, `-stats` | logs | part | no | no | |

## What was missing in all five of the first reading

1. Telling the user which names do not exist and which could not be checked.
2. Replacing a failed source by others of the same kind.
3. A comparison with the last scan that such gaps do not disturb.
4. A stated reason for every priority.

Amass keeps earlier assets, and other tools can be combined with scripts, but
none of the five does all of this in one command. SubdomainX does not either.
