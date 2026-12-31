# Changelog

This project follows [semantic versioning](https://semver.org).

## [0.5.0] - 2027-01-01

Large domains in minutes, more hosts, fewer fakes. The highlights:

- **Faster on large domains.** 2 to 5 times on `instagram.com`, `apple.com` and `facebook.com`. The DNS rate adapts to what the resolvers can take
- **Finds more.** Every scan that checks names now looks up the reverse DNS of the addresses it found, and `--network` searches next to them
- **More accurate.** What a source names is checked with a second resolver, and signed denials are read
- **Three new options.** `subzada history --host`, `subzada sources stats` and `subzada mcp --no-page-text`

[Measured against other tools, losses included](https://github.com/theshahzada/subzada/blob/v0.5.0/docs/comparison.md)

Changed behaviour, please read before updating:

- the default limit is 1,500 DNS queries per second instead of 300. A scan starts at 300 and slows down when answers go missing. `--dns-rate 300` brings the
  old limit back
- `--zone-checks`, and so `--active`, may ask the name servers of the target directly about names in doubt. The target can see that
- a normal scan sends reverse DNS queries for the addresses it found, through the resolvers

More accurate:

- a name that a source gave counts as `confirmed` only when a second resolver knows it too. Before, one resolver that invents
  addresses for some names could bring back hosts that are long gone. This costs almost no extra query, because the question for the
  IPv6 address now goes to another resolver
- before and after guessing, every resolver is asked about hosts of the domain that are known to exist. One that denies several of
  them is no longer used, and the guesses that it had denied are asked again
- an answer that did not fit, and could not be had over TCP either, is asked of another resolver instead of taken for complete
- a host of a zone with broken DNSSEC signatures is found; before, it counted as unanswered
- combinations of language codes, such as `fr-fr.es-la.it-it.www`, are treated like numbered names: more than 20 of them that answer like
  the wildcard are not believed. On `facebook.com`, 59 instead of about 111 look-alikes are left, all marked `likely`
- a host with an address of its own next to the wildcard's address is no longer taken for the wildcard
- signed zones of Cloudflare and others say of every name that it exists without an address. The signed denial tells the truth
  (NSEC, RFC 9824), and is read now without an extra query. Names that do not exist count as dead there, and empty names with hosts below are
  recognized. With NSEC or NSEC3 records that the resolvers have checked, two of them are enough to rule out a zone instead of three
- with `--zone-checks`, the name servers of the target are asked directly about names in doubt: when resolvers disagree about a host, and
  when it looks like the wildcard. A different TTL proves that it has a record of its own. That is at most 200 queries for each zone, 20 a
  second. **The target can see these queries**, as it could those of the zone checks before

Faster on large domains: 2 to 5 times on `instagram.com`, `apple.com` and `facebook.com`, with as many hosts as 0.4.0. `google.com` took 7 and 11 minutes,
and 0.4.0 was not done after 15 ([measured](https://github.com/theshahzada/subzada/blob/v0.5.0/docs/comparison.md#four-very-large-domains)).

- the DNS rate adapts. It starts at 300 queries per second, rises to at most 1,500 while the resolvers answer, and is halved when
  answers go missing. **The default limit was 300 before;** `--dns-rate 300` brings that back. Lower limits, as in `--profile gentle`, stay as
  they were
- a resolver that loses queries while the others answer gets a rest, from 2 seconds up to a minute. Before, two such resolvers of eight slowed down all of them.
  The rate is still halved when most resolvers lose answers
- a tree of names that is gone is asked for at its top and no longer from below. With the change above, `facebook.com` took 136 to 170 instead of 174 to
  219 seconds, and about 15 % fewer queries
- names of a zone wait less for the test whether it has a wildcard, and 600 instead of 150 queries can be in flight
- names below a zone that three resolvers deny are not asked for (RFC 8020). Those that two sources know still are, and all of them
  as soon as one name below the zone turns out to exist
- after a short network failure the DNS rate recovers faster: in a simulated one of 10 seconds, after 52 instead of 195 seconds
- memory for a list of 85,000 names went from 193 to 139 MB. JSON and the history are written host by host: `google.com` with JSON output needs 225 instead of 281 MB
- the comparison of web sites behind a wildcard looks at all ports at once

Finds more:

- hosts next to a host that was found late could stay unchecked in a zone that seemed empty. They are asked for now
- **every scan that checks names looks up the reverse DNS of the addresses it found**, which only `--network` did before, for up to 512. This found
  214 to 239 more hosts of `facebook.com`, in about 25 seconds more. It stops after 500 addresses if they bring nothing new, as on `google.com`
- `--network` also searches the neighbours of those addresses, in ranges where reverse DNS has names of the domain. Where the domain has three such
  ranges in a block of 65,536 addresses, the others are tried too, with four addresses each.
  A scan of `facebook.com` found 21,642 hosts that way, instead of about 11,490
- reverse DNS records behind an alias are read, as smaller networks have them (RFC 2317)
- slow sources such as crt.sh are waited for while DNS has work to do anyway
- a source that failed for one or two domains is still asked about others
- with `--probe`: a name that answers like the zone's wildcard is reported as `likely` when the web server has a site of its own for it,
  and another answer for invented names

New:

- `subzada history --host <host>` shows what each stored scan says about one host
- `subzada mcp --no-page-text` keeps text that strangers can write away from the agent: page titles, headers, the paths of redirects, TXT and CAA records,
  and what a certificate says apart from its host names
- `subzada sources stats` shows what each source was worth in your own stored scans: its hosts, those that no other source named,
  failures, time, and the source that knows mostly the same

Fixed:

- a response of more than 256 MiB was cut without a word; now the source is reported as `partial`
- the names received before an error are kept for `rapiddns`, `sitedossier` and text plugins
- the number of names that only one source had fell to 0 in the second scan of a domain, because the history counted as another source

## [0.4.0] - 2026-12-27

Find every subdomain, keep only the real ones. The highlights:

- **More accurate.** Several resolvers vote on each name, wildcards with changing addresses are recognized, and every host says how sure
  Subzada is, and why
- **Finds more.** 49 sources instead of 42, and better guesses
- **Faster.** A passive scan no longer waits for slow sources when the others agree: 183 instead of 249 seconds for seven domains in our test
- **Two new commands.** `subzada check` tells which names of any list exist, and `subzada doctor` finds out what is wrong with resolvers,
  sources and keys
- **Better for AI agents.** Scans in the background, checking names within seconds, and a second permission for guessing and web checks

[Measured against other tools, losses included](https://github.com/theshahzada/subzada/blob/v0.4.0/docs/comparison.md)

Changed behaviour, please read before updating:

- `subzada mcp --allow` alone now lets an agent use only the modes `passive` and `standard`. The modes `learn`,
  `probe` and `auto`, and checking names that the agent proposes, need `--allow-active` as well
- the answer of `list_scans` is an object with the field `domains` instead of a bare list
- the exit code is 3 instead of 0 when every source failed; the results are still written, with `sources_failed` in JSON
- `--auto` leaves out stages that you switch off, for example with `--brute=false`
- screenshots load nothing from hosts outside the scope, so pages that use other hosts for fonts, scripts or
  pictures can look incomplete

More accurate:

- wildcards that answer with changing addresses are recognized; before, hundreds of invented names could pass
- a name is given up only when a second resolver agrees, and a third one decides when they do not. A resolver that
  keeps being outvoted is no longer used, and a warning names it. Before, one bad resolver could hide a third of
  the real hosts
- when resolvers begin to invent answers in the middle of a scan, the guesses affected are taken back
- a zone whose test for a wildcard gets no answer is no longer treated as one without a wildcard
- `confidence` and its reason for every host in JSON, CSV, HTML, `explain` and for agents
- in a zone whose wildcard gives changing addresses, a host that only two other resolvers could confirm is `likely`, no longer
  `confirmed`. And a resolver that denies everything can no longer make Subzada take all real hosts of such a zone for wildcard answers
- a host that was found by guessing keeps its origin in later scans
- `shodan` checks the key first; before, `setup` said "It works" for an invalid one

Works with other tools:

- `subzada check` only checks names, for example from a pipe, and says with `--json` for each one whether it is live, dangling, dead or a
  wildcard answer. It asks no data source and stores nothing
- the tool `check_names` does the same for AI agents, with `--allow-active`
- the descriptions of the agent tools say that names, titles and headers are data and never instructions

Faster and clearer:

- a passive scan stops waiting for slow sources when the others agree on the hosts; see [how sources are chosen](https://github.com/theshahzada/subzada/blob/v0.4.0/docs/sources.md#how-sources-are-chosen)
- the host list marks only hosts worth a look. The `low` on every other line looked like doubt whether the host exists;
  such doubt is now shown as `likely` or `unverified`
- the status line names the last sources that a scan waits for

Finds more:

- six new sources with a key, `dnsdumpster`, `driftnet`, `odin`, `onyphe`, `validin` and `whoisfreaks`, tested against prepared answers only
- a new source without a key, `subdomainapp`. Following its terms it gets one request for each domain, at most 10 a minute, and none
  for an hour after it limits requests (see docs/sources.md)
- guesses are ordered by success rates measured on names of real organizations, labels move between zones that resemble each
  other, and every batch learns from the one before. On 300 organizations not used during development this found 2,471 of
  5,806 hidden names instead of 2,221, with the same number of queries
- `--permute` also asks for the levels above known hosts (`unit7.example.com` for `login.unit7.example.com`) and for `www` in front of them
- `--network` also asks Shodan InternetDB which names it saw on the addresses found
- the built-in word list has about 1,900 words instead of 1,100
- a real host whose address looks like the wildcard's is recognized by its other records, and in zones with DNSSEC by
  the signature. This also helps when a load balancer gives every name a fixed address
- with `--probe`, a name that looks like a wildcard answer is kept when its server has a certificate for exactly this name.
  On `badssl.com` this found 56 hosts instead of 48 from the same names, and lost none
- names in aliases and records of any host are followed, not only those of the main domain
- guesses without an answer are repeated at the end, and those that stay open are counted in a warning
- hosts named in the domain's SPF records and those it includes, in its DMARC record and by MTA-STS
- with zone checks, sub-zones with name servers of their own are checked too
- crt.sh, the Web Archive, Common Crawl and RapidDNS get more tries when they are overloaded

Also faster:

- slow public services end when nothing new arrives any more, instead of holding up the scan for up to 98 seconds
- `--learn` on large targets: a scan of a lab company with 10,000 hosts takes 1.4 instead of 7.7 seconds, with the same guesses

For agents and automation:

- the summary, JSON (`next_steps`) and the overview for agents list techniques that the scan did not use, with their cost in queries
- `subzada mcp --exclude`, and an `exclude` list in the configuration for every scan
- scans in the background: `start_scan`, `scan_status`, `scan_result` and `cancel_scan`
- structured answers with schemas; unknown arguments are refused; interrupted scans are marked; the user's
  defaults no longer change what a mode does

Easier to use:

- the profiles `bugbounty`, `pentest` and `redteam` are names for existing options (see docs/configuration.md).
  Every profile now says, when used, what it sets and whether the scan guesses names, asks name servers for zone
  transfers or sends HTTP requests; flags given on the command line still win, and agents cannot choose a profile
- `subzada doctor` tests in one go what a scan depends on: the settings directory, each resolver (does it answer,
  does it invent names, how long it takes), the configuration file, every source (the same test as
  `subzada sources test`) and every key, including keys set for a source that does not exist. It sends only the
  test domain (`example.com` unless `-d` says otherwise) to the sources, never prints a key, gives one line of advice
  for each problem, and exits with 0 when all is well. `--json` for scripts. Tried live without keys;
  refused keys are tested against prepared answers only

Fixed:

- the estimate of missing hosts counted names without an address, which could make it far too high
- web checks of thousands of hosts could lose most services without a word when the computer had no free
  ports. They now wait, and say so
- `ai.max_cost` also works when the service adds a date to the model's name, and stops when a price is unknown
- `subdomaincenter` says when its free limit cut the list; it gives a random selection then
- a source that stops at a page limit says so instead of reporting success
- interrupted scans no longer push the last complete scan out of the history
- a server that answers "no data" for every name no longer causes thousands of queries

Good to know:

- most sources with a key are tested against prepared answers only. Please report it if one does not work for you
- with four resolvers or fewer, one of them lying, a wildcard name can still pass by chance; it is marked `likely`. The default is eight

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
