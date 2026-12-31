# Command line

```
Subzada: every domain has its heirs.

Finds the subdomains of a domain, checks them and describes what runs there.

USAGE
  subzada -d example.com [options]        or simply: subzada example.com
  subzada -l domains.txt [options]        or: cat domains.txt | subzada [options]
  subzada check | setup | doctor | sources | history | diff | explain | report | ai | mcp | export
  subzada config | completion | version

EXAMPLES
  subzada -d example.com                      passive sources, checked with DNS
  subzada -d example.com --passive            passive sources only, nothing sent to the target
  subzada -d example.com --active             adds brute force, permutation and zone checks
  subzada -d example.com --probe              adds HTTP probing
  subzada -d example.com --all -o report.html everything, with a report for the browser
  subzada -d example.com --auto               let the results decide what else is worth doing
  subzada -d example.com --new-only           only what the last scan did not have
  subzada -d example.com --watch 12h --notify keep looking, and send what changes to a webhook
  subfinder -d example.com | subzada check    only check the names of another tool with DNS

TARGETS
  -d, --domain <name,...>     domain to scan; may be repeated
  -l, --list <file>           file with one domain per line
      --exclude <rule,...>    out of scope: a host, or *.name for all below name
      --exclude-file <file>   file with one such rule per line
      --known <file>          names you already have, in any text format (- reads them
                              from a pipe); they are checked and used for guessing

MODES
      --passive               do not contact the target or its name servers at all
      --active                --brute --permute --zone-checks
      --recursive             also search the sub-zones that were found
      --probe                 probe hosts over HTTP and HTTPS
      --all                   --active --recursive --probe --network --vhosts --learn
                              --scripts --cloud --all-sources
      --auto                  choose the stages from what is found, and say why
      --brute                 try the labels of a wordlist
      --permute               try variations of the names that were found
      --zone-checks           try zone transfer, NSEC walking and SRV records, and ask the
                              name servers of the target directly about names in doubt
      --records               collect NS, MX, TXT, SOA and CAA records of every host
      --network               find who runs each address, names in the reverse DNS of its
                              neighbours, and names that Shodan InternetDB saw on it
      --vhosts                ask web servers for names that DNS does not know
      --scripts               read the JavaScript files of the target for more hosts
      --cloud                 ask whether cloud storage that the target uses is open or gone
      --screenshots <dir>     save screenshots (needs Chrome, Chromium or Edge)
      --profile <name>        passive, standard, gentle, deep, bugbounty, pentest, redteam
                              or your own; says what it sets, and the flags you give win

SOURCES
  -s, --sources <name,...>          use only these sources
      --exclude-sources <name,...>  leave these out
      --all-sources                 also use reserve and paused sources
      --source-timeout <time>       time limit for each source, such as 30s

DNS
  -r, --resolvers <ip,...>    resolvers to use (default: 8 public ones)
      --resolver-file <file>  file with one resolver per line
      --no-resolver-check     do not test the resolvers first
      --dns-rate <n>          limit of queries per second, 0 for none; starts
                              at 300 and adapts (default 1500)
      --dns-workers <n>       queries in flight (default 600)
      --dns-timeout <time>    time limit for one attempt (default 2s)
      --dns-retries <n>       further attempts on other resolvers (default 3)
      --wildcard <mode>       smart, strict or off (default smart)

GUESSING
  -w, --wordlist <file>       labels for brute force (default: about 1900 built in)
      --depth <n>             rounds of recursion (default 2)
      --recursive-zones <n>   sub-zones searched in each round (default 5)
      --permutations <n>      limit for generated names (default 5000)
      --learn                 also guess from the naming patterns that were learned;
                              turns on --permute unless --brute is given
      --learn-guesses <n>     limit for those guesses (default 2000)

AI (optional; see docs/ai.md)
      --ai                    also ask the configured model for guesses (200)
      --ai-guesses <n>        limit for the model's guesses
      --ai-provider <name>    ollama, openai or anthropic, instead of the configuration
      --ai-model <name>       model, instead of the configuration

HTTP PROBING
      --ports <n,...>         ports to probe (default 443,80)
      --probe-rate <n>        requests per second, 0 for no limit (default 40)
      --probe-workers <n>     hosts probed at once (default 30)
      --probe-timeout <time>  time limit for one request (default 10s)
      --probe-private         also probe private addresses such as 10.0.0.1
      --no-favicon            do not fetch icons
  -H, --header <"Name: value">  extra header; may be repeated
      --user-agent <text>     User-Agent for sources and probing
      --proxy <url>           proxy for sources and probing

OUTPUT
  -o, --output <file>         write a file; the extension selects the format
  -f, --format <name>         txt, json, jsonl, csv, md, html or urls
      --json                  same as --format json
      --all-formats           write <base>.txt, .json, .jsonl, .csv, .md and .html
      --new-only              only hosts that the last scan did not have
      --watch <time>          scan again after this time and print what is new
      --notify                send changes to the webhook in the configuration
      --silent                print results only
  -v, --verbose               show every host as it is found
      --no-color              no colours

GENERAL
      --config <file>         configuration file
      --parallel-domains <n>  domains scanned at once (default 2)
      --max-time <time>       time limit for each domain, such as 10m
      --no-history            neither read nor store earlier scans

OTHER COMMANDS
  subzada check [-d <domain,...>] [-l <file>] [--json] [-o <file>] [name ...]
                                        only check names, such as another tool's from a pipe;
                                        --json says for every name what it is, dead ones too
  subzada setup                         add API keys step by step
  subzada doctor [-d <domain>] [-r <ip,...>] [--json]
                                        test the resolvers, every source and every key at once
  subzada sources                       list the sources and their state
  subzada sources test [-d <domain>] [-s <name,...>]
                                        ask each source once and show what works
  subzada sources stats [-d <domain>] [-s <name,...>] [--json]
                                        what each source was worth in your own scans
  subzada history [-d <domain>]         list stored scans
  subzada history --host <host> [--json]
                                        what each stored scan says about one host
  subzada diff -d <domain> [--from <id>] [--to <id>] [--json]
  subzada explain <host>                show why a host is in the results
  subzada mcp [--allow <domain,...>] [--exclude <host,...>] [--allow-active]
              [--no-page-text]
                                        serve results to AI agents; scan allowed domains,
                                        with guessing and web checks if --allow-active;
                                        --no-page-text leaves out text that strangers
                                        can write, such as page titles
  subzada report -d <domain> [--ai] [-o <file>]
                                        attack surface report of the last scan,
                                        with an assessment by the model if --ai
  subzada ai test                       check that the configured model answers
  subzada ai eval [--ai-provider <name>] [--ai-model <name,...>] [-d <domain>]
                  [--only guess | classify | assess] [--max-cost <usd>] [-o <file>]
                                        measure and compare what models add;
                                        -d also uses the last scan of a domain
  subzada export -d <domain> [--scan <id>] [-f <format>] [-o <file>]
                                        write a stored scan without scanning again
  subzada config init | path | show
  subzada completion bash | zsh | fish | powershell

Scan only domains that you own or are authorized to test.
Documentation: https://github.com/theshahzada/subzada
```

## Only check names: `subzada check`

You have a list already, from another tool, an old report or a colleague, and want to know what is real:

```
subfinder -d example.com -silent | subzada check > real.txt
subzada check -l names.txt --json > verdicts.jsonl
subzada check www.example.com old.example.com
```

It uses the same DNS checks as a scan: a second resolver has to agree before a name counts as dead, and wildcards are tested in every zone.
It asks no data source, looks for no other name and stores nothing. The names may belong to many domains; `-d example.com` leaves out all others,
and `--exclude` and the list of exclusions in your configuration apply.

The output has the names that exist. With `--json`, there is one line for **every** name, with a reason:

| `status` | Meaning |
|---|---|
| `live` | has an address of its own |
| `dangling` | an alias whose target does not exist: worth a look, it may be possible to take it over |
| `noaddress` | exists, but has no address |
| `wildcard` | the zone gives this answer for every name, so it proves nothing. In a scan, several sources can outweigh that; here is only a list |
| `dead` | does not exist |
| `failed` | no usable answer, also not in a second try: nobody knows |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | finished |
| 1 | an error, or `sources test` or `doctor` found a problem |
| 2 | wrong options |
| 3 | the scan is finished and written, but every source had failed, so most hosts are probably missing |
| 130 | interrupted; what was found until then is still written |

## Tab completion

| Shell | Command |
|---|---|
| bash | add `eval "$(subzada completion bash)"` to `~/.bashrc` |
| zsh | add `eval "$(subzada completion zsh)"` to `~/.zshrc`, after `compinit` |
| fish | `subzada completion fish > ~/.config/fish/completions/subzada.fish` |
| PowerShell | add `subzada completion powershell \| Out-String \| Invoke-Expression` to `$PROFILE` |

## Let Subzada decide: `--auto`

`--auto` looks at what the passive sources found and picks the stages that fit.
It prints every decision with its reason, and the reports list them.

| Stage | Runs when |
|---|---|
| zone checks, probing, scripts, networks | always |
| brute force | the domain does not answer for every name. A wordlist of more than 2,000 words is continued only if the first 2,000 found something |
| permutation | at least five hosts are known, or names with digits or dashes |
| recursion | there are sub-zones |
| virtual hosts | sources know names that DNS does not |
| access to cloud storage | the target uses some |

These are fixed rules, so the same findings lead to the same decisions.
`--auto` contacts the target like `--active --probe`.

## Networks and hosting

`--network` asks [Team Cymru's IP to ASN service](https://www.team-cymru.com/ip-asn-mapping)
over DNS who announces each public address.
It also asks [Shodan InternetDB](https://internetdb.shodan.io/) which host names it saw on up to 250 of the addresses.
That service needs no key and is free for use that is not commercial; Shodan allows it at a company, but not inside a
product that is sold.
Your resolvers, Team Cymru and Shodan therefore see the addresses. Private ones are never asked about.

**Reverse DNS** gives the name that the owner of an address has noted for it. Every scan that checks names looks up the addresses of the hosts it
found, up to 20,000. If the first 500 bring no name that is new, it leaves out the rest: a hosting service has none of the domain, and
sometimes the sources knew them all.
With `--network`, it also searches the neighbours: all 256 addresses of each range in which such a name was found, in up to 256 ranges, and with no more
queries than the rate allows in two minutes. If a block of 65,536 addresses has three such ranges or more, it tries the other ranges of the block with four addresses each, because their servers
are often numbered alike. Names inside the scope are checked like all others, and others are dropped.

`hosting` names the cloud or hosting service. It comes from the alias, or else
from the network, and is empty when neither is known.

## Virtual hosts

`--vhosts` asks web servers of the target directly for names that sources mention but DNS
does not know. With `--brute` or `--auto` it also tries the first 50 words of the wordlist.
A name is reported when its page differs from the page for invented names and from the
usual page of the server, twice in a row. Limits: 10 servers and 100 names. Servers of
content networks, and hosts that are aliases to other domains, are left out,
because they belong to somebody else. Such sites are listed separately as
`vhosts` and not as hosts.

## Pages, scripts and cloud storage

Probing also collects host names of the target from the pages it reads. `--scripts` does the
same with JavaScript files: up to 10 for each host and 5 MB for each file, and only from
hosts inside the scope. DNS checks every name found, and `explain` shows `javascript` as its
source.

Pages, scripts and aliases also show which cloud storage the target uses: Amazon S3, Google
Cloud Storage, Azure Blob Storage and DigitalOcean Spaces. `--cloud` asks the provider about
each, with one or two requests:

| `access` | Meaning |
|---|---|
| `listable` | anyone can list the files |
| `private` | it exists, and the list is refused; single files may still be public |
| `missing` | it does not exist; somebody else may be able to create it |
| `unknown` | no clear answer. Azure does not tell private and missing containers apart |

Subzada asks for at most one entry of the list and opens no file. It does not guess the names of
buckets, because a guessed one usually belongs to somebody else. Even a bucket in use can
belong to a supplier, so check the owner before you test or report it.

## Related domains

Certificates often name other domains of the same owner. `related` lists them with the hosts
that showed the certificate. Certificates of content networks, and those with more than 30
other domains, do not count. Subzada sends nothing to these domains: check that
they are in your scope and scan them on their own.

## Worth a look

The summary and the reports compare hosts with each other and point out:

- aliases that somebody else may be able to claim
- cloud storage that is open to everyone or does not exist
- sites that a server delivers without DNS
- test systems that show the page of the production system
- expired certificates, and those that end within 14 days
- internal addresses in public DNS
- hosts outside the network that at least 80% of the others share
- new hosts with a web service
- the same application on three or more hosts

They are hints from fixed rules, without any language model, and need a check.

## Wildcard modes

Some zones answer for every name. Subzada asks each zone for random names first
and compares.

- `smart` drops a name that looks like the wildcard answer unless a certificate
  was issued for exactly that name, at least three independent sources know it,
  or an earlier scan accepted it.
  Series of more than 20 names that differ only in numbers or in the language codes in front, such as `host1` to `host9999`
  or `de-de.fr-fr.www` to `en-gb.es-es.www`, are not believed even then, because certificates with thousands of invented names
  exist.
- `strict` drops every such name.
- `off` keeps them all.

A name also counts as real when it has a type of record that invented names of the zone lack, or lacks one that they
have, because a name with an entry of its own takes nothing from the wildcard. In zones with DNSSEC the signature shows
which entry answered. With `--probe`, `smart` also asks up to 200 of the remaining names' web servers for their certificate and keeps those
with a certificate for exactly this name. A certificate for `*.example.com` proves nothing, and neither does a missing one.

## Scope

`--exclude dev.example.com` leaves out one host, `--exclude '*.dev.example.com'`
everything below it. Excluded names are neither resolved nor probed. Private
addresses such as 10.0.0.1 are not probed unless you add `--probe-private`,
because on your network they belong to a different machine.

## The coverage estimate

When at least three sources named at least five existing hosts, the summary says
whether more are likely. The number comes from the Chao2 estimator, which
ecologists use to estimate how many species live in an area from repeated
samples: many hosts that only a single source knows mean that others are
probably unknown to all of them.

Read it as a lower bound for *public* hosts. Sources that copy from each other
overlap more than independent ones, which makes the estimate too low, and a host
that never appeared in public data cannot be estimated at all.

## Why is this host in the results?

`subzada explain www.example.com` answers from the stored scans: which sources
named the host, what DNS answered, its web services, when it was first seen, what
changed, and how its priority came about.
