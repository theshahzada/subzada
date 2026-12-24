# Command line

```
Subzada: every domain has its heirs.

Finds the subdomains of a domain, checks them and describes what runs there.

USAGE
  subzada -d example.com [options]        or simply: subzada example.com
  subzada -l domains.txt [options]        or: cat domains.txt | subzada [options]
  subzada setup | sources | history | diff | explain | export | config | completion | version

EXAMPLES
  subzada -d example.com                      passive sources, checked with DNS
  subzada -d example.com --passive            passive sources only, nothing sent to the target
  subzada -d example.com --active             adds brute force, permutation and zone checks
  subzada -d example.com --probe              adds HTTP probing
  subzada -d example.com --all -o report.html everything, with a report for the browser
  subzada -d example.com --new-only           only what the last scan did not have
  subzada -d example.com --watch 12h --notify keep looking, and send what changes to a webhook

TARGETS
  -d, --domain <name,...>     domain to scan; may be repeated
  -l, --list <file>           file with one domain per line
      --exclude <rule,...>    out of scope: a host, or *.name for all below name
      --exclude-file <file>   file with one such rule per line
      --known <file>          names you already have, in any text format; they are
                              checked like the others and used for guessing

MODES
      --passive               do not contact the target or its name servers at all
      --active                --brute --permute --zone-checks
      --recursive             also search the sub-zones that were found
      --probe                 probe hosts over HTTP and HTTPS
      --all                   --active --recursive --probe --all-sources
      --brute                 try the labels of a wordlist
      --permute               try variations of the names that were found
      --zone-checks           try zone transfer, NSEC walking and SRV records
      --records               collect NS, MX, TXT, SOA and CAA records of every host
      --screenshots <dir>     save screenshots (needs Chrome, Chromium or Edge)
      --profile <name>        passive, standard, gentle, deep or your own

SOURCES
  -s, --sources <name,...>          use only these sources
      --exclude-sources <name,...>  leave these out
      --all-sources                 also use reserve and paused sources
      --source-timeout <time>       time limit for each source, such as 30s

DNS
  -r, --resolvers <ip,...>    resolvers to use (default: 8 public ones)
      --resolver-file <file>  file with one resolver per line
      --no-resolver-check     do not test the resolvers first
      --dns-rate <n>          queries per second, 0 for no limit (default 300)
      --dns-workers <n>       queries in flight (default 150)
      --dns-timeout <time>    time limit for one attempt (default 2s)
      --dns-retries <n>       further attempts on other resolvers (default 3)
      --wildcard <mode>       smart, strict or off (default smart)

GUESSING
  -w, --wordlist <file>       labels for brute force (default: about 1100 built in)
      --depth <n>             rounds of recursion (default 2)
      --recursive-zones <n>   sub-zones searched in each round (default 5)
      --permutations <n>      limit for generated names (default 5000)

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
  subzada setup                         add API keys step by step
  subzada sources                       list the sources and their state
  subzada sources test [-d <domain>] [-s <name,...>]
                                        ask each source once and show what works
  subzada history [-d <domain>]         list stored scans
  subzada diff -d <domain> [--from <id>] [--to <id>] [--json]
  subzada explain <host>                show why a host is in the results
  subzada export -d <domain> [--scan <id>] [-f <format>] [-o <file>]
                                        write a stored scan without scanning again
  subzada config init | path | show
  subzada completion bash | zsh | fish | powershell

Scan only domains that you own or are authorized to test.
Documentation: https://github.com/theshahzada/subzada
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | finished |
| 1 | an error, or `sources test` found a source with problems |
| 2 | wrong options |
| 130 | interrupted; what was found until then is still written |

## Tab completion

| Shell | Command |
|---|---|
| bash | add `eval "$(subzada completion bash)"` to `~/.bashrc` |
| zsh | add `eval "$(subzada completion zsh)"` to `~/.zshrc`, after `compinit` |
| fish | `subzada completion fish > ~/.config/fish/completions/subzada.fish` |
| PowerShell | add `subzada completion powershell \| Out-String \| Invoke-Expression` to `$PROFILE` |

## Wildcard modes

Some zones answer for every name. Subzada asks each zone for random names first
and compares.

- `smart` drops a name that looks like the wildcard answer unless a certificate
  was issued for exactly that name, at least three independent sources know it,
  or an earlier scan accepted it.
  Series of more than 20 numbered names, such as `host1` to `host9999`, are not
  believed even then, because certificates with thousands of invented names
  exist.
- `strict` drops every such name.
- `off` keeps them all.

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
