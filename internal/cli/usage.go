package cli

const usage = `Subzada: every domain has its heirs.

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
`
