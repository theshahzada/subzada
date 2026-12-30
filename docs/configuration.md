# Configuration

Subzada works without a configuration file. `subzada config init` writes a
commented one, `subzada config path` shows where it is, and `subzada config
show` prints which file, profiles and keys were found, without the keys themselves.

| System | Directory |
|---|---|
| Linux | `~/.config/subzada` |
| macOS | `~/Library/Application Support/subzada` |
| Windows | `%AppData%\subzada` |

`SUBZADA_HOME` selects another one. It holds `config.yaml`, `plugins/`,
`history/` and `health.json`.

Settings apply in this order, later ones win: built-in defaults, `defaults:` in
the file, the profile, command-line flags. A misspelled setting is an error.

See [examples/config.yaml](../examples/config.yaml) for a complete file.

## Settings

These names are valid under `defaults:` and in profiles.

| Setting | Default | Meaning |
|---|---|---|
| `resolve` | `true` | check names with DNS; `false` is passive mode |
| `brute`, `permute`, `zone_checks`, `recursive`, `probe`, `records` | `false` | the stages of the same name |
| `auto` | `false` | choose the stages while scanning |
| `network`, `vhosts`, `scripts`, `cloud` | `false` | the stages of the same name; all but `network` need `probe` or `auto` |
| `sources`, `exclude_sources` | all | lists of source names |
| `all_sources` | `false` | also use reserve and paused sources |
| `source_timeout` | per source | time limit for one source |
| `source_retries` | `2` | further attempts after a temporary failure |
| `resolvers` | 8 public ones | list of addresses |
| `check_resolvers` | `true` | test the resolvers first |
| `dns_rate`, `dns_workers` | `1500`, `600` | limit of queries per second, and queries in flight. A scan starts at 300 per second, or at the limit if that is lower |
| `dns_timeout`, `dns_retries` | `2s`, `3` | limit for one attempt, further attempts |
| `wildcard` | `smart` | `smart`, `strict` or `off` |
| `wordlist` | built in | file with one label per line |
| `depth`, `recursive_zones` | `2`, `5` | rounds, and sub-zones in each |
| `permutations` | `5000` | limit for generated names |
| `learn` | `false` | also guess from the learned naming patterns (`--learn`) |
| `learn_guesses` | `2000` | limit for those guesses |
| `ai_guesses` | `0` | guesses from a language model; `--ai` sets 200 (see [ai.md](ai.md)) |
| `ports` | `[443, 80]` | ports to probe |
| `probe_rate`, `probe_workers` | `40`, `30` | requests per second, hosts at once |
| `probe_timeout`, `redirects` | `10s`, `5` | limits for one request |
| `probe_private` | `false` | also contact private addresses: probing, screenshots and zone transfers |
| `favicon` | `true` | fetch the icon and hash it |
| `headers`, `user_agent` | none | sent when probing; the User-Agent also to sources |
| `screenshots`, `browser` | off, found | directory, and the browser to use |
| `proxy` | none | for sources and probing; DNS does not use it |
| `parallel_domains`, `max_time` | `2`, none | domains at once, limit for each |
| `history`, `history_keep` | `true`, `30` | store scans, and how many per domain |

## Hosts that no scan may touch

```yaml
exclude: [payments.example.com, "*.partner.example.com"]
```

This list stands at the top level of the file and applies to every scan, together with `--exclude` and `--exclude-file`, and
also to scans that an AI agent starts. No option takes a host off the list again.

## Profiles

| Profile | Changes |
|---|---|
| `standard` | none |
| `passive` | `resolve: false` |
| `gentle` | 30 DNS queries/s, 3 HTTP requests/s, one domain at a time |
| `deep` | every stage and source, learned patterns, depth 3, 20,000 permutations, ports 443, 80, 8443, 8080 |
| `bugbounty` | permutations and learned patterns, web checks, 50 DNS queries/s, 5 HTTP requests/s, one domain at a time |
| `pentest` | brute force, permutations, learned patterns, recursion, zone checks, web checks, virtual hosts, routing data |
| `redteam` | every passive source, checked through public resolvers at 20 queries/s; Subzada itself sends nothing to the target, only the resolvers ask its name servers |

A profile only switches existing options on or off and sets limits and rates. When a scan uses one, it says what
the profile sets and whether the scan guesses names, asks name servers for zone transfers or sends HTTP requests.
Of your own profiles it shows only the names of settings that can hold secrets, such as `proxy` and `headers`.
Flags on the command line win over the profile. No profile changes what may be scanned, and AI agents cannot
choose one: `subzada mcp` offers only its own modes.

Your own profiles go under `profiles:` and may replace a built-in one.

## API keys

Use `subzada setup`, edit `keys:` in the file, or set
`SUBZADA_KEY_<SOURCE>`, such as `SUBZADA_KEY_SHODAN`. The variable wins and may
hold several keys separated by commas. With several keys, Subzada moves on when
one is rejected or out of quota.

[.env.example](../.env.example) lists the variables; Subzada does not read `.env` files itself.

Keys never appear in results, reports or error messages. The file is created so
that only you can read it, and Subzada warns when others can.

## Webhooks

`--notify` sends the changes of a scan to the addresses under `webhooks:` or in
`SUBZADA_WEBHOOK`. Discord and Slack get a short message with up to 25 changes.
Any other address gets JSON with `domain`, `text`, `scan`, `baseline` and
`changes`. Nothing is sent when nothing changed. The address of a webhook works
like a password, so it cannot be given on the command line, where other users of
the computer could see it.

## Request limits

`rates:` changes the limit of a single source, for example `hackertarget: 2/m`.
Only lower the limits unless your plan allows more.
