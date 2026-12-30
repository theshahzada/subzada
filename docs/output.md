# Output formats

The extension of `-o` selects the format, or use `-f`. `--all-formats` writes
every file format next to each other.

| Format | Content |
|---|---|
| `txt` | one host per line |
| `urls` | one web service per line, needs `--probe` |
| `json` | everything, one document |
| `jsonl` | one host per line, for `jq` and databases |
| `csv` | one host per row, with the most telling web service |
| `md` | tables for a ticket or wiki |
| `html` | a single file with search, filters and sorting, no network access |

## JSON

```
{"schema": 1, "scans": [ {scan}, ... ]}
```

`schema` changes only when a field is renamed or removed. A scan has:

| Field | Meaning |
|---|---|
| `domain`, `started`, `tool`, `modes` | what ran, and when |
| `partial` | `true` when the scan was interrupted |
| `sources_failed` | `true` when every source failed, so most hosts are probably missing |
| `stats` | counters. `dead_by_zone`: names not asked for, because their parent does not exist. `dns_slowdowns`: how often the query rate was lowered |
| `coverage` | hosts named by sources (`observed`), how many there are at least (`estimated`), and the counts behind it |
| `next_steps` | techniques that the scan did not use: `flags` to add, `reason`, `candidates` and `estimated_queries` |
| `hosts` | the hosts |
| `unconfirmed` | hosts of earlier scans that could be neither confirmed nor ruled out |
| `sources` | for each source: `status`, `reason`, `names`, `unique`, `live`, `requests`, `duration_ms` |
| `baseline`, `changes` | the scan compared with, and the differences |
| `insights` | conclusions from comparing hosts: `kind`, `text`, `hosts` |
| `vhosts` | sites delivered without DNS: `host`, `url`, `ip`, `status_code`, `title` |
| `storage` | cloud storage in use: `provider`, `name`, `url`, `access` (after `--cloud`), `hosts` |
| `related` | other domains on the same certificates: `domain`, `hosts` |
| `strategy` | decisions of `--auto`, with reasons |
| `wildcard_zones`, `warnings` | zones that answer for every name, and problems |

A host has `host`, `status`, `sources`, `a`, `aaaa`, `cname`, `records`,
`wildcard_match`, `confidence`, `confidence_reason`, `first_sources`, `http`, `networks` (`asn`, `name`, `prefix`, `country`), `hosting`, `score`, `priority`, `reasons`, `new` and `first_seen`.

| `status` | Meaning |
|---|---|
| `live` | has an address |
| `dangling` | an alias whose target does not exist; may allow a takeover |
| `noaddress` | exists without an address |
| `unchecked` | passive mode, DNS was not asked |

| `confidence` | Meaning |
|---|---|
| `confirmed` | DNS says that the host exists, and the answer is not the wildcard's |
| `likely` | the answer looks like the wildcard's but certificates or several sources name the host, or the web server has a site of its own for it, resolvers disagreed and most say that it exists, or too few resolvers answered to rule out a wildcard with changing addresses |
| `unverified` | not checked with DNS (passive mode), or nobody could find out whether the zone has a wildcard |

The rules are fixed, and `confidence_reason` says which one applied. `first_sources` appears when only the
history names a host now, and says who found it in the first place. CSV has `confidence` and
`confidence_reason` in the last two columns. The plain list does not show them.

A source with the status `partial` and the reason "stopped at the page limit" has more names than
Subzada asks for in one scan.

Each entry of `http` has `url`, `final_url`, `status_code`, `title`, `server`,
`content_type`, `content_length`, `body_sha256`, `favicon_hash`, `tech`, `cdn`,
`unclaimed`, `ip`, `protocol`, `redirects`, `location`, `response_ms`, `headers`, `tls` and
`screenshot`. Empty fields are left out.

`unclaimed` names a hosting service when the host is an alias to it and the
service itself answers that nobody uses the address. Somebody else may be able to
register it. This is a hint to check and no proof: some services ask for proof of
ownership first. Known services: GitHub Pages, Amazon S3, Heroku, Surge, Pantheon,
Bitbucket, Ghost and Canny.

## Priorities

Points come from the name, the technology, the response and the DNS status.
50 or more is `high`, 25 or more is `medium`. `reasons` lists what counted. This
is an order for looking at hosts, not a finding about their security.
