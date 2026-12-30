# Architecture

```
passive sources ─┬─> DNS checks ─> zone checks ─> recursion ─> brute force
previous scan ───┘                                                  │
   report <─ comparison <─ priorities <─ HTTP probing <─ permutation┘
```

Permutation works in rounds: what one round finds is material for the next. If
guessing reveals a zone that no source mentioned, recursion visits it afterwards.

Every name passes the same checks, whichever stage found it, and names found
late, for example in a certificate, go back to the DNS checks. Reverse DNS follows
permutation, and virtual hosts follow probing. It asks about addresses that are known; searching their neighbours is guessing, so that needs `--network`.

| Package | Task |
|---|---|
| `cmd/subzada` | start, signals |
| `internal/cli` | options, commands, progress display, setup, completion |
| `internal/config` | defaults, file, profiles, keys |
| `internal/engine` | the order of the stages, deduplication, scope |
| `internal/source` | sources, plugins, choice, fallback, limits, key rotation |
| `internal/resolve` | DNS client, wildcard detection, zone transfer, NSEC, SRV, networks, reverse DNS |
| `internal/probe` | HTTP probing, technology, certificates, screenshots, virtual hosts |
| `internal/permute`, `wordlist` | guesses |
| `internal/score`, `insight` | priorities with reasons, conclusions across hosts, hosting services |
| `internal/store` | history and comparison |
| `internal/output`, `notify` | formats and webhooks |
| `internal/names`, `model`, `rate` | host names, result types, rate limiter |
| `internal/insight` | conclusions from comparing hosts, hosting services, related domains |
| `internal/ai` | pattern miner, optional language models, classification, report |
| `internal/aieval` | measures what a model adds |
| `internal/testdns` | a DNS server for tests |

## Decisions

**A source is one function.** It builds requests and emits text. The shared
`Query` does limits, retries, `Retry-After`, key rotation, size limits and the
removal of keys from errors. Behaviour is therefore the same everywhere and a new
source is short.

**DNS uses a few shared sockets.** Opening a socket for each query is the common
way and limits the speed. Subzada sends many queries over two sockets for each
resolver and matches the answers by ID and question. For each query it compares
two random resolvers and takes the less busy one. The total rate starts low, rises
while answers arrive, and is halved when more than one in ten goes missing. If only some of the resolvers lose them, those get a rest and the others keep the rate. If a lower rate does not help, the
loss belongs to the target's servers, and the rate goes back up. After a cut it rises quickly to 80 % of the rate at which answers went missing, and then slowly. Above that rate it rises by 1 % a second at first, and faster after ten
seconds without losses, so that a short failure of the network does not slow down the rest of a scan.

**No question whose answer is known.** Below a name that does not exist, nothing exists (RFC 8020). Three different resolvers
must deny the parent first, and one name found below it brings all the skipped ones back. Of the names of one numbered series, such as
`host-0001`, or with different language codes in front, at most 100 are in flight, because a wildcard often answers them all.

**Resolvers are not trusted.** Each is tested at the start, and one that invents
answers is dropped. One that stops answering rests, first briefly, then longer. A
name counts only after a second resolver confirmed it. Around guessing, all are asked about
hosts of the domain that are known to exist: most guesses are wrong anyway, so a resolver that hides
real ones would not stand out otherwise.

**When in doubt, ask elsewhere.** A truncated answer or a server failure says nothing about a name, so another
resolver is asked. After a server failure the check of DNSSEC signatures is left out: a host exists even if its zone is signed wrongly.

**Wildcards belong to zones.** Every parent zone is tested when it first
matters, because `*.dev.example.com` can exist without `*.example.com`.

**A signed denial is worth more than an empty answer.** Servers that sign on the fly say of an invented name that it exists without an
address, and only the NSEC record tells the difference (RFC 9824). It is asked for whenever a name has no address, in the query for the IPv6
address that is sent anyway. Resolvers check the signatures; Subzada does not do it itself, so it wants the proof from two of them.

**The target's own servers are the last resort.** They show the original TTL of a record and know what is true now, but the target sees who
asks, and many limit it. So they are only asked with `--zone-checks`, about names in doubt, one query after the other. After a refusal
or silence a server rests for 1, then 4 seconds, and after the third time it is left alone. No answer proves nothing.

**An incomplete answer is not a "no".** A host that could be neither confirmed nor
ruled out is kept as `unconfirmed`, so the next scan does not call it new.

**Guesses carry a chance, measured on real names.** Every rule in `internal/permute` has the share of
its guesses that were right for some 2,700 real organizations, and the best guesses go first. The strongest sign is that
zones resemble each other: if `eu` and `us` have two labels in common, what one has the other often has too.
After every batch with a find, the list is made again. [benchmark.md](benchmark.md#names-guessing-real-host-names)
says how the numbers were measured.

**Scope is checked at every connection.** Redirects are followed only inside the
scope, and private addresses are skipped unless you ask for them.

**Decisions are rules.** `--auto`, priorities and conclusions follow fixed rules with
stated reasons, so a result can be checked and repeated.

**A virtual host is no host.** It is listed separately, because DNS does not confirm it.

**AI is an extension, never a dependency.** The engine only knows `Guesser`, a function
that proposes names. The pattern miner and a language model are two such functions in
`internal/ai`. Their names pass the same DNS and wildcard checks as every other guess, and
a failing model is only a warning.

**Few dependencies.** One DNS library, one YAML library and the extended Go
standard library.
