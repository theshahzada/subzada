# Benchmark harness

`scripts/bench` compares Subzada with other tools in a way that anyone can
repeat, and writes the results as JSON and Markdown. It has six modes.

```
go build -o bench ./scripts/bench
./bench lab  -subzada ./subzada -httpx httpx                 # ground truth, offline
./bench discover -bin old=./subzada-old -bin new=./subzada    # ground truth, two builds
go build -tags lab -o subzada-lab ./cmd/subzada
./bench techniques -subzada ./subzada-lab                      # what each technique finds
./bench names -list top-1m.csv -part test -bin subzada=./subzada   # guessing real names, offline
./bench verify -tools subzada,dnsx -bin subzada=./subzada -bin dnsx=dnsx   # which of these names exist?
./bench real -domains vulnweb.com,testfire.net -bin subzada=./subzada \
             -bin sublist3r=/path/to/sublist3r.py              # real domains
```

> `real` mode asks public data sources about the domains and then checks every
> reported name with DNS. Use only domains that you own or may test.

## `lab`: ground truth on this machine

The harness starts a DNS server and a web server on the loopback interface and
builds a zone in which every answer is known:

- live hosts, three in four with a web service, with status codes 200, 403,
  404 and 500 and titles that include an HTML entity and non-ASCII letters;
- names that do not exist;
- a zone with a wildcard, and names that only the wildcard answers;
- an alias to a host that is gone, as a recursive resolver reports it.

Subzada gets all names and must tell the real ones from the rest. Then Subzada
and httpx probe them, and both are scored on services found, missed and
invented, and on status codes and titles. Nothing leaves the machine. The other
tools are left out of this mode because they cannot check a given list of
names: they only ask data sources.

Options: `-hosts` (300), `-seed`, `-timeout`, `-out`. httpx runs with
`-t 50 -rl 100000`, so that its default rate limit does not decide the result;
Subzada runs with its defaults, which are 30 probe workers, and `--dns-rate 0
--probe-rate 0`.

### Results on 2026-12-24

Linux container, 4 cores; Subzada built from this branch, httpx 1.13.1. Three
runs with 5,000 live hosts, 3,773 web services and 6,751 names:

| Task | Tool | Result | Seconds | CPU seconds | Max memory |
|---|---|---|---|---|---|
| tell real names from the rest | Subzada | 5,000 of 5,000 right, 0 wrong (no wildcard name accepted), alias to a missing host found | 0.20 to 0.24 | 0.24 to 0.28 | 32 to 39 MB |
| probe web services, DNS included | Subzada | 3,773 found, 0 missed, 0 invented, every status code and title right | 1.14 to 1.27 | 2.72 to 3.00 | 176 to 191 MB |
| probe web services | httpx | 3,773 found, 0 missed, 0 invented, every status code and title right | 2.66 to 3.01 | 5.71 to 6.00 | 366 to 378 MB |

With 300 hosts both tools were also right on every service; Subzada took 0.1
seconds and 29 MB, httpx 1.0 seconds and 256 MB.

Windows 11, Intel i7-1270P, Subzada of the same day after merging, httpx 1.13.1, two runs of the
same size. Both tools found every service with every status code and title again:

| Task | Tool | Seconds | CPU seconds |
|---|---|---|---|
| tell real names from the rest | Subzada, 5,000 of 5,000 right | 0.57 and 1.45 | 1.1 and 1.2 |
| probe web services, DNS included | Subzada | 4.9 and 5.5 | 30 and 32 |
| probe web services | httpx | 6.8 and 7.1 | 45 and 48 |

What this shows: on a clean local zone both probe correctly, and Subzada does
it in less time and memory. What it does not show: behaviour on the internet,
with slow or hostile servers, TLS, redirects and rate limits, and httpx's far
broader fingerprinting. A loopback server answers in microseconds, so the
times measure the tools themselves, not the network.

## `discover`: finding hosts, with ground truth

An invented company with 2,000 hosts on four local DNS servers. Subzada is told part of the hosts, mixed with
names that do not exist, as public sources would give them. It has to throw out the wrong ones and, in
the tasks `active` and `active+learn`, find the hidden ones. Four sub-zones have
wildcards: one address, 64 addresses of one network, addresses of 250 networks, and an alias.

The servers behave in one of three ways: `clean`; `lossy`, where 2 % of the queries get no answer and 2 % an error; and `one liar`,
where one of the four says that nothing below the domain exists. Only names that the company has count as found,
so the lab gives precision and recall. Hosts that Subzada itself marks as `unverified` count
neither as found nor as wrong; version 0.3.0 has no such mark. `-seed` builds another company, and results count only when they hold for seeds
that were not used during the work on a change.

### Faults of single resolvers

`go test ./internal/engine -run 'Alone|LyingResolverHides' -v` uses four local resolvers, one of them faulty, and prints what a scan makes of it.
On 2026-12-28, the same tests with the code of 0.4.0 and with the code after it:

| The faulty resolver | 0.4.0 | After it |
|---|---|---|
| invents an address for old names; 200 such names, 10 runs | 83 of 2,000 reported as hosts | 0 of 2,000 |
| denies every host; 40 to guess, 20 known | 40.0 found on average, 40 at least | 40.0, 40 |
| denies every host; 40 to guess, 3 known | 37.6, 33 | 40.0, 40 |
| denies one host in four; 40 to guess, 20 known | 37.5, 34 | 40.0, 40 |
| denies one host in four; 40 to guess, 3 known | 38.8, 36 | 40.0, 40 |

10 runs of the old and 15 of the new code. The new code sent 7 to 28 % more queries in these small zones of 2,000 guesses, and 1.4 % more in the lab above, with the same time and memory.
The faults were built for these tests. How often public resolvers behave like this was not measured.

The other tools are not in this lab. Their discovery starts from public sources, which know nothing about an invented
domain, and only some of them take a list of names. A score for them here would say nothing.

The author of Subzada also wrote the lab. It shows whether a change helps and whether errors slip in, not how much
Subzada would find at a real company. Its names follow patterns that suit guessing.

## `techniques`: what each technique finds

A second, smaller lab: 97 hosts in 13 groups, and each group can be reached by one technique only, such as a transfer of a
sub-zone, an SPF record or a naming pattern. It has traps too, and in one configuration the only resolver begins to invent answers in the
middle of the scan. It was written separately from the changes in `discover`, without knowing them, and found a mistake in them:
5,980 invented hosts in that configuration, now 0.

It needs a build with `-tags lab`, because its name servers do not listen on the usual port. Without that tag, transfers are the one
thing it cannot measure. Every group was designed around something that Subzada can do, so 100 % here means that
each technique works, and not that Subzada finds everything.

## `names`: guessing real host names

The other labs use invented names, and whoever invents them knows the rules that will find them. This one uses
real names without contacting anybody: a public list of popular host names, such as the
[Cisco Umbrella list](https://s3-us-west-1.amazonaws.com/umbrella-static/index.html), which you download yourself. For each
organization Subzada is told about half of the names, and a DNS server on this machine answers for all of them. What counts is how many
of the others it guesses, and with how many queries.

Half of the organizations are the part `dev`, for work on the rules, and the other half `test`. Results count only
when they come from `test`. `-cases DIR` writes the names out, so that other tools can be tried on the same task.

The success rates in `internal/permute` come from `dev`
(`SUBZADA_NAMES=top-1m.csv go test -run TestCalibrate -v ./internal/permute`). The words of the
built-in list were written for Subzada, and `dev` only decided in which order they are tried. No part of the list is in Subzada:
it has no stated licence.

Its weakness: it has popular names only. Hosts for tests and internal use are rare in it, so it says little about guesses such as
`api-staging`, and a guess that counts as wrong may exist. It also has every level above a name, whether that is a host or not. Those
levels are left out of the test, so it cannot say how good guesses for them, or for `www` in front of a host, are.
Their rates in `internal/permute` were set by hand after checked scans of two domains.

## `verify`: which of these names exist?

Compares programs that check a given list: `subzada check`, dnsx with and without its wildcard filter, and puredns. Without `-list` the names
come from the invented organization of `discover`, with four kinds of wildcards and with resolvers that lose answers or lie. **That lab was built
together with Subzada's checks, so it favours them.** The fairer test is a list of real names, judged by a DNS client with code of its own:

```
./bench verify -list names.txt -domains example.com -tools subzada,dnsx -bin subzada=./subzada -bin dnsx=dnsx
```

`-servers` sets the number of resolvers in the lab. puredns asks resolvers on port 53 only, so its lab run needs `-port53`. Without
administrator rights that works on Linux in a network of its own:

```
unshare -rn sh -c 'ip link set lo up; ./bench verify -port53 -servers 8 -tools subzada,puredns -bin puredns=puredns -bin massdns=massdns'
```

puredns 2.1.1 hung in these tests when its rate limit was set to 0, so the lab leaves its own limits in place.

## `real`: real domains, checked independently

Each tool runs several times per domain (`-rounds`, 3 unless set) in its passive mode, with a time limit and
in a changing order, with an empty configuration unless `-own-config` is given:
`subzada -d D` (sources, then its own DNS check), the same with `--source-timeout 10s` as `subzada-fast` and with `--profile passive` (names are not checked) as `subzada-raw`, `subfinder -d D` and
`subfinder -d D -nW`, `findomain -t D -q` with and without `-r`, `assetfinder --subs-only D`, `amass enum -d D` followed by
`amass subs -names -d D` (Amass 5 keeps its results in a database),
`bbot -t D -p subdomain-enum -rf passive`, and `sublist3r -d D`. Every name a tool prints is collected, whatever the format.

All names are then checked with a separate DNS client against several
resolvers (`-resolvers`, by default 1.1.1.1, 8.8.8.8 and 9.9.9.9). A name
**exists** when two resolvers return an address that is not the wildcard answer
of its zone; it is **dead** when they return none, **wildcard** when the address
is the wildcard's, **alias** when the name has a CNAME record whose target has no address, and **unclear** otherwise. For each tool and domain the table
gives reported, existing, dead, wildcard, unclear, **unique** (existing hosts
that no other program found; another build or mode of the same program does not count as one), **coverage** (existing hosts as a share of all
existing hosts that any tool found), time, CPU time and peak memory. Peak memory
comes from the operating system and is missing on Windows.

A missing answer is not a proof: a name that only failed to answer counts as unclear and not as an error of the tool. Unclear names are asked
again at a slower pace, because resolvers stop answering somebody who asks too much. `-judge real.json -unclear` does only that, with a finished result.
`-sample 3000` is for domains with hundreds of thousands of names. All names from tools that check names themselves and all lists of up to 3,000
names are still checked, and of the names that only longer, unchecked lists contain, 3,000 random ones. Those stand for the rest, so the
numbers become estimates, and the result says so. `-judge real.json` runs no tool and checks the names of an earlier run again; with
`-later`, a run leaves that step to it, which helps when it takes hours.
`-bin subzada-LABEL=path` adds another build of Subzada, and `-pause` sets the wait between runs, for the sake of the free services.

Results are in [comparison.md](comparison.md).
