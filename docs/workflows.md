# Workflows

Ways to use Subzada for common jobs. Scan only what you own or are authorized to test, and
read the rules of a programme first: some forbid guessing or limit the request rate.

## Penetration test

```
subzada -d example.com --passive -o first.html     # before the test window: contacts nothing of the target
subzada -d example.com --auto -o report.html       # in the window
subzada explain staging.example.com                # the evidence for one host
subzada export -d example.com -f urls              # web addresses for the next tool
```

Start with "Worth a look" in the report, then the hosts with high priority. Leave out what the
contract excludes with `--exclude`, for example `--exclude "*.partner.example.com"`.

## Bug bounty

```
subzada -l scope.txt --exclude-file out-of-scope.txt --probe --scripts --profile gentle
subzada -d example.com --known others.txt --active --learn    # check and extend what you have
subzada -d example.com --probe --watch 12h --new-only --notify    # hear about new hosts
```

New hosts are the ones that others have not looked at yet. If a programme asks for a header
that identifies you, add it with `-H "X-Bug-Bounty: name"`; it goes only to hosts in scope.

## Red team

```
subzada -d example.com --passive                       # no contact with the target
subzada -d example.com --profile gentle --network      # few queries, and who hosts what
subzada -d example.com --probe --scripts --cloud       # hosts in scripts, storage in use
```

`--passive` still tells the data sources which domain you ask about. Related domains and
unusual networks in the report show where else the target is present. Check that they are in
scope before going there.

## With other tools

Results go to standard output, one host per line, so Subzada fits in a pipe in both directions:

```
other-tool example.com | subzada check                                 # which of these names exist?
other-tool example.com | subzada -d example.com --known - --silent     # the same, and what other sources know
subzada -d example.com --probe --silent -f urls | next-tool
```

## With an AI agent

Connect the agent as described in [AI agents](agents.md), then ask, for example:

> Scan example.com in auto mode. Read the report, propose up to 100 names that fit the naming
> patterns, and check them with another scan. Then list what to look at first, with evidence.

The agent decides what to do, and Subzada decides what is true: a name counts only when DNS
confirms it.
