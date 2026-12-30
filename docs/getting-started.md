# Getting started

## 1. Install

Follow [Install](../README.md#install), then check that it runs:

```
subzada version
```

## 2. First scan

Use a domain that you own or are authorized to test.

```
subzada -d example.com
```

Hosts appear as they are confirmed. A summary follows, for example:

```
testfire.net: 8 hosts in 32.8s
  DNS      8 live, 0 dangling, 28 dead, 0 wildcard filtered, 0 unanswered
  HTTP     8 hosts with a web service
  Sources  subdomaincenter 34 (28 only there), anubis 7 (0 only there), ...
  Coverage the sources mostly name the same hosts, so few public ones should be missing
```

| Word | Meaning |
|---|---|
| live | the name has an address |
| dangling | an alias that points to nothing; look at these first |
| dead | a source named it, but it does not exist any more |
| wildcard filtered | the zone answers for every name, and nothing showed that this one is real |
| unanswered | no resolver gave a usable answer |

## 3. Look closer

```
subzada -d example.com --probe -o report.html
subzada explain www.example.com
```

Open `report.html` in a browser to search, filter and sort.

## 4. Find more

Add API keys, which many services give out for free, and check them:

```
subzada setup
subzada sources test
```

`--active` also guesses names and questions the name servers. That sends far more
queries, so make sure that you are allowed to.

## 5. Keep watch

```
subzada -d example.com --new-only
subzada -d example.com --watch 12h --notify
```

The second command needs a [webhook](configuration.md#webhooks).

## When something looks wrong

| What you see | What it means and what to do |
|---|---|
| a source is `rate limited` or its `API count exceeded` | its free quota is used up; wait, or add a key |
| a source is `too slow` | others had answered, so Subzada did not wait; `-s <name>` waits for it |
| a source is `paused` | it failed for this domain in several scans, or for three domains in a row; `--all-sources` asks it anyway |
| many timeouts | your network limits DNS, or the target's name servers are slow. The rate adapts by itself; if that is not enough, try `--dns-rate 50`, or `-r` with your own resolver |
| fewer hosts than expected | add keys, try `--active`, and look at the wildcard line; `--wildcard off` shows everything |
| a host you know is missing | `subzada explain <host>` tells whether an earlier scan had it |
| screenshots fail | Chrome, Chromium or Edge must be installed |
