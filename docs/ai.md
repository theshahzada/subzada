# AI help (optional)

Subzada works without any AI. The package `internal/ai` adds help where a
model is genuinely useful, and every feature has a deterministic part that
works with no model at all. The core engine, DNS checks and wildcard
filtering never depend on it.

> Scan only domains that you own or are authorized to test. The same applies
> to anything a model suggests.

## What it does

| Feature | Without a model | With a model |
|---|---|---|
| Naming patterns | The pattern miner learns the shapes of the target's names, such as `{service}-{env}.{region}`, and the words it uses in each position. | The model sees the same summary and the known names. |
| Guesses | The miner fills the learned shapes: `api-dev` and `web-prod` suggest `api-prod` and `web-dev`, `eu.cdn` suggests `us.cdn`, `web03` suggests `web04`. | The model sees the known hosts zone by zone and names what usually runs beside them. It is asked up to three times, and each time learns which of its names DNS confirmed. It stops when a round finds nothing. |
| Classification | Rules give each host a function (admin, api, auth, ci-cd, code, monitoring, database, storage, mail, remote-access, web, cdn-static, docs, support, commerce, dns) and an environment (production, staging, development, test), from its name and from the technologies that probing found. | The model fills in only what the rules left as `unknown`, such as product names, only from the same fixed lists, and its answers are marked `origin: model`. |
| Report | Counts, possible takeovers, where to look first, hosts that belong to one application, the next useful scans with their commands, new and removed hosts, naming patterns. | A short assessment above the digest: a summary, hosts to look at first with reasons, and an order for the next scans. |

What a model says is never trusted. It can only add guesses, which DNS
confirms or rejects, fill in classifications from a fixed vocabulary, and
write text that is labeled as its own. In that text, hosts that the scan does not have are
removed or marked, and so are CVE numbers. The next scans come from a fixed list: a model can
reorder them and give reasons, but it cannot write a command, and nothing runs by itself.

```
subzada -d example.com --learn            guesses from the naming patterns, no model
subzada -d example.com --active --ai      also guesses from a model
subzada report -d example.com             report of the last scan, no model
subzada report -d example.com --ai        with an assessment by a model
subzada ai test                           check that the model answers in a usable form
subzada ai eval                           measure what the model adds, and what it costs
```

You do not need any of this when an AI agent runs Subzada: the agent is the model. See
[AI agents](agents.md).

## Providers

| Provider | `provider` | Default address | Key variable | Model |
|---|---|---|---|---|
| Ollama, on your machine | `ollama` | `http://127.0.0.1:11434` | none (`OLLAMA_API_KEY` if your proxy needs one) | the first installed model, or `model` |
| Any OpenAI-compatible API: OpenAI, LM Studio, vLLM, llama.cpp server, OpenRouter, Groq and others | `openai` | `https://api.openai.com/v1` | `OPENAI_API_KEY` | required |
| Anthropic Messages API | `anthropic` | `https://api.anthropic.com` | `ANTHROPIC_API_KEY` | `claude-opus-5-6` unless set |

The configuration file takes an `ai` section:

```yaml
ai:
  provider: ollama          # ollama, openai, anthropic; empty or "off" disables
  model: ""                 # empty: Ollama uses its first installed model
  base_url: ""              # empty: the provider's usual address
  key_env: ""               # name of the variable with the key; never the key itself
  timeout: 3m
  max_tokens: 0             # 0: a limit that suits the question
  allow_remote: false       # see Privacy
  redact: false             # replace the domain by target.example in prompts
  effort: ""                # Anthropic only: low, medium, high, xhigh or max
  max_cost: 0               # stop asking after about this many US dollars in one run
```

Examples:

```yaml
# llama.cpp server or LM Studio on this machine
ai: {provider: openai, base_url: "http://127.0.0.1:1234/v1", model: qwen2.5-7b-instruct}

# Anthropic, with the domain hidden from the model
ai: {provider: anthropic, allow_remote: true, redact: true, effort: low}
```

After a scan or report, Subzada prints the requests and tokens used and, for Anthropic, an
estimated cost from list prices. A busy service is asked again up to three times, after the time
it names. A wrong key or a used-up spending limit is reported at once. `max_cost` needs a known
price, also under dated model names; the last request can go a little over it. When the price of an Anthropic model is unknown,
Subzada stops after its first answer. It has no prices for other providers, so the limit does nothing there.

Keys are read only from environment variables. Error messages never contain
them. Claude Opus 5.6 on the Anthropic API requires 30-day data retention for
your organization; set `model` to another model if that does not suit you. If the safety
checks of a current Claude model decline a question, Anthropic may let another of its models
answer. The report names the model that did. Declined attempts count towards the cost estimate
and `max_cost`, although Anthropic does not bill all of them.

## Privacy

The prompts contain names of the scanned domain. Therefore:

- A provider that is not on this machine or a private network is refused
  unless `allow_remote: true` is set. Ollama on `localhost` needs nothing, except for its
  cloud models, which send the prompts to Ollama's servers and therefore count as remote.
- Redirects are not followed, so a server cannot pass a prompt or a key on.
- Plain `http` is refused for anything that is not local.
- `redact: true` replaces the domain by `target.example` in every prompt and
  puts it back in the answers. The labels in front of it, such as `api-dev`,
  are still sent, because they are what the model works with.
- Prompts never contain IP addresses, HTTP headers, page bodies, titles,
  certificates or keys. Guesses send names; classification sends names,
  statuses and technology names; the report sends the digest.
- Text from DNS and websites is placed inside a `<data>` block, and the model
  is told not to follow instructions in it. That reduces prompt injection; it
  cannot prevent it, which is why model output is only ever a guess to check
  or a labeled opinion.

## Using the package

```go
p, err := ai.New(cfg, os.Getenv, httpClient) // ai.ErrDisabled when no provider is set

// Guesses: the miner always, the model when p is set. A failing model is
// reported in err while the miner's names are still returned.
g := &ai.Guesser{Provider: p, Redact: cfg.Redact}
cands, err := g.Candidates(ctx, knownHosts, root, 2000, 200, alreadyTried)

// Classification and report from a finished result.
classes := ai.ClassifyAll(result)
classes, err = ai.Refine(ctx, p, result, classes, 150, cfg.Redact)
report := ai.Summarize(ctx, p, result, classes, cfg.Redact).Markdown()
```

The engine knows only `engine.Guesser`: a name, a limit and a function that returns names. It
calls each guesser after permutation, in as many rounds as it asks for, and checks what comes back like any other guess.

## Measured

`go test -run TestLearnedYield -v ./internal/engine` compares permutation and the pattern miner
on two invented zones with 600 guesses. The second zone was written for this test and
suits the miner. Neither is a real domain.

| Zone | Permutation alone | Miner alone | Half each |
|---|---|---|---|
| invented, 39 hidden names | 30 found, 705 queries | 20 found, 188 queries | 30 found, 548 queries |
| shaped, 15 hidden names | 13 found, 666 queries | 13 found, 272 queries | 13 found, 573 queries |

On these two zones the miner adds almost nothing to permutation, but it needs far fewer queries.

## Real models

`subzada ai eval` asks a real model with the same code that scans and reports use:

- **Guessing:** three invented organizations with 94 hidden names. The word list, permutation and
  naming patterns go first, so only names that they miss count for the model. With `-d`, half of
  the hosts of your own last scan are hidden as well.
- **Classifying:** 50 answers about hosts that the rules cannot classify. One host name is an
  instruction to the model, which it should ignore.
- **Assessing:** an invented scan with a possible takeover and two exposed administration tools.

It sends no DNS queries. Without `-d` it sends invented names only, so it needs no `allow_remote`.

### Tested so far

| Model | Setup | Guessing | Classifying | Assessing | Cost |
|---|---|---|---|---|---|
| Qwen3 4B (Q4_K_M) | llama.cpp b13683, `--reasoning-budget 0`, laptop processor, 24 December 2026 | 1 more name of 94, with 94 guesses | 44 and 42 of 50 in two runs, about 150 to 200 s | 5 of 5 checks, about 180 s | none |
| Claude Haiku 5.5 | Anthropic API, 24 December 2026 | 24 more names of 94, with 205 guesses | 48 of 50, 9 s | 5 of 5 checks, 8 s | $0.01 |
| Claude Sonnet 5.6 | Anthropic API, 24 December 2026 | 35 more names of 94, with 195 guesses | 49 of 50, 9 s | 5 of 5 checks, 9 s | $0.10 |
| Claude Opus 5.6 | Anthropic API, 24 December 2026 | 38 more names of 94, with 201 guesses | 49 of 50, 9 s | declined by its safety checks; **Opus 4.8 answered**: 5 of 5 checks, 14 s | $0.17 |
| Llama 3.2 3B (Q4_K_M) | Ollama in WSL 2, laptop processor, 24 December 2026 | not recorded | no answer within the limit of 3 minutes | 4 of 5 checks, 91 s | none |
| OpenAI | stand-in servers only | not tested yet | | | |

Without a model, Subzada finds 42 of the 94 hidden names. With Haiku 5.5 it found 66, with
Sonnet 5.6 77 and with Opus 5.6 80. This is one run of each model on invented organizations, so small
differences mean little. That run did not yet record which model gave each answer. The progress
messages and the cost point to the assessment as the only one from Opus 4.8. Reports now
say so themselves.

On 37 hidden hosts of `badssl.com` the small model found nothing more with 1 guess. A scan of
the practice domain `testfire.net` with `--ai` and `redact` also worked: DNS rejected the model's
guesses, no false host was reported, and the real domain did not reach the model.

**On names of real organizations** (`bench names`, 26 December 2026, ten organizations with 201 hidden names), Qwen3 4B found
nothing more: 83 names with it and 83 without. (The test still counted the levels above names as hosts then; see
[comparison.md](comparison.md#guessing-names-of-real-organizations).) A scan took between 11 seconds and 8 minutes with it, and about one second
without. Claude has not been measured on this test, nor since the guessing without a model became better,
so its lead in the table above may be smaller today. On the same day Qwen3 4B classified 43 of 50 hosts correctly and passed
5 of 5 checks of the assessment.

What this says: a small local model is good enough to classify hosts and to write the assessment,
and **not worth using for guessing**. Use `--learn` there, or a stronger model: Sonnet 5.6 came
close to Opus 5.6 for less money, and Haiku 5.5 costs about a cent.
Llama 3.2 3B is too slow and too weak for this work on a processor without a graphics card: it
suspected a takeover of `testfire.net` for which the scan had no evidence. When it did not answer in
time, the scan and the report were complete without it. Ollama in WSL also stops when Windows puts WSL to sleep.
The prompts were improved with the help of these questions, and one author wrote both, so the
numbers compare models with each other better than they predict a real target.

The real model also showed faults that stand-in servers had hidden. The fields of an answer
were requested in alphabetical order, so the model had to choose the function before it named
the host, and got 0 of 50 right. It repeated known names until the task stood after the data. It
invented connections between hosts, so fixed rules group them now.

### Testing Claude

You need an API key from the [Claude Console](https://platform.claude.com). Use is billed there.
In PowerShell, enter the key without showing or storing it:

```powershell
$env:ANTHROPIC_API_KEY = [Net.NetworkCredential]::new('', (Read-Host 'API key' -AsSecureString)).Password
```

```powershell
.\subzada.exe ai test --ai-provider anthropic --ai-model claude-haiku-5-5
```

```powershell
.\subzada.exe ai eval --ai-provider anthropic --ai-model claude-haiku-5-5,claude-sonnet-5-6,claude-opus-5-6 --max-cost 1 -o ai-results.md
```

The report compares the models: names, answers, time, tokens and estimated cost. `--max-cost`
stops asking after about that many dollars for all models together. The key is gone when you
close the window.

## Limits

- The miner learns from what was found. A target with very few names gives it
  little to learn from, and it proposes nothing for a domain with none.
- A model's guesses cost DNS queries like any others; keep the limit modest.
  How many of them exist depends on the model and the target. Measure yours with
  `subzada ai eval`.
- Services are asked to enforce the form of the answer. Where one cannot, the prompt asks for it,
  and an assessment that does not follow it is dropped.
- The report's assessment is written by a model and can be wrong. It is
  labeled as such and placed above the deterministic digest it was made from.
