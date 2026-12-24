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
| Guesses | The miner fills the learned shapes: `api-dev` and `web-prod` suggest `api-prod` and `web-dev`, `eu.cdn` suggests `us.cdn`, `web03` suggests `web04`. | The model proposes further names in the target's style. Every name is cleaned, deduplicated, capped and then **checked with DNS by the engine** like any other guess. |
| Classification | Rules give each host a function (admin, api, auth, ci-cd, code, monitoring, database, storage, mail, remote-access, web, cdn-static, docs, support, commerce, dns) and an environment (production, staging, development, test), from its name and from the technologies that probing found. | The model fills in only what the rules left as `unknown`, only from the same fixed lists, and its answers are marked `origin: model`. |
| Report | A Markdown digest: counts, possible takeovers, where to look first, new and removed hosts, wildcard zones, naming patterns. | A short assessment with a summary, hosts to look at first and next steps, written from the digest and placed above it, with a note to check it against the evidence. |

What a model says is never trusted. It can only add guesses, which DNS
confirms or rejects, fill in classifications from a fixed vocabulary, and
write text that is labeled as its own.

```
subzada -d example.com --learn            guesses from the naming patterns, no model
subzada -d example.com --active --ai      also guesses from a model
subzada report -d example.com             report of the last scan, no model
subzada report -d example.com --ai        with an assessment by a model
subzada ai test                           check that the model answers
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
  effort: ""                # Anthropic only: low, medium or high
```

Examples:

```yaml
# LM Studio on this machine
ai: {provider: openai, base_url: "http://127.0.0.1:1234/v1", model: qwen2.5-7b-instruct}

# Anthropic, with the domain hidden from the model
ai: {provider: anthropic, allow_remote: true, redact: true, effort: low}
```

Keys are read only from environment variables. Error messages never contain
them. Claude Opus 5.6 on the Anthropic API requires 30-day data retention for
your organization; set `model` to another model if that does not suit you. If the safety
checks of a current Claude model decline a question, Anthropic may let another of its models
answer. The report names the model that did.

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
g := ai.Guesser{Provider: p, Redact: cfg.Redact}
cands, err := g.Candidates(ctx, knownHosts, root, 2000, 200, alreadyTried)

// Classification and report from a finished result.
classes := ai.ClassifyAll(result)
classes, err = ai.Refine(ctx, p, result, classes, 150, cfg.Redact)
report := ai.Summarize(ctx, p, result, classes, cfg.Redact).Markdown()
```

The engine knows only `engine.Guesser`: a name, a limit and a function that returns names. It
calls each guesser once after permutation, and checks what comes back like any other guess.

## Measured

`go test -run TestLearnedYield -v ./internal/engine` compares permutation and the pattern miner
on two invented zones with 600 guesses. The second zone was written for this test and
suits the miner. Neither is a real domain.

| Zone | Permutation alone | Miner alone | Half each |
|---|---|---|---|
| invented, 39 hidden names | 29 found, 692 queries | 20 found, 182 queries | 30 found, 543 queries |
| shaped, 15 hidden names | 13 found, 656 queries | 13 found, 266 queries | 13 found, 566 queries |

The miner complements permutation and does not replace it.

## Limits

- The miner learns from what was found. A target with very few names gives it
  little to learn from, and it proposes nothing for a domain with none.
- A model's guesses cost DNS queries like any others; keep the limit modest.
  How many of them exist depends on the model and the target, and has not
  been measured on real domains yet.
- Local models often ignore the requested JSON format. The parser accepts a
  JSON object, a JSON list or one name per line.
- The report's assessment is written by a model and can be wrong. It is
  labeled as such and placed above the deterministic digest it was made from.
