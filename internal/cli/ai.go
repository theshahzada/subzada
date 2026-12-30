package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/ai"
	"github.com/theshahzada/subzada/internal/aieval"
	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/engine"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
)

// aiConfig returns the ai section of the file with the flags applied.
func aiConfig(file *config.File, provider, model string) ai.Config {
	c := file.AI
	if provider != "" {
		c.Provider = provider
	}
	if model != "" {
		c.Model = model
	}
	return c
}

// aiRounds is how often a scan asks the model, each time with what DNS said
// about its earlier names.
const aiRounds = 3

// label names a provider and its model, which is unknown until Ollama answers.
func label(p ai.Provider) string {
	if p.Model() == "" {
		return p.Name()
	}
	return p.Name() + " (" + p.Model() + ")"
}

// aiUsage says what the model consumed, or nothing if it was not asked.
func aiUsage(p ai.Provider) string {
	u := ai.UsageOf(p)
	if u.Requests == 0 {
		return ""
	}
	return fmt.Sprintf("%s (%s): %s", p.Name(), ai.Asked(p), u)
}

// guessers adds the optional guessers that the options ask for.
func (a *App) guessers(e *engine.Engine, in *scanArgs, o *config.Options, file *config.File, client *http.Client) error {
	if o.Learn && o.LearnGuesses > 0 {
		e.Guessers = append(e.Guessers, engine.Guesser{Name: ai.OriginPatterns, Limit: o.LearnGuesses, Rounds: 8, Barren: 1,
			Generate: func(_ context.Context, known []string, root string, limit int, skip func(string) bool) ([]string, error) {
				return ai.FromPatterns(known, root, limit, skip), nil
			}})
	}
	if o.AIGuesses <= 0 {
		return nil
	}
	cfg := aiConfig(file, in.aiProvider, in.aiModel)
	if !cfg.Enabled() {
		cfg.Provider = ai.Ollama // the local default
	}
	p, err := ai.New(cfg, os.Getenv, client)
	if err != nil {
		return usageError{fmt.Errorf("--ai: %w", err)}
	}
	g := &ai.Guesser{Provider: p, Redact: cfg.Redact}
	e.Guessers = append(e.Guessers, engine.Guesser{Name: ai.OriginModel, Limit: o.AIGuesses, Rounds: aiRounds, Generate: g.FromModel})
	in.usage = func() string { return aiUsage(p) }
	return nil
}

// aiReport writes the attack surface report of the latest stored scan.
func (a *App) aiReport(ctx context.Context, args []string) error {
	fs := newFlags("report")
	domain := fs.String("d", "", "")
	fs.StringVar(domain, "domain", "", "")
	id := fs.String("scan", "", "")
	out := fs.String("o", "", "")
	fs.StringVar(out, "output", "", "")
	useAI := fs.Bool("ai", false, "")
	provider, modelName := fs.String("ai-provider", "", ""), fs.String("ai-model", "", "")
	cfgFlag := fs.String("config", "", "")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *domain == "" {
		return usagef("report needs a domain (-d example.com)")
	}
	d, err := names.ParseRoot(*domain)
	if err != nil {
		return usageError{err}
	}
	r, err := a.loadScan(d, *id)
	if err != nil {
		return err
	}
	var p ai.Provider
	cfg := ai.Config{}
	if *useAI {
		home, err := config.Home()
		if err != nil {
			return err
		}
		path, explicit := configPath(*cfgFlag, home)
		file, err := config.Load(path, explicit)
		if err != nil {
			return err
		}
		if cfg = aiConfig(file, *provider, *modelName); !cfg.Enabled() {
			cfg.Provider = ai.Ollama
		}
		if p, err = ai.New(cfg, os.Getenv, nil); err != nil {
			return usageError{fmt.Errorf("--ai: %w", err)}
		}
		fmt.Fprintf(a.Stderr, "Asking %s; this can take a minute.\n", p.Name())
	}
	classes := ai.ClassifyAll(r)
	if p != nil {
		if refined, err := ai.Refine(ctx, p, r, classes, 150, cfg.Redact); err != nil {
			fmt.Fprintln(a.Stderr, "subzada: classification by the model failed:", err)
		} else {
			classes = refined
		}
	}
	text := ai.Summarize(ctx, p, r, classes, cfg.Redact).Markdown()
	if p != nil {
		if u := aiUsage(p); u != "" {
			fmt.Fprintln(a.Stderr, u)
		}
	}
	if *out == "" {
		_, err := fmt.Fprint(a.Stdout, text)
		return err
	}
	if err := os.WriteFile(*out, []byte(text), 0o644); err != nil {
		return err
	}
	fmt.Fprintln(a.Stderr, "Wrote", *out)
	return nil
}

func (a *App) loadScan(domain, id string) (*model.Result, error) {
	s, err := a.openStore()
	if err != nil {
		return nil, err
	}
	if id == "" {
		ids, err := s.List(domain)
		if err != nil {
			return nil, err
		}
		if len(ids) == 0 {
			return nil, fmt.Errorf("no stored scans of %s: scan it first", domain)
		}
		id = ids[len(ids)-1]
	}
	return s.Load(domain, id)
}

// aiCommand handles "subzada ai test" and "subzada ai eval".
func (a *App) aiCommand(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "test" && args[0] != "eval" {
		return usagef("use \"subzada ai test\" or \"subzada ai eval\"")
	}
	fs := newFlags("ai")
	provider, modelName := fs.String("ai-provider", "", ""), fs.String("ai-model", "", "")
	cfgFlag := fs.String("config", "", "")
	domain, out := fs.String("d", "", ""), fs.String("o", "", "")
	maxCost, only := fs.Float64("max-cost", 1, ""), fs.String("only", "", "")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	home, err := config.Home()
	if err != nil {
		return err
	}
	path, explicit := configPath(*cfgFlag, home)
	file, err := config.Load(path, explicit)
	if err != nil {
		return err
	}
	cfg := aiConfig(file, *provider, *modelName)
	if !cfg.Enabled() {
		fmt.Fprintf(a.Stdout, "No provider in %s; trying Ollama on this machine.\n", path)
		cfg.Provider = ai.Ollama
	}
	if *domain == "" {
		cfg.AllowRemote = true // only invented names are sent
	}
	if args[0] == "eval" {
		return a.aiEval(ctx, cfg, evalArgs{*domain, *out, *only, *maxCost})
	}
	p, err := ai.New(cfg, os.Getenv, nil)
	if err != nil {
		return err
	}
	start := time.Now()
	if err := ai.Check(ctx, p); err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return fmt.Errorf("%s cannot be used: %w", label(p), err)
	}
	fmt.Fprintf(a.Stdout, "%s (%s) answered in the requested form in %.1fs\n%s\n", p.Name(), p.Model(), time.Since(start).Seconds(), aiUsage(p))
	return nil
}

type evalArgs struct {
	domain, out, only string
	maxCost           float64 // for all models together
}

// aiEval measures one or, separated by commas, several models.
func (a *App) aiEval(ctx context.Context, cfg ai.Config, in evalArgs) error {
	if in.only != "" && !slices.Contains(aieval.Tasks, in.only) {
		return usagef("--only takes %s", strings.Join(aieval.Tasks, ", "))
	}
	if in.maxCost <= 0 {
		return usagef("--max-cost needs an amount in US dollars above 0")
	}
	o := aieval.Options{Only: in.only, Rounds: aiRounds, Redact: cfg.Redact}
	if in.domain != "" {
		d, err := names.ParseRoot(in.domain)
		if err != nil {
			return usageError{err}
		}
		if o.Scan, err = a.loadScan(d, ""); err != nil {
			return err
		}
	}
	var reports []*aieval.Report
	left := in.maxCost
	for m := range strings.SplitSeq(cfg.Model, ",") {
		cfg.Model, cfg.MaxCost = strings.TrimSpace(m), left
		p, err := ai.New(cfg, os.Getenv, nil)
		if err != nil {
			return usageError{err}
		}
		if err := ai.Check(ctx, p); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if len(reports) == 0 {
				return fmt.Errorf("%s cannot be used: %w", label(p), err)
			}
			fmt.Fprintf(a.Stderr, "subzada: %s is left out: %v\n", cfg.Model, err)
			continue
		}
		o.Log = func(s string) { fmt.Fprintf(a.Stderr, "%s: %s...\n", ai.Asked(p), s) }
		r := aieval.Run(ctx, p, o)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		reports = append(reports, r)
		if left -= r.Usage.CostUSD; left <= 0 {
			fmt.Fprintln(a.Stderr, "subzada: the cost limit is reached; raise it with --max-cost")
			break
		}
	}
	text := aieval.Markdown(reports)
	if in.out == "" {
		_, err := fmt.Fprint(a.Stdout, text)
		return err
	}
	if err := os.WriteFile(in.out, []byte(text), 0o644); err != nil {
		return err
	}
	fmt.Fprintln(a.Stderr, "Wrote", in.out)
	return nil
}
