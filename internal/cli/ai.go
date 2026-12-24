package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/ai"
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

// guessers adds the optional guessers that the options ask for.
func (a *App) guessers(e *engine.Engine, in *scanArgs, o *config.Options, file *config.File, client *http.Client) error {
	if o.Learn && o.LearnGuesses > 0 {
		e.Guessers = append(e.Guessers, engine.Guesser{Name: ai.OriginPatterns, Limit: o.LearnGuesses,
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
	g := ai.Guesser{Provider: p, Redact: cfg.Redact}
	e.Guessers = append(e.Guessers, engine.Guesser{Name: ai.OriginModel, Limit: o.AIGuesses, Generate: g.FromModel})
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
	r, err := loadScan(d, *id)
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

func loadScan(domain, id string) (*model.Result, error) {
	s, err := openStore()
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

// aiCommand handles "subzada ai test".
func (a *App) aiCommand(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "test" {
		return usagef("use \"subzada ai test\"")
	}
	fs := newFlags("ai")
	provider, modelName := fs.String("ai-provider", "", ""), fs.String("ai-model", "", "")
	cfgFlag := fs.String("config", "", "")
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
	p, err := ai.New(cfg, os.Getenv, nil)
	if err != nil {
		return err
	}
	start := time.Now()
	answer, err := p.Complete(ctx, ai.Request{Prompt: "Answer with the single word: ready", MaxTokens: 400})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			return err
		}
		return fmt.Errorf("%s did not answer: %w", p.Name(), err)
	}
	fmt.Fprintf(a.Stdout, "%s (%s) answered in %.1fs: %q\n", p.Name(), p.Model(), time.Since(start).Seconds(), clip(answer, 60))
	return nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "..."
}
