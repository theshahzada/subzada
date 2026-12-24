// Package ai adds optional help from a language model to Subzada.
//
// Nothing in the scan engine depends on it. Every feature has a deterministic
// part that works without a model (the pattern miner, the classifier, the
// digest), and the model only adds to it. What a model proposes is never
// trusted: suggested names are guesses that the engine checks with DNS like
// any other guess, and classifications are limited to a fixed vocabulary.
//
// Three kinds of backend are supported: Ollama on the local machine (the
// default), any service with an OpenAI-compatible chat API, and Anthropic's
// Messages API. A backend that is not on the local machine or a private
// network is refused unless the configuration allows it, because the prompts
// contain names of the scanned domain.
package ai

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// Provider names.
const (
	Ollama    = "ollama"
	OpenAI    = "openai" // any OpenAI-compatible chat API
	Anthropic = "anthropic"
)

// ErrDisabled is returned by New when no provider is configured.
var ErrDisabled = errors.New("no AI provider is configured")

// Config selects and tunes a provider. The yaml names are the keys of the ai
// section of the configuration file.
type Config struct {
	Provider string `yaml:"provider"` // ollama, openai, anthropic; empty or "off" disables
	BaseURL  string `yaml:"base_url"` // empty means the provider's usual address
	Model    string `yaml:"model"`    // empty: Ollama picks an installed model, Anthropic a default
	// KeyEnv names the environment variable that holds the API key. Keys are
	// never read from the configuration file itself.
	KeyEnv      string        `yaml:"key_env"`
	Timeout     time.Duration `yaml:"timeout"`
	MaxTokens   int           `yaml:"max_tokens"`   // 0: a limit that suits the question
	AllowRemote bool          `yaml:"allow_remote"` // send names to a service outside this network
	Redact      bool          `yaml:"redact"`       // replace the domain by a stand-in in prompts
	Effort      string        `yaml:"effort"`       // Anthropic only: low, medium, high; empty is the API default
}

// Enabled reports whether c names a provider.
func (c Config) Enabled() bool {
	p := strings.ToLower(strings.TrimSpace(c.Provider))
	return p != "" && p != "off" && p != "none"
}

// Request is one question to a model.
type Request struct {
	System    string
	Prompt    string
	MaxTokens int  // what the answer needs; the configuration can override it
	JSON      bool // ask for a JSON object; the answer is still checked
}

// Provider answers requests.
type Provider interface {
	Name() string  // provider name, for messages
	Model() string // model name, possibly resolved on first use
	Complete(ctx context.Context, r Request) (string, error)
}

// Default addresses and key variables.
var defaults = map[string]struct{ base, keyEnv string }{
	Ollama:    {"http://127.0.0.1:11434", "OLLAMA_API_KEY"},
	OpenAI:    {"https://api.openai.com/v1", "OPENAI_API_KEY"},
	Anthropic: {"https://api.anthropic.com", "ANTHROPIC_API_KEY"},
}

// New returns the configured provider. getenv reads environment variables, and
// client may be nil for a default HTTP client.
func New(cfg Config, getenv func(string) string, client *http.Client) (Provider, error) {
	if !cfg.Enabled() {
		return nil, ErrDisabled
	}
	name := strings.ToLower(strings.TrimSpace(cfg.Provider))
	d, ok := defaults[name]
	if !ok {
		return nil, fmt.Errorf("unknown AI provider %q: use ollama, openai or anthropic", cfg.Provider)
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = d.base
	}
	u, err := url.Parse(cfg.BaseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid AI base_url %q: want a form such as http://127.0.0.1:11434", cfg.BaseURL)
	}
	if !cfg.AllowRemote && !Local(u.Hostname()) {
		return nil, fmt.Errorf("%s is not on this machine or a private network, and the prompts contain names of the scanned domain: set ai.allow_remote: true to use it anyway", u.Host)
	}
	if u.Scheme == "http" && !Local(u.Hostname()) {
		return nil, fmt.Errorf("refusing to send an API key and scan data to %s over plain http", u.Host)
	}
	if cfg.KeyEnv == "" {
		cfg.KeyEnv = d.keyEnv
	}
	key := ""
	if getenv != nil {
		key = strings.TrimSpace(getenv(cfg.KeyEnv))
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Minute
	}
	if name == Ollama && cfg.Model != "" && !cfg.AllowRemote && cloudModel(cfg.Model) {
		return nil, fmt.Errorf("%s runs in Ollama's cloud, and the prompts contain names of the scanned domain: set ai.allow_remote: true to use it anyway", cfg.Model)
	}
	own := http.Client{}
	if client != nil {
		own = *client
	}
	if Local(u.Hostname()) { // a proxy could not reach it, or would read along
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		own.Transport = t
	}
	// A redirect could take the prompt and the key to another machine.
	own.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client = &own
	b := base{cfg: cfg, base: strings.TrimRight(cfg.BaseURL, "/"), key: key, client: client}
	switch name {
	case Ollama:
		return &ollama{base: b}, nil
	case OpenAI:
		if cfg.Model == "" {
			return nil, errors.New("the openai provider needs a model name (ai.model)")
		}
		return &openAI{base: b}, nil
	default:
		if key == "" {
			return nil, fmt.Errorf("the anthropic provider needs an API key in %s", cfg.KeyEnv)
		}
		return &anthropic{base: b}, nil
	}
}

// Local reports whether host is this machine or on a private network, where
// the prompts do not leave the user's control.
func Local(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	ip, err := netip.ParseAddr(strings.Trim(h, "[]"))
	if err != nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}

// base holds what all providers share.
type base struct {
	cfg    Config
	base   string
	key    string
	client *http.Client
}

func (b *base) Model() string { return b.cfg.Model }

func (b *base) tokens(r Request) int {
	if b.cfg.MaxTokens > 0 {
		return b.cfg.MaxTokens
	}
	return cmp.Or(r.MaxTokens, 4096)
}

// errNoText explains an empty answer. Models that think before they answer can
// use up the limit on the way.
var errNoText = errors.New("the model returned no text; if it is one that thinks first, raise ai.max_tokens")

// cloudModel reports whether an Ollama model runs on Ollama's servers although
// it is reached through the local program.
func cloudModel(name string) bool {
	return strings.HasSuffix(name, "-cloud") || strings.HasSuffix(name, ":cloud")
}

// maxAnswer bounds what is read from a provider.
const maxAnswer = 4 << 20

// do sends one request with the configured time limit and returns the body of
// a successful answer. Error messages never contain the key.
func (b *base) do(ctx context.Context, req *http.Request) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, b.cfg.Timeout)
	defer cancel()
	req = req.WithContext(ctx)
	resp, err := b.client.Do(req)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded) {
			return nil, fmt.Errorf("no answer from %s within %s", req.URL.Host, b.cfg.Timeout)
		}
		return nil, b.scrub(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return nil, b.scrub(err)
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 300 {
			msg = msg[:300] + "..."
		}
		return nil, b.scrub(fmt.Errorf("%s answered %s: %s", req.URL.Host, resp.Status, msg))
	}
	return body, nil
}

func (b *base) scrub(err error) error {
	if b.key == "" || err == nil {
		return err
	}
	return errors.New(strings.ReplaceAll(err.Error(), b.key, "[key]"))
}

// Disabled is a Provider that always fails. It lets callers treat "no model"
// like a model that is unavailable.
type Disabled struct{}

func (Disabled) Name() string  { return "off" }
func (Disabled) Model() string { return "" }
func (Disabled) Complete(context.Context, Request) (string, error) {
	return "", ErrDisabled
}
