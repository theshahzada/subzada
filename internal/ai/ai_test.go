package ai

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

// fake is a Provider that records requests and returns a fixed answer.
type fake struct {
	mu      sync.Mutex
	answer  string
	err     error
	prompts []Request
}

func (f *fake) Name() string  { return "fake" }
func (f *fake) Model() string { return "test-model" }
func (f *fake) Complete(_ context.Context, r Request) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.prompts = append(f.prompts, r)
	return f.answer, f.err
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestNewRules(t *testing.T) {
	cases := []struct {
		name string
		cfg  Config
		env  map[string]string
		want string // part of the error, "" for success
	}{
		{"off", Config{}, nil, "no AI provider"},
		{"off word", Config{Provider: "off"}, nil, "no AI provider"},
		{"unknown", Config{Provider: "gpt"}, nil, "unknown AI provider"},
		{"ollama default is local", Config{Provider: "ollama"}, nil, ""},
		{"openai needs a model", Config{Provider: "openai", AllowRemote: true}, nil, "needs a model"},
		{"openai is remote", Config{Provider: "openai", Model: "m"}, nil, "not on this machine"},
		{"openai allowed", Config{Provider: "openai", Model: "m", AllowRemote: true}, nil, ""},
		{"local openai-compatible", Config{Provider: "openai", Model: "m", BaseURL: "http://192.168.1.5:1234/v1"}, nil, ""},
		{"anthropic needs a key", Config{Provider: "anthropic", AllowRemote: true}, nil, "needs an API key in ANTHROPIC_API_KEY"},
		{"anthropic with key", Config{Provider: "anthropic", AllowRemote: true}, map[string]string{"ANTHROPIC_API_KEY": "k"}, ""},
		{"custom key variable", Config{Provider: "anthropic", AllowRemote: true, KeyEnv: "MY_KEY"}, map[string]string{"MY_KEY": "k"}, ""},
		{"plain http remote", Config{Provider: "ollama", BaseURL: "http://ollama.example.net:11434", AllowRemote: true}, nil, "plain http"},
		{"bad url", Config{Provider: "ollama", BaseURL: "ftp://x"}, nil, "invalid AI base_url"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, err := New(c.cfg, env(c.env), nil)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("unexpected error: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("error %v, want it to mention %q", err, c.want)
			case c.want == "" && p == nil:
				t.Fatal("no provider")
			}
		})
	}
	if _, err := New(Config{}, nil, nil); !errors.Is(err, ErrDisabled) {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
}

func TestLocal(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "127.0.0.1": true, "::1": true, "[::1]": true, "10.1.2.3": true, "192.168.0.10": true,
		"ollama.localhost": true, "api.openai.com": false, "8.8.8.8": false, "example.com": false,
	} {
		if got := Local(host); got != want {
			t.Errorf("Local(%q) = %v, want %v", host, got, want)
		}
	}
}

func TestOllama(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			io.WriteString(w, `{"models":[{"name":"qwen3:8b"},{"name":"llama3.2"}]}`)
		case "/api/chat":
			json.NewDecoder(r.Body).Decode(&got)
			io.WriteString(w, `{"message":{"role":"assistant","content":"  {\"names\":[\"dev\"]}  "},"done":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	p, err := New(Config{Provider: "ollama", BaseURL: srv.URL}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := p.Complete(context.Background(), Request{System: "sys", Prompt: "hi", Schema: namesSchema})
	if err != nil {
		t.Fatal(err)
	}
	if answer != `{"names":["dev"]}` {
		t.Errorf("answer %q", answer)
	}
	if got["model"] != "qwen3:8b" || got["format"].(map[string]any)["type"] != "object" || got["stream"] != false {
		t.Errorf("request %v", got)
	}
	if msgs := got["messages"].([]any); len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "system" {
		t.Errorf("messages %v", msgs)
	}
	if p.Model() != "qwen3:8b" {
		t.Errorf("model %q", p.Model())
	}
}

func TestOllamaWithoutModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"models":[]}`) }))
	defer srv.Close()
	p, _ := New(Config{Provider: "ollama", BaseURL: srv.URL}, nil, nil)
	if _, err := p.Complete(context.Background(), Request{Prompt: "x"}); err == nil || !strings.Contains(err.Error(), "no local model is installed") {
		t.Fatalf("got %v", err)
	}
}

func TestOpenAICompatible(t *testing.T) {
	var auth string
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		auth = r.Header.Get("Authorization")
		json.NewDecoder(r.Body).Decode(&body)
		io.WriteString(w, `{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	}))
	defer srv.Close()
	p, err := New(Config{Provider: "openai", BaseURL: srv.URL + "/v1", Model: "local-model"}, env(map[string]string{"OPENAI_API_KEY": "sk-test"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := p.Complete(context.Background(), Request{Prompt: "hi", MaxTokens: 77})
	if err != nil || answer != "ok" {
		t.Fatalf("%q %v", answer, err)
	}
	if auth != "Bearer sk-test" || body["model"] != "local-model" || body["max_tokens"] != float64(77) {
		t.Errorf("auth %q body %v", auth, body)
	}
}

func TestAnthropic(t *testing.T) {
	var hdr http.Header
	var body map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hdr = r.Header.Clone()
		json.NewDecoder(r.Body).Decode(&body)
		io.WriteString(w, `{"content":[{"type":"thinking","thinking":""},{"type":"text","text":"Hello "},{"type":"text","text":"there"}],"stop_reason":"end_turn"}`)
	}))
	defer srv.Close()
	p, err := New(Config{Provider: "anthropic", BaseURL: srv.URL, Effort: "low"}, env(map[string]string{"ANTHROPIC_API_KEY": "ak"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := p.Complete(context.Background(), Request{System: "be brief", Prompt: "hi"})
	if err != nil || answer != "Hello there" {
		t.Fatalf("%q %v", answer, err)
	}
	if hdr.Get("x-api-key") != "ak" || hdr.Get("anthropic-version") == "" {
		t.Errorf("headers %v", hdr)
	}
	if body["model"] != DefaultAnthropicModel || body["system"] != "be brief" {
		t.Errorf("body %v", body)
	}
	if oc, _ := body["output_config"].(map[string]any); oc["effort"] != "low" {
		t.Errorf("effort not sent: %v", body)
	}
	if _, ok := body["temperature"]; ok {
		t.Error("temperature must not be sent to Anthropic")
	}
}

func TestAnthropicRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"content":[],"stop_reason":"refusal","stop_details":{"type":"refusal","category":"cyber","explanation":"policy"}}`)
	}))
	defer srv.Close()
	p, _ := New(Config{Provider: "anthropic", BaseURL: srv.URL}, env(map[string]string{"ANTHROPIC_API_KEY": "ak"}), nil)
	if _, err := p.Complete(context.Background(), Request{Prompt: "x"}); err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("got %v", err)
	}
}

func TestErrorsHideTheKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		io.WriteString(w, `{"error":"invalid key sk-secret-123"}`)
	}))
	defer srv.Close()
	p, _ := New(Config{Provider: "openai", BaseURL: srv.URL, Model: "m"}, env(map[string]string{"OPENAI_API_KEY": "sk-secret-123"}), nil)
	_, err := p.Complete(context.Background(), Request{Prompt: "x"})
	if err == nil || strings.Contains(err.Error(), "sk-secret-123") || !strings.Contains(err.Error(), "401") {
		t.Fatalf("got %v", err)
	}
}

func TestTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	defer srv.Close()
	p, _ := New(Config{Provider: "openai", BaseURL: srv.URL, Model: "m", Timeout: 50 * time.Millisecond}, nil, nil)
	start := time.Now()
	_, err := p.Complete(context.Background(), Request{Prompt: "x"})
	if err == nil || !strings.Contains(err.Error(), "no answer") || time.Since(start) > time.Second {
		t.Fatalf("got %v after %s", err, time.Since(start))
	}
}

func TestRedactor(t *testing.T) {
	r := Redactor{Root: "example.com", On: true}
	in := "api.Example.com and www.example.com"
	hidden := r.Hide(in)
	if strings.Contains(strings.ToLower(hidden), "example.com") {
		t.Fatalf("not hidden: %q", hidden)
	}
	if got := r.Show(hidden); got != "api.example.com and www.example.com" {
		t.Fatalf("got %q", got)
	}
	if off := (Redactor{Root: "example.com"}); off.Hide(in) != in {
		t.Fatal("changed while off")
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	asked := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	p, _ := New(Config{Provider: "anthropic", BaseURL: srv.URL}, env(map[string]string{"ANTHROPIC_API_KEY": "ak"}), nil)
	if _, err := p.Complete(t.Context(), Request{Prompt: "names"}); err == nil || asked {
		t.Errorf("error %v, the other server was asked: %v", err, asked)
	}
}

func TestOllamaCloudIsRemote(t *testing.T) {
	if _, err := New(Config{Provider: "ollama", Model: "big:120b-cloud"}, nil, nil); err == nil {
		t.Error("a cloud model was accepted without allow_remote")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/tags" {
			io.WriteString(w, `{"models":[{"name":"a:cloud"},{"name":"b","remote_host":"https://ollama.com"},{"name":"here"}]}`)
			return
		}
		io.WriteString(w, `{"message":{"content":"ok"}}`)
	}))
	defer srv.Close()
	p, _ := New(Config{Provider: "ollama", BaseURL: srv.URL}, nil, nil)
	if _, err := p.Complete(t.Context(), Request{Prompt: "x"}); err != nil || p.Model() != "here" {
		t.Errorf("picked %q, %v", p.Model(), err)
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAnthropicFallback(t *testing.T) {
	var body map[string]any
	var beta string
	c := &http.Client{Transport: transport(func(r *http.Request) (*http.Response, error) {
		body = nil
		_ = json.NewDecoder(r.Body).Decode(&body)
		beta = r.Header.Get("anthropic-beta")
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(
			`{"model":"other-model","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn",
			"usage":{"input_tokens":10,"output_tokens":5,"iterations":[{"type":"message","model":"claude-opus-5-6","input_tokens":1000,"output_tokens":100},
			{"type":"fallback_message","model":"other-model","input_tokens":10,"output_tokens":5}]}}`))}, nil
	})}
	key := env(map[string]string{"ANTHROPIC_API_KEY": "ak"})
	p, err := New(Config{Provider: "anthropic", AllowRemote: true}, key, c)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second request must ask for the configured model again
		if _, err := p.Complete(t.Context(), Request{Prompt: "x", MaxTokens: 100}); err != nil {
			t.Fatal(err)
		}
		if body["fallbacks"] != "default" || beta == "" || body["model"] != DefaultAnthropicModel || body["max_tokens"] != float64(16000) {
			t.Errorf("beta %q, body %v", beta, body)
		}
	}
	if p.Model() != "other-model" {
		t.Errorf("the answer is credited to %s", p.Model())
	}
	// The declined attempts may be billed, so they count as well.
	if u := UsageOf(p); Asked(p) != DefaultAnthropicModel || u.Requests != 2 || u.Instead["other-model"] != 2 || u.Input != 2020 || u.CostUSD < 0.0119 || u.CostUSD > 0.0121 {
		t.Errorf("asked %s: %+v", Asked(p), u)
	}
	p, _ = New(Config{Provider: "anthropic", AllowRemote: true, Model: "claude-haiku-5-5", MaxTokens: 50}, key, c)
	if _, err := p.Complete(t.Context(), Request{Prompt: "x"}); err != nil || body["fallbacks"] != nil || beta != "" || body["max_tokens"] != float64(50) {
		t.Errorf("%v: beta %q, body %v", err, beta, body)
	}
}

func TestPromptHasNoAddresses(t *testing.T) {
	h := &model.Host{Name: "db.example.com", Score: 30, Reasons: []string{"internal address in public DNS (10.1.2.3)"}}
	r := &model.Result{Domain: "example.com", Hosts: []*model.Host{h}, Warnings: []string{"192.0.2.7 did not answer"},
		Insights: []model.Insight{{Kind: "same-application", Text: "probably one application (Secret title)", Hosts: []string{"db.example.com"}}}}
	c := &capture{}
	s := Summarize(t.Context(), c, r, nil, false)
	for _, bad := range []string{"10.1.2.3", "192.0.2.7", "Secret title"} {
		if strings.Contains(c.prompt, bad) {
			t.Errorf("the prompt contains %s", bad)
		}
		if !strings.Contains(s.Markdown(), bad) {
			t.Errorf("the report lost %s", bad)
		}
	}
}

type capture struct{ prompt string }

func (*capture) Name() string  { return "test" }
func (*capture) Model() string { return "" }
func (c *capture) Complete(_ context.Context, r Request) (string, error) {
	c.prompt = r.Prompt
	return "fine", nil
}
