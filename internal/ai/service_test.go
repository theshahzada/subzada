package ai

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// service answers with one entry of answers after the other: a status, a
// Retry-After header and a body.
type reply struct {
	status int
	after  string
	body   string
}

func service(t *testing.T, cfg Config, answers ...reply) (Provider, *[]time.Duration, *[]string) {
	t.Helper()
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		a := answers[min(len(bodies), len(answers))-1]
		if a.after != "" {
			w.Header().Set("Retry-After", a.after)
		}
		w.WriteHeader(a.status)
		io.WriteString(w, a.body)
	}))
	t.Cleanup(srv.Close)
	cfg.BaseURL = srv.URL
	p, err := New(cfg, env(map[string]string{"ANTHROPIC_API_KEY": "secret-key"}), nil)
	if err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	wait := func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	switch x := p.(type) {
	case *anthropic:
		x.wait = wait
	case *openAI:
		x.wait = wait
	}
	return p, &waits, &bodies
}

const claude = `{"model":"claude-opus-5-6","content":[{"type":"text","text":"%s"}],"stop_reason":"%s","usage":{"input_tokens":1000,"output_tokens":500}}`

func TestBusyServiceIsAskedAgain(t *testing.T) {
	p, waits, bodies := service(t, Config{Provider: "anthropic"},
		reply{429, "7", `{"error":{"type":"rate_limit_error"}}`}, reply{529, "", `{"error":{"type":"overloaded_error"}}`}, reply{200, "", fmt.Sprintf(claude, "ok", "end_turn")})
	got, err := p.Complete(context.Background(), Request{Prompt: "hi"})
	if err != nil || got != "ok" {
		t.Fatalf("%q %v", got, err)
	}
	if len(*waits) != 2 || (*waits)[0] != 7*time.Second || (*waits)[1] != 4*time.Second {
		t.Errorf("waited %v", *waits)
	}
	if (*bodies)[2] != (*bodies)[0] || (*bodies)[0] == "" {
		t.Errorf("the question was not repeated: %q", *bodies)
	}
	if u := UsageOf(p); u.Requests != 1 || u.Retries != 2 || u.Input != 1000 || u.Output != 500 {
		t.Errorf("usage %+v", u)
	}
}

func TestNotAskedAgain(t *testing.T) {
	for name, r := range map[string]reply{
		"wrong key":      {401, "", `{"error":{"type":"authentication_error","message":"secret-key is invalid"}}`},
		"spending limit": {429, "", `{"error":{"type":"rate_limit_error","details":{"error_code":"enforced_spend_limit_reached"}}}`},
		"long wait":      {429, "3600", `{}`},
	} {
		p, waits, bodies := service(t, Config{Provider: "anthropic"}, r)
		_, err := p.Complete(context.Background(), Request{Prompt: "hi"})
		if err == nil || len(*bodies) != 1 || len(*waits) != 0 || strings.Contains(err.Error(), "secret-key") {
			t.Errorf("%s: %v, %d requests", name, err, len(*bodies))
		}
	}
	p, _, bodies := service(t, Config{Provider: "anthropic"}, reply{503, "", ""})
	if _, err := p.Complete(context.Background(), Request{Prompt: "hi"}); err == nil || len(*bodies) != 1+maxRetries {
		t.Errorf("a dead service: %v, %d requests", err, len(*bodies))
	}
}

func TestSchemaIsSentAndEnforced(t *testing.T) {
	p, _, bodies := service(t, Config{Provider: "anthropic"},
		reply{200, "", fmt.Sprintf(claude, "{", "schema_enforcement_failed")}, reply{200, "", fmt.Sprintf(claude, "fine", "end_turn")})
	if got, err := p.Complete(context.Background(), Request{Prompt: "hi", Schema: namesSchema}); err != nil || got != "fine" {
		t.Fatalf("%q %v", got, err)
	}
	if !strings.Contains((*bodies)[0], `"format":{"schema":{"additionalProperties":false`) {
		t.Errorf("body %s", (*bodies)[0])
	}
	if u := UsageOf(p); u.Requests != 2 { // both are billed
		t.Errorf("usage %+v", u)
	}

	// A service that does not know response_format is asked without it, and
	// from then on not bothered with it.
	ok := `{"choices":[{"message":{"content":"<think>hm</think>{\"names\":[]}"},"finish_reason":"stop"}]}`
	p, _, bodies = service(t, Config{Provider: "openai", Model: "m"}, reply{400, "", `{"error":"unknown field"}`}, reply{200, "", ok})
	for range 2 {
		if got, err := p.Complete(context.Background(), Request{Prompt: "hi", Schema: namesSchema}); err != nil || got != `{"names":[]}` {
			t.Fatalf("%q %v", got, err)
		}
	}
	if len(*bodies) != 3 || !strings.Contains((*bodies)[0], "json_schema") || strings.Contains((*bodies)[2], "json_schema") {
		t.Errorf("bodies %q", *bodies)
	}
}

func TestTruncatedAnswer(t *testing.T) {
	p, _, _ := service(t, Config{Provider: "anthropic"}, reply{200, "", fmt.Sprintf(claude, `{\"zones\":[{\"zone\":\"(top)\",\"runs\":\"a shop\",\"names\":[\"orion\",\"vega\",\"alt`, "max_tokens")})
	if got, err := p.Complete(context.Background(), Request{Prompt: "hi"}); !errors.Is(err, ErrTruncated) || got == "" {
		t.Fatalf("%q %v", got, err)
	}
	got, err := (&Guesser{Provider: p}).FromModel(context.Background(), []string{"www.example.com"}, "example.com", 10, nil)
	if err != nil || len(got) != 2 || got[0] != "orion.example.com" || got[1] != "vega.example.com" {
		t.Errorf("complete names must be kept and the cut one dropped: %v %v", got, err)
	}
}

func TestCostLimit(t *testing.T) {
	if c, ok := cost("claude-opus-5-6", 1000, 500); !ok || c < 0.01399 || c > 0.01401 {
		t.Errorf("cost %v %v", c, ok)
	}
	if _, ok := cost("some-local-model", 1000, 500); ok {
		t.Error("an unknown price must not be invented")
	}
	p, err := New(Config{Provider: "anthropic", AllowRemote: true, MaxCost: 0.01}, env(map[string]string{"ANTHROPIC_API_KEY": "k"}), &http.Client{
		Transport: transport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(claude, "ok", "end_turn")))}, nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Complete(context.Background(), Request{Prompt: "a"}); err != nil {
		t.Fatal(err)
	}
	if u := UsageOf(p); !u.Priced || !strings.Contains(u.String(), "about $0.0140") {
		t.Errorf("usage %s", u)
	}
	if _, err := p.Complete(context.Background(), Request{Prompt: "b"}); !errors.Is(err, errBudget) {
		t.Errorf("the limit was ignored: %v", err)
	}
}

func TestCheck(t *testing.T) {
	if err := Check(context.Background(), &fake{answer: `{"ready": true}`}); err != nil {
		t.Error(err)
	}
	// What a real model with a leaking train of thought answered.
	if err := Check(context.Background(), &fake{answer: "Okay, the user wants me to answer with the single word"}); err == nil || !strings.Contains(err.Error(), "requested form") {
		t.Errorf("got %v", err)
	}
}

func TestCostLimitNeedsAPrice(t *testing.T) {
	for model, want := range map[string]struct {
		known bool
		in    int
	}{"claude-opus-5-6-20260901": {true, 0}, "claude-opus-5-6@20260901": {true, 0}, "claude-haiku-5-5": {true, 200_000}, "claude-new-9": {false, 0}, "claude-opus-5-60": {false, 0}} {
		if _, ok := cost(model, want.in, 1000); ok != want.known {
			t.Errorf("price of %s known: %v", model, ok)
		}
	}
	a, _ := cost("claude-haiku-5-5-20260901", 200_000, 0)
	if b, _ := cost("claude-haiku-5-5", 200_000, 0); a != b || a == 0 {
		t.Errorf("a long prompt costs %v or %v", a, b)
	}
	b := &base{cfg: Config{MaxCost: 1}, base: defaults[Anthropic].base}
	b.count("claude-new-9", 10, 10)
	if _, err := b.do(t.Context(), nil); err == nil || !strings.Contains(err.Error(), "claude-new-9") {
		t.Errorf("asked again without knowing the price: %v", err)
	}
}
