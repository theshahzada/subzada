package ai

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
)

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func messages(r Request) []chatMessage {
	var m []chatMessage
	if r.System != "" {
		m = append(m, chatMessage{"system", r.System})
	}
	return append(m, chatMessage{"user", r.Prompt})
}

func post(ctx context.Context, url string, body any) (*http.Request, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

// ---- Ollama ----

type ollama struct {
	*base
	once  sync.Mutex
	model string
}

func (o *ollama) Name() string { return Ollama }

func (o *ollama) Model() string {
	o.once.Lock()
	defer o.once.Unlock()
	if o.model != "" {
		return o.model
	}
	return o.cfg.Model
}

// pick returns the configured model, or the first installed one.
func (o *ollama) pick(ctx context.Context) (string, error) {
	o.once.Lock()
	defer o.once.Unlock()
	if o.model != "" {
		return o.model, nil
	}
	if o.cfg.Model != "" {
		o.model = o.cfg.Model
		return o.model, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.base.base+"/api/tags", nil)
	if err != nil {
		return "", err
	}
	o.auth(req)
	body, err := o.do(ctx, req)
	if err != nil {
		return "", fmt.Errorf("is Ollama running? %w", err)
	}
	var tags struct {
		Models []struct {
			Name   string `json:"name"`
			Remote string `json:"remote_host"` // set for models in Ollama's cloud
		} `json:"models"`
	}
	if err := json.Unmarshal(body, &tags); err != nil {
		return "", fmt.Errorf("unexpected answer from Ollama: %w", err)
	}
	for _, m := range tags.Models {
		if m.Name != "" && (o.cfg.AllowRemote || m.Remote == "" && !cloudModel(m.Name)) {
			o.model = m.Name
			return o.model, nil
		}
	}
	return "", errors.New("no local model is installed in Ollama: run \"ollama pull\" with a model name, or set ai.model")
}

func (o *ollama) auth(req *http.Request) {
	if o.key != "" {
		req.Header.Set("Authorization", "Bearer "+o.key)
	}
}

func (o *ollama) Complete(ctx context.Context, r Request) (string, error) {
	model, err := o.pick(ctx)
	if err != nil {
		return "", err
	}
	body := map[string]any{
		"model": model, "messages": messages(r), "stream": false,
		"options": map[string]any{"num_predict": o.tokens(r), "temperature": 0.2},
	}
	if r.Schema != nil {
		body["format"] = r.Schema.JSON
	}
	req, err := post(ctx, o.base.base+"/api/chat", body)
	if err != nil {
		return "", err
	}
	o.auth(req)
	raw, err := o.do(ctx, req)
	if err != nil {
		return "", err
	}
	var out struct {
		Message chatMessage `json:"message"`
		Error   string      `json:"error"`
		Done    string      `json:"done_reason"`
		Input   int         `json:"prompt_eval_count"`
		Output  int         `json:"eval_count"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("unexpected answer from Ollama: %w", err)
	}
	if out.Error != "" {
		return "", errors.New("Ollama: " + out.Error)
	}
	o.count(model, out.Input, out.Output)
	return finish(out.Message.Content, out.Done == "length")
}

// ---- OpenAI-compatible ----

type openAI struct {
	*base
	plain atomic.Bool // the service does not know response_format
}

// finish turns the text of an answer into the result of Complete.
func finish(s string, cut bool) (string, error) {
	s = strings.TrimSpace(s)
	// Some local servers leave a model's thoughts in the text.
	if strings.HasPrefix(s, "<think>") {
		_, after, _ := strings.Cut(s, "</think>")
		s = strings.TrimSpace(after)
	}
	switch {
	case s == "":
		return "", errNoText
	case cut:
		return s, ErrTruncated
	}
	return s, nil
}

func (o *openAI) Name() string { return OpenAI }

func (o *openAI) Complete(ctx context.Context, r Request) (string, error) {
	limit := "max_tokens"
	if strings.HasPrefix(o.base.base, defaults[OpenAI].base) {
		limit = "max_completion_tokens" // OpenAI's newer models refuse the old name
	}
	body := map[string]any{"model": o.cfg.Model, "messages": messages(r), limit: o.tokens(r)}
	if r.Schema != nil && !o.plain.Load() {
		body["response_format"] = map[string]any{"type": "json_schema",
			"json_schema": map[string]any{"name": r.Schema.Name, "strict": true, "schema": r.Schema.JSON}}
	}
	req, err := post(ctx, o.base.base+"/chat/completions", body)
	if err != nil {
		return "", err
	}
	if o.key != "" {
		req.Header.Set("Authorization", "Bearer "+o.key)
	}
	raw, err := o.do(ctx, req)
	var se *statusError
	if body["response_format"] != nil && errors.As(err, &se) && (se.code == 400 || se.code == 422) {
		// Not every service can enforce a form. The prompt asks for it too.
		o.plain.Store(true)
		o.retried()
		return o.Complete(ctx, r)
	}
	if err != nil {
		return "", err
	}
	var out struct {
		Usage struct {
			Input  int `json:"prompt_tokens"`
			Output int `json:"completion_tokens"`
		} `json:"usage"`
		Choices []struct {
			Message      chatMessage `json:"message"`
			FinishReason string      `json:"finish_reason"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("unexpected answer from %s: %w", o.base.base, err)
	}
	if len(out.Choices) == 0 {
		return "", errors.New("the model returned no answer")
	}
	o.count(o.cfg.Model, out.Usage.Input, out.Usage.Output)
	return finish(out.Choices[0].Message.Content, out.Choices[0].FinishReason == "length")
}

// ---- Anthropic Messages API ----

// DefaultAnthropicModel is used when ai.model is empty.
const DefaultAnthropicModel = "claude-opus-5-6"

// withFallback are the models whose safety checks can decline a request that
// Anthropic then offers to another of its models. Work on security is declined
// by mistake more often than most.
var withFallback = []string{"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-6", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-6", "claude-sonnet-5-5"}

type anthropic struct {
	*base
	mu       sync.Mutex
	answered string // the model that wrote the last answer
}

func (a *anthropic) Name() string { return Anthropic }

func (a *anthropic) Model() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return cmp.Or(a.answered, a.cfg.Model, DefaultAnthropicModel)
}

func (a *anthropic) Asked() string { return cmp.Or(a.cfg.Model, DefaultAnthropicModel) }

func (a *anthropic) Complete(ctx context.Context, r Request) (string, error) {
	s, err := a.ask(ctx, r)
	if errors.Is(err, errForm) { // asking once more can succeed
		a.retried()
		s, err = a.ask(ctx, r)
	}
	return s, err
}

var errForm = errors.New("the model did not produce the requested form")

func (a *anthropic) ask(ctx context.Context, r Request) (string, error) {
	model, limit := a.Asked(), a.tokens(r)
	if a.cfg.MaxTokens <= 0 {
		limit = max(limit, 16_000) // thinking counts too; only what is used is billed
	}
	body := map[string]any{
		"model": model, "max_tokens": limit,
		"messages": []chatMessage{{"user", r.Prompt}},
	}
	if r.System != "" {
		body["system"] = r.System
	}
	config := map[string]any{}
	if e := strings.ToLower(a.cfg.Effort); e != "" {
		config["effort"] = e
	}
	if r.Schema != nil {
		config["format"] = map[string]any{"type": "json_schema", "schema": r.Schema.JSON}
	}
	if len(config) > 0 {
		body["output_config"] = config
	}
	fallback := a.base.base == defaults[Anthropic].base && slices.Contains(withFallback, model)
	if fallback {
		body["fallbacks"] = "default"
	}
	req, err := post(ctx, a.base.base+"/v1/messages", body)
	if err != nil {
		return "", err
	}
	if fallback {
		req.Header.Set("anthropic-beta", "server-side-fallback-2026-07-01")
	}
	req.Header.Set("x-api-key", a.key)
	req.Header.Set("anthropic-version", "2026-10-21")
	raw, err := a.do(ctx, req)
	if err != nil {
		return "", err
	}
	var out struct {
		Model   string `json:"model"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Usage struct {
			Input      int `json:"input_tokens"`
			Output     int `json:"output_tokens"`
			Iterations []struct {
				Type   string `json:"type"`
				Model  string `json:"model"`
				Input  int    `json:"input_tokens"`
				Output int    `json:"output_tokens"`
			} `json:"iterations"`
		} `json:"usage"`
		StopReason  string `json:"stop_reason"`
		StopDetails *struct {
			Category    string `json:"category"`
			Explanation string `json:"explanation"`
		} `json:"stop_details"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("unexpected answer from Anthropic: %w", err)
	}
	a.count(cmp.Or(out.Model, model), out.Usage.Input, out.Usage.Output)
	for _, i := range out.Usage.Iterations { // the totals cover only the model that answered
		if i.Model != "" && i.Model != out.Model {
			a.declined(i.Model, i.Input, i.Output)
		}
	}
	if out.StopReason == "schema_enforcement_failed" {
		return "", errForm
	}
	if out.StopReason == "refusal" {
		why := "the model declined the request"
		if out.StopDetails != nil && out.StopDetails.Explanation != "" {
			why += ": " + out.StopDetails.Explanation
		}
		return "", errors.New(why)
	}
	var b strings.Builder
	for _, c := range out.Content {
		if c.Type == "text" {
			b.WriteString(c.Text)
		}
	}
	if out.Model != "" && out.Model != model && !strings.HasPrefix(out.Model, model+"-20") { // not just a dated name
		a.instead(out.Model)
	}
	a.mu.Lock()
	a.answered = out.Model
	a.mu.Unlock()
	return finish(b.String(), out.StopReason == "max_tokens")
}
