package ai

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Usage counts what a provider consumed.
type Usage struct {
	Requests int // answered requests
	Retries  int // repeated because the service was busy or the answer unusable
	Input    int // tokens
	Output   int // tokens, including those a model spends on thinking
	// CostUSD is an estimate from the list prices in this file. It is only
	// meaningful when Priced is set.
	CostUSD float64
	Priced  bool
	// Instead counts the answers that another model than the requested one
	// wrote, by the name of that model.
	Instead map[string]int
}

// Metered is a Provider that counts its use. All providers from New are.
type Metered interface{ Usage() Usage }

// UsageOf returns what p consumed so far, or nothing if it does not count.
func UsageOf(p Provider) Usage {
	if m, ok := p.(Metered); ok {
		return m.Usage()
	}
	return Usage{}
}

// Asked is the model that p asks, which is not always the one that answers.
func Asked(p Provider) string {
	if a, ok := p.(interface{ Asked() string }); ok {
		return a.Asked()
	}
	return p.Model()
}

func (u Usage) String() string {
	s := fmt.Sprintf("%d requests, %d tokens in, %d tokens out", u.Requests, u.Input, u.Output)
	if u.Requests == 1 {
		s = strings.Replace(s, "requests", "request", 1)
	}
	if u.Retries > 0 {
		s += fmt.Sprintf(", %d repeated", u.Retries)
	}
	for _, m := range slices.Sorted(maps.Keys(u.Instead)) {
		s += fmt.Sprintf(", %d answered by %s instead", u.Instead[m], m)
	}
	if u.Priced {
		s += fmt.Sprintf(", about $%.4f", u.CostUSD)
	}
	return s
}

// PricesFrom is when the list prices below were looked up.
const PricesFrom = "2026-12-10"

// prices are Anthropic's list prices in US dollars per million tokens.
var prices = map[string]struct{ in, out float64 }{
	"claude-fable-5-2":  {8, 40},
	"claude-fable-5-1":  {10, 50},
	"claude-fable-5":    {10, 50},
	"claude-opus-5-6":   {4, 20},
	"claude-opus-5-5":   {4, 20},
	"claude-opus-5":     {5, 25},
	"claude-opus-4-8":   {5, 25},
	"claude-opus-4-7":   {5, 25},
	"claude-opus-4-6":   {5, 25},
	"claude-sonnet-5-6": {2, 10},
	"claude-sonnet-5-5": {2, 10},
	"claude-sonnet-5":   {2, 10},
	"claude-sonnet-4-6": {3, 15},
	"claude-haiku-5-5":  {0.10, 0.50},
	"claude-haiku-4-5":  {1, 5},
}

// dated is the date that services add to the name of a model.
var dated = regexp.MustCompile(`[-@]20\d{6}$`)

// cost estimates the price of one request, and reports whether it is known.
func cost(model string, in, out int) (float64, bool) {
	p, ok := prices[dated.ReplaceAllString(model, "")]
	if !ok {
		return 0, false
	}
	if strings.HasPrefix(model, "claude-haiku-5-5") && in > 100_000 {
		p.in, p.out = 0.50, 2.50
	}
	return (float64(in)*p.in + float64(out)*p.out) / 1e6, true
}
