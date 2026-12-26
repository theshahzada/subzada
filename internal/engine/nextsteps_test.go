package engine

import (
	"strings"
	"testing"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/source"
)

func TestNextSteps(t *testing.T) {
	seed := src("one", source.PDNS, "a.corp.example.com", "b.corp.example.com", "c.corp.example.com", "d.corp.example.com", "e.corp.example.com", "api-dev.example.com")
	r := newEngine(t, nil, seed).scan(t)
	if len(r.NextSteps) < 3 {
		t.Fatalf("next steps: %+v", r.NextSteps)
	}
	if r.NextSteps[0].Flags != "--zone-checks" {
		t.Errorf("the cheapest step should come first: %+v", r.NextSteps[0])
	}
	var flags []string
	for _, n := range r.NextSteps {
		flags = append(flags, n.Flags)
	}
	got := strings.Join(flags, " | ")
	for _, want := range []string{"--brute", "--recursive --brute", "--permute"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %s", want, got)
		}
	}
	for _, n := range r.NextSteps {
		if n.Flags == "--recursive --brute" && !strings.Contains(n.Reason, "corp.example.com") {
			t.Errorf("the busy zone is not named: %s", n.Reason)
		}
	}

	all := newEngine(t, func(o *config.Options) {
		o.ZoneChecks, o.Brute, o.Permute, o.Recursive = true, true, true, true
	}, seed).scan(t)
	for _, n := range all.NextSteps {
		if n.Flags != "" {
			t.Errorf("nothing is left to add, but: %+v", n)
		}
	}
}
