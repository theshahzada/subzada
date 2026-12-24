package engine

import (
	"context"
	"slices"
	"testing"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/source"
)

// A guesser with rounds learns what exists, never gets more than its limit,
// and is not asked again after a round without a find.
func TestGuesserRounds(t *testing.T) {
	e := newEngine(t, func(o *config.Options) { o.Permute, o.Permutations = true, 0 }, src("one", source.PDNS, "www.example.com"))
	var asked []int
	var saw [][]string
	e.Guessers = []Guesser{{Name: "test", Limit: 7, Rounds: 3, Generate: func(_ context.Context, known []string, root string, limit int, _ func(string) bool) ([]string, error) {
		asked, saw = append(asked, limit), append(saw, known)
		if len(asked) == 1 {
			return []string{"vpn.example.com", "no-1.example.com", "no-2.example.com", "over-the-limit.example.com"}, nil
		}
		return []string{"no-3.example.com"}, nil
	}}}
	r := e.scan(t)
	if !slices.Equal(asked, []int{3, 2}) {
		t.Errorf("asked for %v names", asked)
	}
	if len(saw) != 2 || slices.Contains(saw[0], "vpn.example.com") || !slices.Contains(saw[1], "vpn.example.com") {
		t.Errorf("known names %v", saw)
	}
	if find(r, "vpn.example.com") == nil || find(r, "no-1.example.com") != nil || find(r, "over-the-limit.example.com") != nil {
		t.Error("only what DNS confirms may be reported")
	}
}
