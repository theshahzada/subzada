package permute

import (
	"slices"
	"testing"

	"github.com/theshahzada/subzada/internal/names"
)

func TestGenerateLearnsFromTheTarget(t *testing.T) {
	hosts := []string{"web03.example.com", "api-dev.example.com", "shop-dev.example.com", "mail.eu.example.com", "example.com", "other.org"}
	got := Generate(hosts, "example.com", 2000, nil)
	for _, want := range []string{
		"web01.example.com", "web04.example.com", // numbers, same padding
		"api-staging.example.com", // swapped environment
		"shop.example.com",        // dropped word
		"api.eu.example.com",      // vocabulary of the other zones
	} {
		if !slices.Contains(got, want) {
			t.Errorf("%s is missing", want)
		}
	}
	seen := map[string]bool{}
	for _, n := range got {
		if seen[n] || slices.Contains(hosts, n) || !names.Valid(n) || !names.Under(n, "example.com") {
			t.Errorf("bad candidate %q", n)
		}
		seen[n] = true
	}
	if i, j := slices.Index(got, "web04.example.com"), slices.Index(got, "web03-backup.example.com"); i > j && j >= 0 {
		t.Errorf("a number next to a known one ranks %d, behind an affix at %d", i, j)
	}
}

func TestGenerateLimits(t *testing.T) {
	hosts := []string{"a1.example.com", "b-dev.example.com"}
	if got := Generate(hosts, "example.com", 7, nil); len(got) != 7 {
		t.Errorf("got %d candidates, want 7", len(got))
	}
	if !slices.Equal(Generate(hosts, "example.com", 50, nil), Generate(hosts, "example.com", 50, nil)) {
		t.Error("the order is not deterministic")
	}
	if got := Generate(hosts, "example.com", 0, nil); got != nil {
		t.Error("limit 0 must disable permutation")
	}
	if got := Generate(nil, "example.com", 10, nil); len(got) != 0 {
		t.Errorf("nothing to learn from, but got %v", got)
	}
}
