package permute

import (
	"fmt"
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

// The best guesses must not depend on where a host is in the alphabet.
func TestLargeTargetsKeepTheBestGuesses(t *testing.T) {
	for _, n := range []int{100, 1000, 10_000} {
		hosts := []string{"web01.example.com", "zeta07.example.com"}
		for i := range n {
			hosts = append(hosts, fmt.Sprintf("%c%c%c%c%c.example.com", 'a'+rune(i%22), 'a'+rune(i/22%26), 'a'+rune(i/572%26), 'a'+rune(i*11%26), 'a'+rune(i*3%26)))
		}
		got := Generate(hosts, "example.com", 5000, func(string) bool { return false })
		for _, want := range []string{"web02.example.com", "zeta06.example.com", "zeta08.example.com"} {
			if !slices.Contains(got, want) {
				t.Errorf("%s was not suggested next to %d other hosts", want, n)
			}
		}
	}
}

// Zones that have labels in common are set up alike, so what one has the other
// probably has too. That beats every variation of a single name.
func TestSimilarZonesComeFirst(t *testing.T) {
	hosts := []string{
		"api.eu.example.com", "login.eu.example.com", "cdn.eu.example.com", "grafana.eu.example.com",
		"api.us.example.com", "login.us.example.com", "cdn.us.example.com",
		"zoo.fun.example.com",
	}
	got := slices.DeleteFunc(Generate(hosts, "example.com", 500, nil), func(h string) bool { // the levels come first
		return slices.Contains([]string{"eu.example.com", "us.example.com", "fun.example.com"}, h)
	})
	if len(got) == 0 || got[0] != "grafana.us.example.com" {
		t.Fatalf("the first guesses are %v", got[:min(5, len(got))])
	}
}

func TestSeriesNeedEvidence(t *testing.T) {
	got := Generate([]string{"a.img.example.com", "c.img.example.com", "x.other.example.com"}, "example.com", 5000, nil)
	if !slices.Contains(got, "b.img.example.com") || !slices.Contains(got, "z.img.example.com") {
		t.Error("two letters did not suggest the others")
	}
	if slices.Contains(got, "q.other.example.com") {
		t.Error("a single letter suggested all others")
	}
}

// The levels above known hosts, and www in front of them, are worth asking
// for early.
func TestLevelsAndWWW(t *testing.T) {
	hosts := []string{"login.unit7.example.com", "www.shop.example.com", "shop.example.com", "crm.example.com"}
	got := Generate(hosts, "example.com", 100, nil)
	for _, want := range []string{"unit7.example.com", "www.crm.example.com"} {
		if i := slices.Index(got, want); i < 0 || i > 20 {
			t.Errorf("%s is guess %d", want, i)
		}
	}
}
