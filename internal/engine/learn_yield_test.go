package engine

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/theshahzada/subzada/internal/ai"
	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/testdns"
)

// shapedKnown and shapedHidden form a second invented zone, written before the
// measurement, in which names follow the shape {service}-{env}.{region}. It
// favours the pattern miner the way inventedHidden favours permutation, so the
// two zones are only useful together.
var shapedKnown = []string{"api-prod.eu", "web-dev.eu", "auth-prod.us", "api-staging.us", "admin-qa.eu", "status", "web-prod.ap"}

var shapedHidden = []string{
	"api-dev.eu", "web-prod.eu", "auth-dev.eu", "auth-prod.eu", "api-prod.us", "web-prod.us", "auth-staging.us",
	"api-prod.ap", "api-dev.ap", "admin-prod.eu", "admin-qa.us", "web-staging.eu", "portal-prod.eu", "status-eu", "x-legacy",
}

// TestLearnedYield measures, on both invented zones, how many hidden names
// permutation and the pattern miner find with about the same number of
// guesses. It logs the numbers and fails only if the miner finds nothing.
func TestLearnedYield(t *testing.T) {
	zones := []struct {
		name          string
		known, hidden []string
	}{{"invented", inventedKnown, inventedHidden}, {"shaped", shapedKnown, shapedHidden}}
	runs := []struct {
		name           string
		permute, learn int
	}{{"permutation", 600, 0}, {"learned patterns", 0, 600}, {"both, half each", 300, 300}}
	for _, z := range zones {
		for _, run := range runs {
			found, queries := yield(t, z.known, z.hidden, run.permute, run.learn)
			t.Logf("%-8s zone, %-17s: found %2d of %d hidden names with %4d queries", z.name, run.name, found, len(z.hidden), queries)
			if run.name == "learned patterns" && found == 0 {
				t.Errorf("the miner found nothing in the %s zone", z.name)
			}
		}
	}
}

func yield(t *testing.T, knownRel, hidden []string, permutations, learn int) (found int, queries int64) {
	t.Helper()
	var zone strings.Builder
	zone.WriteString("example.com. SOA ns1.example.com. a.example.com. 1 60 60 60 60\nexample.com. A 192.0.2.1\n")
	var known []string
	for i, n := range append(append([]string{}, knownRel...), hidden...) {
		fmt.Fprintf(&zone, "%s.example.com. A 192.0.2.%d\n", n, i+2)
	}
	for _, n := range knownRel {
		known = append(known, n+".example.com")
	}
	e := newEngine(t, func(o *config.Options) { o.Permute, o.Permutations = true, permutations }, src("one", source.PDNS, known...))
	if learn > 0 {
		e.Guessers = []Guesser{{Name: ai.OriginPatterns, Limit: learn, Generate: func(_ context.Context, k []string, root string, limit int, skip func(string) bool) ([]string, error) {
			return ai.FromPatterns(k, root, limit, skip), nil
		}}}
	}
	d := testdns.Start(t, zone.String())
	p, err := resolve.NewPool(resolve.Config{Servers: []string{d.Addr}, Timeout: e.Options.DNSTimeout, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	e.Pool = p
	r := e.scan(t)
	for _, n := range hidden {
		if find(r, n+".example.com") != nil {
			found++
		}
	}
	return found, r.Stats.DNSQueries
}
