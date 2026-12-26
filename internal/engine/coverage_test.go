package engine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/source"
)

func TestNumberedSeriesAreNotBelieved(t *testing.T) {
	many := []string{"shop1.wild.example.com", "shop2.wild.example.com"}
	for i := range maxSeries + 5 {
		many = append(many, fmt.Sprintf("host%d.wild.example.com", i))
	}
	e := newEngine(t, nil, src("ct", source.CT, many...))
	r := e.scan(t)
	if find(r, "host3.wild.example.com") != nil || find(r, "shop1.wild.example.com") == nil {
		t.Errorf("%v", hostNames(r))
	}
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "numbered names") {
		t.Errorf("%q", r.Warnings)
	}
}

// The rest of a very long series is not worth a query each, but one real host
// among the first keeps every name of the series in the check.
func TestLongSeriesAreNotAllChecked(t *testing.T) {
	var many []string
	for i := range 3000 {
		many = append(many, fmt.Sprintf("host%d.wild.example.com", i))
	}
	r := newEngine(t, nil, src("ct", source.CT, many...)).scan(t)
	if r.Stats.DNSQueries > 1500 || r.Stats.Wildcard != 3000 || find(r, "host2999.wild.example.com") != nil {
		t.Errorf("%d queries, %d wildcard", r.Stats.DNSQueries, r.Stats.Wildcard)
	}
	s := &scan{hosts: map[string]*host{"web9.example.com": {}}, series: map[string]int{"web#.example.com": -1}}
	if s.pointless("web9.example.com") {
		t.Error("a series with a real host was given up")
	}
}

func TestFailureOfEverySourceIsAWarning(t *testing.T) {
	down := source.New(source.Info{Name: "down", Rate: 10000}, func(context.Context, *source.Query) error { return errors.New("down") })
	if r := newEngine(t, nil, down).scan(t); len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "every source failed") {
		t.Errorf("%q", r.Warnings)
	}
	if r := newEngine(t, nil, down, src("up", source.PDNS)).scan(t); len(r.Warnings) != 0 {
		t.Errorf("one source worked: %q", r.Warnings)
	}
}

func TestCoverage(t *testing.T) {
	passive := map[string]bool{"a": true, "b": true, "c": true}
	host := func(sources ...string) *model.Host { return &model.Host{Status: model.Live, Sources: sources} }
	hosts := []*model.Host{host("a"), host("b"), host("c"), host("a", "bruteforce"), host("a", "b"), host("a", "b", "c"), host("bruteforce"),
		{Status: model.Dead, Sources: []string{"a"}}, {Status: model.NoAddress, Sources: []string{"b"}}}
	// 6 observed, 4 by one source, 1 by two: 6 + 2/3 * 4*3/(2*2) = 8
	if c := coverage(hosts, passive); c == nil || *c != (model.Coverage{Observed: 6, Estimated: 8, Sources: 3, Once: 4, Twice: 1}) {
		t.Errorf("%+v", c)
	}
	if c := coverage(hosts[:4], passive); c != nil {
		t.Errorf("an estimate from too few hosts: %+v", c)
	}
}

// Six independent sources that each know a third of 300 hosts miss about 26.
// The estimate must recover most of them without inventing many.
func TestCoverageOnSimulatedSources(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	passive := map[string]bool{}
	for i := range 6 {
		passive[fmt.Sprint(i)] = true
	}
	total := 0
	const rounds = 200
	for range rounds {
		var hosts []*model.Host
		for range 300 {
			h := &model.Host{Status: model.Live}
			for s := range passive {
				if rng.Float64() < 1.0/3 {
					h.Sources = append(h.Sources, s)
				}
			}
			hosts = append(hosts, h)
		}
		total += coverage(hosts, passive).Estimated
	}
	if mean := float64(total) / rounds; mean < 292 || mean > 308 {
		t.Errorf("mean estimate %.1f for 300 hosts", mean)
	}
}
