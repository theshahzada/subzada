package engine

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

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
	if len(r.Warnings) != 1 || !strings.Contains(r.Warnings[0], "similar names") {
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

// Only sources that name the same hosts, with every name checked and nothing
// new for a while, are reason enough to stop waiting.
func TestSourcesAgree(t *testing.T) {
	e := newEngine(t, nil, src("a", source.PDNS), src("b", source.PDNS), src("c", source.CT))
	build := func(status model.Status, lists ...string) *scan {
		s := &scan{Engine: e.Engine, hosts: map[string]*host{}, lastHost: time.Now().Add(-time.Minute)}
		for i, l := range lists {
			n := fmt.Sprintf("h%d.example.com", i)
			h := &host{Host: model.Host{Name: n, Status: status}}
			for _, x := range strings.Split(l, "") {
				h.sources.add(x)
			}
			s.hosts[n] = h
		}
		return s
	}
	same := []string{"abc", "abc", "ab", "bc", "bc", "ac"}
	large := slices.Repeat([]string{"abc", "ab"}, 15)
	for _, c := range []struct {
		name string
		s    *scan
		set  func(*scan)
		want bool
	}{
		{"the same hosts", build(model.Live, same...), nil, true},
		{"a small domain with a host that one source knows", build(model.Live, append(same, "a")...), nil, false},
		{"a large domain with one", build(model.Live, append(large, "a")...), nil, true},
		{"different hosts", build(model.Live, "a", "a", "b", "b", "c", "abc"), nil, false},
		{"too few hosts", build(model.Live, "abc", "abc"), nil, false},
		{"dead names", build(model.Dead, same...), nil, false},
		{"names left to check", build(model.Live, same...), func(s *scan) { s.pending.Store(1) }, false},
		{"a new host just now", build(model.Live, same...), func(s *scan) { s.lastHost = time.Now() }, false},
	} {
		if c.set != nil {
			c.set(c.s)
		}
		if got := c.s.agreed(); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

// Sites with a host name for each language have certificates for thousands of
// combinations, which only the wildcard answers.
func TestLanguageSeriesAreNotBelieved(t *testing.T) {
	codes := []string{"de-de", "fr-fr", "es-la", "en-gb", "ja-jp", "it-it"}
	many := []string{"shop.wild.example.com", "de-de.shop.wild.example.com"}
	for _, a := range codes {
		for _, b := range codes {
			many = append(many, a+"."+b+".wild.example.com")
		}
	}
	r := newEngine(t, nil, src("ct", source.CT, many...)).scan(t)
	if find(r, "de-de.fr-fr.wild.example.com") != nil || find(r, "shop.wild.example.com") == nil || find(r, "de-de.shop.wild.example.com") == nil {
		t.Errorf("%v", hostNames(r))
	}
	for name, want := range map[string]string{
		"de-de.fr-fr.www2.example.com": "@.www#.example.com",
		"www.de-de.example.com":        "www.de-de.example.com", // only in front
		"my-app.example.com":           "my-app.example.com",
		"web12.example.com":            "web#.example.com",
	} {
		if got := pattern(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}
