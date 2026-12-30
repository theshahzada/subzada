package engine

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
)

// series is a source of n names below zone that do not exist.
func series(name, zone string, n int) source.Source {
	var l []string
	for i := range n {
		l = append(l, fmt.Sprintf("h%s.%s.example.com", strings.Repeat("x", i%7)+fmt.Sprint(i), zone))
	}
	return src(name, source.PDNS, l...)
}

func queries(e *setup) int64 { return e.dns[0].Queries.Load() + e.dns[1].Queries.Load() }

func TestNamesBelowAZoneThatIsGone(t *testing.T) {
	one := func(o *config.Options) { o.DNSWorkers = 1 } // for a fixed order
	e := newEngine(t, one, series("one", "old.gone", 300))
	r := e.scan(t)
	if r.Stats.Dead != 300 || r.Stats.Skipped != 299 {
		t.Errorf("%d dead, %d of them skipped, want 300 and 299", r.Stats.Dead, r.Stats.Skipped)
	}
	if q := queries(e); q > 60 {
		t.Errorf("%d queries", q)
	}
	// The zone exists, so every name has to be asked for.
	e = newEngine(t, one, series("one", "corp", 100))
	if r := e.scan(t); r.Stats.Dead != 100 || r.Stats.Skipped != 0 {
		t.Errorf("below a zone that exists: %+v", r.Stats)
	}
}

// Some name servers deny a zone and yet answer for names below it.
func TestZoneIsDeniedButHasHosts(t *testing.T) {
	odd := func(w dns.ResponseWriter, r *dns.Msg) bool {
		n := r.Question[0].Name
		if n != "odd.example.com." {
			return false
		}
		_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
		return true
	}
	run := func(sources ...source.Source) *model.Result {
		t.Helper()
		zone := "real.odd.example.com. A 192.0.2.9\nneighbour.odd.example.com. A 192.0.2.8\n"
		e := newEngineZone(t, zone, func(o *config.Options) { o.DNSWorkers = 1 }, sources...)
		for _, d := range e.dns {
			d.SetHook(odd)
		}
		return e.scan(t)
	}
	first := "dead.odd.example.com"
	if r := run(src("one", source.PDNS, first, "real.odd.example.com")); find(r, "real.odd.example.com") != nil || r.Stats.Skipped != 1 {
		t.Errorf("the rule was not used: %+v", r.Stats)
	}
	// A second source speaks for the host, whenever it answers.
	late := source.New(source.Info{Name: "two", Category: source.CT, Rate: 10000}, func(_ context.Context, q *source.Query) error {
		time.Sleep(500 * time.Millisecond)
		q.Emit("real.odd.example.com")
		return nil
	})
	if r := run(src("one", source.PDNS, first, "real.odd.example.com"), late); find(r, "real.odd.example.com") == nil {
		t.Errorf("a host that two sources know was lost: %v", hostNames(r))
	}
	// One host exists, so the zone is not gone, and the others are asked for too.
	late = source.New(source.Info{Name: "two", Category: source.CT, Rate: 10000}, func(_ context.Context, q *source.Query) error {
		time.Sleep(500 * time.Millisecond)
		q.Emit("real.odd.example.com")
		return nil
	})
	if r := run(src("one", source.PDNS, first, "real.odd.example.com", "neighbour.odd.example.com"), late); find(r, "neighbour.odd.example.com") == nil {
		t.Errorf("the neighbour of a host that exists was lost: %v", hostNames(r))
	}
}

// An alias to something that is gone gets the same code as a name that is gone.
func TestDeadAliasIsNoDeadZone(t *testing.T) {
	e := newEngineZone(t, "sub.example.com. CNAME gone.example.net.\nreal.sub.example.com. A 192.0.2.9\n", func(o *config.Options) { o.DNSWorkers = 1 },
		src("one", source.PDNS, "dead.sub.example.com", "real.sub.example.com"))
	if r := e.scan(t); find(r, "real.sub.example.com") == nil || r.Stats.Skipped != 0 {
		t.Errorf("%v %+v", hostNames(r), r.Stats)
	}
}

// One resolver that denies everything must not hide a zone.
func TestLyingResolverHidesNoZone(t *testing.T) {
	e := newEngine(t, func(o *config.Options) { o.DNSWorkers = 1 }, src("one", source.PDNS, "x.corp.example.com", "y.corp.example.com", "a.corp.example.com", "b.corp.example.com", "c.corp.example.com"))
	var n atomic.Int64
	e.dns[0].SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
		if r.Question[0].Name != "corp.example.com." {
			return false
		}
		n.Add(1)
		_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
		return true
	})
	// Chance decides which resolver is asked, in about one of six scans this one.
	for i := 0; i < 5 || n.Load() == 0 && i < 100; i++ {
		if r := e.scan(t); find(r, "a.corp.example.com") == nil || r.Stats.Skipped != 0 {
			t.Fatalf("%v %+v", hostNames(r), r.Stats)
		}
	}
	if n.Load() == 0 {
		t.Error("the faulty resolver was never asked about the zone")
	}
}

// One certificate can name thousands of numbered hosts that only a wildcard
// answers. However many workers there are, few of them are asked for.
func TestLongWildcardSeriesIsCheap(t *testing.T) {
	var l []string
	for i := range 5000 {
		l = append(l, fmt.Sprintf("san%d.wild.example.com", i))
	}
	e := newEngine(t, func(o *config.Options) { o.DNSWorkers = 600 }, src("one", source.PDNS, l...))
	r := e.scan(t)
	if r.Stats.Wildcard != 5000 {
		t.Errorf("%+v", r.Stats)
	}
	if q := queries(e); q > 1500 {
		t.Errorf("%d queries", q)
	}
	// Real or dead series are not held back, and none is forgotten.
	l = nil
	for i := range 3000 {
		l = append(l, fmt.Sprintf("n%d.example.com", i))
	}
	e = newEngine(t, func(o *config.Options) { o.DNSWorkers = 600 }, src("one", source.PDNS, l...))
	if r := e.scan(t); r.Stats.Dead != 3000 {
		t.Errorf("%+v", r.Stats)
	}
}

// A host that a second source brings back shows that its zone has hosts, so the
// names next to it have to be asked for as well.
func TestSecondLookGoesOn(t *testing.T) {
	zone := "real.odd.example.com. A 192.0.2.9\nneighbour.odd.example.com. A 192.0.2.8\n"
	e := newEngineZone(t, zone, nil)
	scope, err := names.NewScope("example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &scan{Engine: e.Engine, root: "example.com", scope: scope, wild: resolve.NewWildcards(e.Pool), hosts: map[string]*host{},
		hints: map[string]bool{}, series: map[string]int{}, flights: map[string]*flight{}, states: map[string]zoneState{}, passiveNames: map[string]bool{"one": true, "two": true}}
	for _, n := range []string{"real.odd.example.com", "neighbour.odd.example.com"} {
		s.add(n, "one")
		s.hosts[n].skipped = true
	}
	s.add("real.odd.example.com", "two")
	s.states["odd.example.com"] = zoneGone
	s.secondLook(t.Context())
	for n, h := range s.hosts {
		if h.Status != model.Live || h.skipped {
			t.Errorf("%s: %s", n, h.Status)
		}
	}
}

// Of a whole tree that is gone, only the top is asked for.
func TestDeadTreeIsAskedForAtItsTop(t *testing.T) {
	var l []string
	for i := range 300 {
		l = append(l, fmt.Sprintf("n.a%d.b.c%d.d.gone.example.com", i, i%50))
	}
	e := newEngine(t, func(o *config.Options) { o.DNSWorkers = 1 }, src("one", source.PDNS, l...))
	if r := e.scan(t); r.Stats.Dead != 300 {
		t.Errorf("%+v", r.Stats)
	}
	if q := queries(e); q > 40 {
		t.Errorf("%d queries", q)
	}
}
