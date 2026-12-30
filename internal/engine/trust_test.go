package engine

import (
	"fmt"
	"hash/fnv"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/store"
	"github.com/theshahzada/subzada/internal/testdns"
)

// One resolver that invents an address for some names, for example to show a
// block page, must not make old names of a source look alive.
func TestOneResolverAloneConfirmsNothing(t *testing.T) {
	var list []string
	for i := range 200 {
		list = append(list, fmt.Sprintf("ghost%d.example.com", i))
	}
	s := newEngine(t, nil, src("one", source.PDNS, append(list, "www.example.com")...))
	var d []*testdns.Server
	for range 4 {
		d = append(d, testdns.Start(t, zoneText))
	}
	d[2].SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
		if !strings.HasPrefix(r.Question[0].Name, "ghost") {
			return false
		}
		m := new(dns.Msg).SetReply(r)
		if r.Question[0].Qtype == dns.TypeA {
			rr, _ := dns.NewRR(r.Question[0].Name + " 60 A 203.0.113.9")
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
		return true
	})
	s.ask(t, d...)
	r := s.scan(t)
	n := 0
	for _, h := range r.Hosts {
		if strings.HasPrefix(h.Name, "ghost") {
			n++
		}
	}
	if n > 0 {
		t.Errorf("%d of 200 names that do not exist were reported", n)
	}
	if find(r, "www.example.com") == nil {
		t.Error("www is missing")
	}
}

// A guess is asked for once, so a resolver that denies real hosts would hide
// some of them. Few guesses hit in practice, so it is not found out by the way.
func TestLyingResolverHidesNoGuess(t *testing.T) {
	for _, tt := range []struct{ share, known, least int }{{1, 20, 40}, {1, 3, 40}, {4, 20, 38}, {4, 3, 30}} { // it denies one in share names; the last case leaves more to chance
		zone := zoneText
		var words, known []string
		for i := range 2000 {
			words = append(words, fmt.Sprintf("q%d", i))
			if i%50 == 0 {
				zone += fmt.Sprintf("q%d.example.com. A 192.0.2.50\n", i)
			}
		}
		for i := range tt.known {
			zone += fmt.Sprintf("k%d.example.com. A 192.0.2.51\n", i)
			known = append(known, fmt.Sprintf("k%d.example.com", i))
		}
		s := newEngine(t, func(o *config.Options) { o.Brute = true }, src("one", source.PDNS, known...))
		s.Words = words
		var d []*testdns.Server
		for range 4 {
			d = append(d, testdns.Start(t, zone))
		}
		d[1].SetHook(rcode(dns.RcodeNameError, func(n string) bool {
			h := fnv.New32a()
			_, _ = h.Write([]byte(n))
			return n != "example.com" && int(h.Sum32()>>8)%tt.share == 0
		}))
		s.ask(t, d...)
		r := s.scan(t)
		n := 0
		for _, h := range hostNames(r) {
			if strings.HasPrefix(h, "q") {
				n++
			}
		}
		t.Logf("denies one in %d, %d known: %d of 40 guesses found, %d queries", tt.share, tt.known, n, r.Stats.DNSQueries)
		if n < tt.least {
			t.Errorf("only %d of 40 real hosts were found by guessing", n)
		}
	}
}

// History is no other source: what only one source names stays its merit.
func TestUniqueNamesInALaterScan(t *testing.T) {
	s := newEngine(t, nil, src("one", source.PDNS, "www.example.com"))
	s.Store = store.Open(t.TempDir(), 5)
	for i := range 2 {
		for _, r := range s.scan(t).Sources {
			if r.Name == "one" && r.Unique != 1 {
				t.Errorf("scan %d: %d unique names, want 1", i+1, r.Unique)
			}
		}
	}
}
