package engine

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/testdns"
)

// ask replaces the resolvers of s.
func (s *setup) ask(t *testing.T, servers ...*testdns.Server) {
	t.Helper()
	var addrs []string
	for _, x := range servers {
		addrs = append(addrs, x.Addr)
	}
	p, err := resolve.NewPool(resolve.Config{Servers: addrs, Timeout: s.Options.DNSTimeout, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	s.Pool, s.dns = p, servers
}

func rcode(code int, match func(name string) bool) testdns.Hook {
	return func(w dns.ResponseWriter, r *dns.Msg) bool {
		if !match(strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")) {
			return false
		}
		_ = w.WriteMsg(new(dns.Msg).SetRcode(r, code))
		return true
	}
}

func TestOneLyingResolverHidesNothing(t *testing.T) {
	zone := zoneText
	var list []string
	for i := range 300 {
		zone += fmt.Sprintf("h%d.example.com. A 192.0.2.50\n", i)
		list = append(list, fmt.Sprintf("h%d.example.com", i))
	}
	s := newEngine(t, func(o *config.Options) { o.Brute = true }, src("one", source.PDNS, list...))
	var d []*testdns.Server
	for range 4 {
		d = append(d, testdns.Start(t, zone))
	}
	d[3].SetHook(rcode(dns.RcodeNameError, func(n string) bool { return n != "example.com" }))
	s.ask(t, d...)
	r := s.scan(t)
	n := 0
	for _, h := range hostNames(r) {
		if strings.HasPrefix(h, "h") {
			n++
		}
	}
	if n != 300 {
		t.Errorf("%d of 300 real hosts reported", n)
	}
	if find(r, "vpn.example.com") == nil {
		t.Error("the word list did not find vpn")
	}
	// The pool prefers fast servers, so the liar may have been asked too rarely.
	if d[3].Queries.Load() > 100 && !slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, d[3].Addr) }) {
		t.Errorf("no warning about the liar: %q", r.Warnings)
	}
}

// Nothing is known about a zone whose name servers do not answer the probes.
func TestSilentWildcardProbesProveNothing(t *testing.T) {
	invented := func(n string) bool {
		l, ok := strings.CutSuffix(n, ".wild.example.com")
		return ok && len(l) == 14 // the length of a random label
	}
	s := newEngine(t, func(o *config.Options) { o.Brute, o.Recursive = true, true }, src("one", source.PDNS, "junk.wild.example.com"))
	s.Words = []string{"junk1", "junk2", "junk3"}
	for _, d := range s.dns {
		d.SetHook(rcode(dns.RcodeServerFailure, invented))
	}
	r := s.scan(t)
	for _, n := range []string{"junk1", "junk2", "junk3"} {
		if find(r, n+".wild.example.com") != nil {
			t.Errorf("the guess %s passed without a test for a wildcard", n)
		}
	}
	h := find(r, "junk.wild.example.com")
	if h == nil || h.Confidence != "unverified" {
		t.Errorf("the name from a source: %+v", h)
	}
}

func TestAnswersNameMoreHosts(t *testing.T) {
	const zone = zoneText + `
blog.example.com. CNAME origin-x9.example.com.
origin-x9.example.com. CNAME origin-x8.example.com.
origin-x8.example.com. A 192.0.2.60
www.example.com. MX 5 mx-q7.example.com.
mx-q7.example.com. A 192.0.2.61
`
	s := newEngine(t, func(o *config.Options) { o.Brute, o.Records = true, true })
	s.Words = []string{"blog", "www"}
	s.ask(t, testdns.Start(t, zone), testdns.Start(t, zone))
	r := s.scan(t)
	for _, n := range []string{"blog", "origin-x9", "origin-x8", "mx-q7"} {
		if find(r, n+".example.com") == nil {
			t.Errorf("%s is missing", n)
		}
	}
}

func TestUnansweredGuessesAreRepeated(t *testing.T) {
	var asked atomic.Int64
	var down atomic.Bool
	down.Store(true)
	s := newEngine(t, func(o *config.Options) { o.Brute = true })
	s.Words = []string{"vpn", "mail2"}
	for _, d := range s.dns {
		d.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
			n := r.Question[0].Name
			if n == "mail2.example.com." || n == "vpn.example.com." && asked.Add(1) <= 2 {
				_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeServerFailure))
				return true
			}
			return false
		})
	}
	r := s.scan(t)
	if find(r, "vpn.example.com") == nil {
		t.Error("vpn was given up after one failure")
	}
	if !slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.HasPrefix(w, "1 guess could not be checked") }) {
		t.Errorf("the unanswered guess is not mentioned: %q", r.Warnings)
	}
}

func TestZoneThatHasEveryNameIsNoTree(t *testing.T) {
	s := newEngine(t, func(o *config.Options) { o.Brute, o.Recursive = true, true })
	s.Words = nil
	for i := range 50 {
		s.Words = append(s.Words, fmt.Sprintf("word%d", i))
	}
	for _, d := range s.dns {
		d.SetHook(rcode(dns.RcodeSuccess, func(n string) bool { return n != "example.com" }))
	}
	if q := s.scan(t).Stats.DNSQueries; q > 200 {
		t.Errorf("%d queries for 50 guesses", q)
	}
}

func TestDelegatedZonesAreChecked(t *testing.T) {
	const zone = zoneText + `
corp.example.com. NS ns1.example.com.
www.corp.example.com. A 192.0.2.70
_sip._tcp.corp.example.com. SRV 0 0 5060 pbx-z9.corp.example.com.
pbx-z9.corp.example.com. A 192.0.2.71
www.plain.example.com. A 192.0.2.72
_sip._tcp.plain.example.com. SRV 0 0 5060 pbx-z8.plain.example.com.
pbx-z8.plain.example.com. A 192.0.2.73
`
	for _, active := range []bool{true, false} {
		s := newEngine(t, func(o *config.Options) { o.ZoneChecks = active }, src("one", source.PDNS, "www.corp.example.com", "www.plain.example.com"))
		s.ask(t, testdns.Start(t, zone), testdns.Start(t, zone))
		r := s.scan(t)
		if got := find(r, "pbx-z9.corp.example.com") != nil; got != active {
			t.Errorf("with zone checks %v, the host of the delegated zone was found: %v", active, got)
		}
		if find(r, "pbx-z8.plain.example.com") != nil {
			t.Error("a part of the main zone was treated as a zone of its own")
		}
	}
}
