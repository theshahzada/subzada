package resolve

import (
	"hash/fnv"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/testdns"
)

// A load balancer that gives every name a fixed address of its pool: addresses
// and their stability look the same for real and invented names.
func fixedPerName(signed bool, real map[string][]string) testdns.Hook {
	return func(w dns.ResponseWriter, r *dns.Msg) bool {
		q := r.Question[0]
		label, ok := strings.CutSuffix(strings.ToLower(q.Name), ".lb.example.com.")
		if !ok || strings.Contains(label, ".") {
			return false
		}
		h := fnv.New32a()
		_, _ = h.Write([]byte(label))
		pool := "A 198.51.100." + string(rune('1'+h.Sum32()%9))
		records, own := real[label]
		if !own {
			records = []string{pool, `TXT "edge"`}
		}
		m := new(dns.Msg).SetReply(r)
		for _, rec := range records {
			if rec == "pool" {
				rec = pool
			}
			rr, err := dns.NewRR(q.Name + " 60 " + rec)
			if err != nil {
				panic(err)
			}
			if rr.Header().Rrtype != q.Qtype {
				continue
			}
			m.Answer = append(m.Answer, rr)
			if o := r.IsEdns0(); signed && o != nil && o.Do() {
				labels := uint8(4)
				if !own {
					labels = 3
				}
				m.Answer = append(m.Answer, &dns.RRSIG{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 60},
					TypeCovered: q.Qtype, Algorithm: 13, Labels: labels, OrigTtl: 60, SignerName: "example.com.", Signature: "AAAA"})
			}
		}
		_ = w.WriteMsg(m)
		return true
	}
}

func TestOwnRecord(t *testing.T) {
	real := map[string][]string{
		"plain": {"pool", `TXT "edge"`}, // has the same types as invented names
		"mail":  {"pool", `TXT "edge"`, "MX 10 mx.example.net."},
		"bare":  {"pool"},
	}
	for _, tt := range []struct {
		name     string
		signed   bool
		thorough bool
		want     map[string]bool
	}{
		{"types", false, true, map[string]bool{"plain": false, "mail": true, "bare": true, "nobody": false}},
		{"types cost too much for guesses", false, false, map[string]bool{"plain": false, "mail": false, "bare": false, "nobody": false}},
		{"signatures", true, false, map[string]bool{"plain": true, "mail": true, "bare": true, "nobody": false}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var servers []*testdns.Server
			for range 3 {
				servers = append(servers, testdns.Start(t, zoneText, func(s *testdns.Server) { s.SetHook(fixedPerName(tt.signed, real)) }))
			}
			p := pool(t, Config{}, servers...)
			w := NewWildcards(p)
			for label, want := range tt.want {
				h := label + ".lb.example.com"
				a := p.Lookup(t.Context(), h, true)
				if !w.Match(t.Context(), h, a) {
					t.Fatalf("%s: addresses alone told it apart, so the test shows nothing", label)
				}
				if got := w.OwnRecord(t.Context(), h, "lb.example.com", a, tt.thorough); got != want {
					t.Errorf("%s: %v, want %v", label, got, want)
				}
			}
		})
	}
}

// A single resolver that drops a type of record must not make invented names real.
func TestOwnRecordNeedsTwoWitnesses(t *testing.T) {
	honest := fixedPerName(false, nil)
	var servers []*testdns.Server
	for range 4 {
		servers = append(servers, testdns.Start(t, zoneText, func(s *testdns.Server) { s.SetHook(honest) }))
	}
	p := pool(t, Config{}, servers...)
	w := NewWildcards(p)
	if !w.IsWildcard(t.Context(), "lb.example.com") || w.OwnRecord(t.Context(), "x0.lb.example.com", "lb.example.com", Answer{}, true) {
		t.Fatal("the zone is not as expected")
	}
	servers[2].SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
		if r.Question[0].Qtype == dns.TypeTXT {
			_ = w.WriteMsg(new(dns.Msg).SetReply(r))
			return true
		}
		return honest(w, r)
	})
	for i := range 200 {
		if h := randomLabel() + ".lb.example.com"; w.OwnRecord(t.Context(), h, "lb.example.com", Answer{}, true) {
			t.Fatalf("name %d passed because of one resolver", i)
		}
	}
}

// Thousands of invented names from a certificate must not cost three queries each.
func TestOwnRecordGivesUp(t *testing.T) {
	d := testdns.Start(t, zoneText, func(s *testdns.Server) { s.SetHook(fixedPerName(false, nil)) })
	p := pool(t, Config{}, d)
	w := NewWildcards(p)
	w.IsWildcard(t.Context(), "lb.example.com")
	before := p.queries.Load()
	for range 1000 {
		w.OwnRecord(t.Context(), randomLabel()+".lb.example.com", "lb.example.com", Answer{}, true)
	}
	if n := p.queries.Load() - before; n > 3*shapeTries+20 {
		t.Errorf("%d queries", n)
	}
}
