package resolve

import (
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/testdns"
)

// Load balancers with many addresses give invented names an address that no
// probe has seen. Those names must not pass, and real hosts must not be lost.
func TestWildcardVariants(t *testing.T) {
	const guesses = 1000
	near := func(i int) string { return fmt.Sprintf("198.51.100.%d", i) }
	far := func(i int) string { return fmt.Sprintf("10.%d.7.7", i) }
	draw := func(n int, ip func(int) string) func(string) string {
		return func(string) string { return "A " + ip(rand.IntN(n)) }
	}
	hash := func(q string) string {
		h := fnv.New32a()
		_, _ = h.Write([]byte(q))
		return "A " + near(int(h.Sum32()%250))
	}
	tests := []struct {
		name     string
		wildcard func(name string) string // the record for an invented name
		real     map[string]string
		lost     string // a real host that cannot be told apart by DNS
		junk     int    // invented names that may pass
	}{
		{"one address", draw(1, near), map[string]string{"neighbour": "A 198.51.100.200", "elsewhere": "A 192.0.2.1", "alias": "CNAME edge.example.net."}, "", 0},
		{"4 addresses", draw(4, near), map[string]string{"neighbour": "A 198.51.100.200"}, "", 5},
		{"32 addresses", draw(32, near), map[string]string{"neighbour": "A 198.51.100.200", "elsewhere": "A 192.0.2.1", "alias": "CNAME edge.example.net."}, "", 5},
		{"250 addresses", draw(250, near), map[string]string{"neighbour": "A 198.51.100.251", "elsewhere": "A 192.0.2.1"}, "", 5},
		{"250 networks", draw(250, far), map[string]string{"elsewhere": "A 192.0.2.1"}, "", 5},
		{"fixed per name", hash, map[string]string{"elsewhere": "A 192.0.2.1", "neighbour": "A 198.51.100.251"}, "neighbour", 0},
		{"alias to a rotating balancer", func(string) string { return "CNAME lb.example.net." }, map[string]string{"alias": "CNAME edge.example.net.", "address": "A 198.51.100.3"}, "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hook := func(w dns.ResponseWriter, r *dns.Msg) bool {
				q := r.Question[0]
				label, ok := strings.CutSuffix(strings.ToLower(q.Name), ".lb.example.com.")
				if !ok {
					return false
				}
				m := new(dns.Msg).SetReply(r)
				rec := tt.real[label]
				if rec == "" {
					rec = tt.wildcard(label)
				}
				if q.Qtype == dns.TypeA || strings.HasPrefix(rec, "CNAME") {
					rr, err := dns.NewRR(q.Name + " 60 " + rec)
					if err != nil {
						t.Error(err)
					}
					m.Answer = []dns.RR{rr}
					if c, ok := rr.(*dns.CNAME); ok && q.Qtype == dns.TypeA {
						a, _ := dns.NewRR(c.Target + " 60 A " + near(rand.IntN(250)))
						m.Answer = append(m.Answer, a)
					}
				}
				_ = w.WriteMsg(m)
				return true
			}
			var servers []*testdns.Server
			for range 4 {
				servers = append(servers, testdns.Start(t, zoneText, func(s *testdns.Server) { s.SetHook(hook) }))
			}
			p := pool(t, Config{}, servers...)
			w := NewWildcards(p)
			passed := 0
			for i := range guesses {
				h := fmt.Sprintf("guess%d.lb.example.com", i)
				if !w.Match(t.Context(), h, p.Lookup(t.Context(), h, false)) {
					passed++
				}
			}
			if passed > tt.junk {
				t.Errorf("%d of %d invented names passed as real", passed, guesses)
			}
			for label := range tt.real {
				h := label + ".lb.example.com"
				if got := w.Match(t.Context(), h, p.Lookup(t.Context(), h, true)); got != (label == tt.lost) {
					t.Errorf("%s: taken for the wildcard: %v", label, got)
				}
			}
			t.Logf("%d of %d invented names passed, %.2f queries per name", passed, guesses, float64(p.queries.Load())/guesses)
		})
	}
}

// A resolver that denies every name must not hide the wildcard of a zone.
func TestLiarCannotHideAWildcard(t *testing.T) {
	const zone = `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
*.wild.example.com. A 192.0.2.77
`
	var servers []*testdns.Server
	for range 4 {
		servers = append(servers, testdns.Start(t, zone))
	}
	servers[1].SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
		return true
	})
	for i := range 200 { // a new pool each time, so that the liar is not known yet
		p := pool(t, Config{}, servers...)
		if !NewWildcards(p).IsWildcard(t.Context(), "wild.example.com") {
			t.Fatalf("run %d: the wildcard was missed", i)
		}
	}
}

func TestAliasTargetContainsTheLabelByChance(t *testing.T) {
	const zone = `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
*.cust.example.com. CNAME balancer.cdn-lab.example.com.
balancer.cdn-lab.example.com. A 192.0.2.9
`
	p := pool(t, Config{}, testdns.Start(t, zone), testdns.Start(t, zone))
	w := NewWildcards(p)
	if a := p.Lookup(t.Context(), "lab.cust.example.com", true); !w.Match(t.Context(), "lab.cust.example.com", a) {
		t.Errorf("a wildcard answer passed as a host: %+v", a)
	}
}

// While the liar is not known yet, its denials must not make a steady host
// look like a name with changing answers.
func TestDenialIsNoOtherAddress(t *testing.T) {
	var servers []*testdns.Server
	for i := range 4 {
		servers = append(servers, testdns.Start(t, "example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60\nreal.example.com. A 192.0.2.5\n"))
		if i == 3 {
			servers[i].SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
				_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
				return true
			})
		}
	}
	p := pool(t, Config{}, servers...)
	w := NewWildcards(p)
	for range 50 {
		a := p.Lookup(t.Context(), "real.example.com", true)
		if a.Status == model.Live && !w.steady(t.Context(), "real.example.com", a) {
			t.Fatal("a steady host looked unsteady")
		}
	}
}

// With a liar among four resolvers only two others can confirm an address, and
// two can agree by chance. Such a host must not count as certain. With one more
// honest resolver it does.
func TestFewOpinionsAreNoCertainty(t *testing.T) {
	const zone = "example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60\n"
	for _, tt := range []struct {
		resolvers int
		want      Verdict
	}{{4, Weak}, {5, Own}} {
		var servers []*testdns.Server
		for i := range tt.resolvers {
			servers = append(servers, testdns.Start(t, zone, func(s *testdns.Server) {
				s.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
					q := r.Question[0]
					if i == 0 || !strings.HasSuffix(q.Name, ".lb.example.com.") {
						_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
						return true
					}
					m := new(dns.Msg).SetReply(r)
					if q.Qtype == dns.TypeA {
						ip := "198.51.100.7"
						if q.Name != "real.lb.example.com." {
							ip = fmt.Sprintf("198.51.100.%d", 10+rand.IntN(240)) // never that of the real host
						}
						rr, _ := dns.NewRR(q.Name + " 60 A " + ip)
						m.Answer = []dns.RR{rr}
					}
					_ = w.WriteMsg(m)
					return true
				})
			}))
		}
		const host = "real.lb.example.com"
		a := Answer{Status: model.Live, A: []string{"198.51.100.7"}}
		var got Verdict
		for range 3 { // a lost packet can cost an opinion, but never the host
			p := pool(t, Config{}, servers...)
			a.from = p.servers[1]
			if got = NewWildcards(p).Judge(t.Context(), host, a); got == tt.want || got == Same {
				break
			}
		}
		if got != tt.want {
			t.Errorf("%d resolvers, one of them lying: verdict %d, want %d", tt.resolvers, got, tt.want)
		}
	}
}
