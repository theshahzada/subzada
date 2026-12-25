package resolve

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/testdns"
)

const zoneText = `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
example.com. A 192.0.2.1
example.com. NS ns1.example.com.
example.com. MX 10 mail.example.com.
example.com. TXT "v=spf1 include:spf.example.com" " -all"
ns1.example.com. A 127.0.0.1
www.example.com. CNAME web.example.com.
web.example.com. CNAME edge.example.net.
edge.example.net. A 192.0.2.10
edge.example.net. A 192.0.2.9
edge.example.net. AAAA 2001:db8::1
six.example.com. AAAA 2001:db8::6
gone.example.com. CNAME missing.example.net.
mail.example.com. A 192.0.2.3
deep.node.example.com. A 192.0.2.4
*.wild.example.com. A 198.51.100.7
real.wild.example.com. A 192.0.2.50
same.wild.example.com. A 198.51.100.7
*.alias.example.com. CNAME pool.example.net.
own.alias.example.com. CNAME other.example.net.
pool.example.net. A 198.51.100.8
other.example.net. A 198.51.100.8
_sip._tcp.example.com. SRV 1 2 5060 sip.example.com.
sip.example.com. A 192.0.2.5
`

func pool(t testing.TB, cfg Config, servers ...*testdns.Server) *Pool {
	t.Helper()
	for _, s := range servers {
		cfg.Servers = append(cfg.Servers, s.Addr)
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 500 * time.Millisecond
	}
	p, err := NewPool(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

func TestLookup(t *testing.T) {
	p := pool(t, Config{}, testdns.Start(t, zoneText))
	for _, c := range []struct {
		host   string
		status model.Status
		addrs  []string
		cname  []string
	}{
		{"example.com", model.Live, []string{"192.0.2.1"}, nil},
		{"www.example.com", model.Live, []string{"192.0.2.10", "192.0.2.9", "2001:db8::1"}, []string{"web.example.com", "edge.example.net"}},
		{"six.example.com", model.Live, []string{"2001:db8::6"}, nil},
		{"gone.example.com", model.Dangling, nil, []string{"missing.example.net"}},
		{"node.example.com", model.NoAddress, nil, nil},
		{"nope.example.com", model.Dead, nil, nil},
	} {
		a := p.Lookup(t.Context(), c.host, true)
		if a.Status != c.status || !slices.Equal(a.Addrs(), c.addrs) || !slices.Equal(a.CNAME, c.cname) {
			t.Errorf("%s: %s %v %v", c.host, a.Status, a.Addrs(), a.CNAME)
		}
	}
}

func TestLookupCostsOneQueryWhenGuessing(t *testing.T) {
	s := testdns.Start(t, zoneText)
	p := pool(t, Config{}, s)
	p.Lookup(t.Context(), "nope.example.com", false)
	p.Lookup(t.Context(), "example.com", false)
	if n := s.Queries.Load(); n != 2 {
		t.Errorf("two lookups took %d queries", n)
	}
}

func TestRecords(t *testing.T) {
	p := pool(t, Config{}, testdns.Start(t, zoneText))
	var got []string
	for _, r := range p.Records(t.Context(), "example.com", ApexTypes) {
		got = append(got, r.Type+" "+r.Value)
	}
	want := []string{"NS ns1.example.com", "MX 10 mail.example.com", "TXT v=spf1 include:spf.example.com -all",
		"SOA ns1.example.com. admin.example.com. 1 60 60 60 60"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q", got)
	}
}

// failFirst makes a server refuse or ignore every query.
func broken(rcode int) func(*testdns.Server) {
	return func(s *testdns.Server) {
		s.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
			if rcode >= 0 {
				_ = w.WriteMsg(new(dns.Msg).SetRcode(r, rcode))
			}
			return true
		})
	}
}

func TestExchangeMovesOnToAnotherServer(t *testing.T) {
	good := testdns.Start(t, zoneText)
	refuses := testdns.Start(t, zoneText, broken(dns.RcodeRefused))
	silent := testdns.Start(t, zoneText, broken(-1))
	p := pool(t, Config{Retries: 2, Timeout: 100 * time.Millisecond}, refuses, silent, good)
	for i := range 20 {
		if a := p.Lookup(t.Context(), "example.com", false); a.Status != model.Live {
			t.Fatalf("lookup %d: %s", i, a.Status)
		}
	}
	p = pool(t, Config{Retries: 1, Timeout: 50 * time.Millisecond}, refuses, silent)
	if a := p.Lookup(t.Context(), "example.com", false); a.Status != model.Failed {
		t.Errorf("without any usable server the status must be failed, not %s", a.Status)
	}
}

func TestServersThatStopAnsweringAreLeftAlone(t *testing.T) {
	var blocked atomic.Bool
	limited := func(s *testdns.Server) {
		s.SetHook(func(dns.ResponseWriter, *dns.Msg) bool { return blocked.Load() })
	}
	good := []*testdns.Server{testdns.Start(t, zoneText), testdns.Start(t, zoneText)}
	bad := []*testdns.Server{testdns.Start(t, zoneText, limited), testdns.Start(t, zoneText, limited), testdns.Start(t, zoneText, limited)}
	p := pool(t, Config{Retries: 3, Timeout: 150 * time.Millisecond}, append(good, bad...)...)
	run := func(n int) {
		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				for range n / 10 {
					if a := p.Lookup(t.Context(), "example.com", false); a.Status != model.Live {
						t.Errorf("status %s", a.Status)
					}
				}
			})
		}
		wg.Wait()
	}
	run(500)
	if _, lost := p.Counters(); lost > 5 {
		t.Errorf("%d timeouts while all servers answer", lost)
	}
	blocked.Store(true)
	run(3000)
	_, lost := p.Counters()
	if lost > 90 {
		t.Errorf("three blocked servers cost %d timeouts in 3000 queries", lost)
	}
	// They are used again after they recover.
	blocked.Store(false)
	before := bad[0].Queries.Load() + bad[1].Queries.Load() + bad[2].Queries.Load()
	for _, s := range p.servers {
		s.mu.Lock()
		s.restEnd = time.Time{}
		s.mu.Unlock()
	}
	run(500)
	if got := bad[0].Queries.Load() + bad[1].Queries.Load() + bad[2].Queries.Load() - before; got < 50 {
		t.Errorf("the recovered servers got only %d of 500 queries", got)
	}
}

// A short network outage makes every server rest at once. The ones that
// answered last are the best choice then, and none may be asked twice while
// another has not been tried.
func TestAllServersResting(t *testing.T) {
	silent := func(s *testdns.Server) {
		s.SetHook(func(dns.ResponseWriter, *dns.Msg) bool { return true })
	}
	good := testdns.Start(t, zoneText)
	p := pool(t, Config{Retries: 3, Timeout: 100 * time.Millisecond},
		good, testdns.Start(t, zoneText, silent), testdns.Start(t, zoneText, silent), testdns.Start(t, zoneText, silent))
	if _, _, err := p.Exchange(t.Context(), "example.com", dns.TypeA); err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		_, before := p.Counters()
		for _, s := range p.servers {
			s.mu.Lock()
			s.streak, s.rest, s.restEnd = restAfter, time.Minute, time.Now().Add(time.Minute)
			s.mu.Unlock()
		}
		_, s, err := p.Exchange(t.Context(), "example.com", dns.TypeA)
		if err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
		if _, lost := p.Counters(); s.addr != good.Addr || lost != before {
			t.Errorf("query %d: %d servers asked before the one that answers", i, lost-before)
		}
	}
}

func TestRestGrowsWithEachFailedTrial(t *testing.T) {
	s, now := &server{latency: 40}, time.Now()
	for range restAfter {
		s.failed(now)
	}
	for _, want := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		if ok, _ := s.available(now.Add(want*time.Second - time.Millisecond)); ok {
			t.Fatalf("available before %d s were over", want)
		}
		now = now.Add(want * time.Second)
		if ok, trial := s.available(now); !ok || !trial {
			t.Fatalf("no trial after %d s", want)
		}
		if ok, _ := s.available(now); ok {
			t.Fatal("two trials at once")
		}
		s.failed(now)
	}
}

func TestVerify(t *testing.T) {
	good := testdns.Start(t, zoneText)
	liar := testdns.Start(t, zoneText+"*. A 203.0.113.1\n*.com. A 203.0.113.1\n*.invalid. A 203.0.113.1\n")
	silent := testdns.Start(t, zoneText, broken(-1))
	p := pool(t, Config{Timeout: 150 * time.Millisecond}, good, liar, silent)
	dropped, err := p.Verify(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Servers(), []string{good.Addr}) {
		t.Errorf("kept %v, dropped %v", p.Servers(), dropped)
	}
	if !strings.Contains(dropped[liar.Addr], "invents") || dropped[silent.Addr] != "unreachable" {
		t.Errorf("reasons %v", dropped)
	}
	if _, err := pool(t, Config{Timeout: 50 * time.Millisecond}, silent).Verify(t.Context()); err == nil {
		t.Error("no usable resolver, but no error")
	}
}

func TestTruncatedAnswerIsFetchedOverTCP(t *testing.T) {
	var zone strings.Builder
	zone.WriteString("example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60\n")
	for i := range 100 {
		fmt.Fprintf(&zone, "big.example.com. A 10.0.0.%d\n", i)
	}
	s := testdns.Start(t, zone.String(), func(s *testdns.Server) {
		s.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
			if w.RemoteAddr().Network() != "udp" {
				return false
			}
			m := new(dns.Msg).SetReply(r)
			m.Truncated = true
			_ = w.WriteMsg(m)
			return true
		})
	})
	if a := pool(t, Config{}, s).Lookup(t.Context(), "big.example.com", false); len(a.A) != 100 {
		t.Errorf("got %d of 100 addresses", len(a.A))
	}
}

func TestRepliesMustMatchTheQuestion(t *testing.T) {
	// A late or forged reply with the right ID but another question must not be
	// accepted as the answer.
	s := testdns.Start(t, zoneText, func(s *testdns.Server) {
		s.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
			m := new(dns.Msg).SetReply(r)
			m.Question[0].Name = "other.example.com."
			rr, _ := dns.NewRR("other.example.com. 60 A 203.0.113.66")
			m.Answer = []dns.RR{rr}
			_ = w.WriteMsg(m)
			return false // the correct answer follows
		})
	})
	if a := pool(t, Config{}, s).Lookup(t.Context(), "example.com", false); !slices.Equal(a.A, []string{"192.0.2.1"}) {
		t.Errorf("got %v", a.A)
	}
}

func TestConfirm(t *testing.T) {
	good, stale := testdns.Start(t, zoneText), testdns.Start(t, zoneText+"ghost.example.com. A 192.0.2.66\n")
	p := pool(t, Config{}, good, stale)
	for range 30 { // whichever server answers first
		a := p.Lookup(t.Context(), "ghost.example.com", false)
		if a.Status == model.Live && p.Confirm(t.Context(), "ghost.example.com", a) {
			t.Fatal("a name that only one resolver knows was confirmed")
		}
		a = p.Lookup(t.Context(), "mail.example.com", false)
		if !p.Confirm(t.Context(), "mail.example.com", a) {
			t.Fatal("a real name was not confirmed")
		}
		a = p.Lookup(t.Context(), "gone.example.com", false)
		if a.Status != model.Dangling || !p.Confirm(t.Context(), "gone.example.com", a) {
			t.Fatalf("the dangling alias was not confirmed: %+v", a)
		}
	}
}

func TestWildcards(t *testing.T) {
	p := pool(t, Config{}, testdns.Start(t, zoneText))
	w := NewWildcards(p)
	for host, want := range map[string]bool{
		"made-up.wild.example.com":  true,
		"a.b.wild.example.com":      true, // below the wildcard, at any depth
		"same.wild.example.com":     true, // cannot be told apart by DNS alone
		"real.wild.example.com":     false,
		"made-up.alias.example.com": true,
		"own.alias.example.com":     false, // same address, but its own alias
		"mail.example.com":          false,
		"deep.node.example.com":     false,
	} {
		a := p.Lookup(t.Context(), host, true)
		if got := w.Match(t.Context(), host, a); got != want {
			t.Errorf("Match(%s) = %v, want %v", host, got, want)
		}
	}
	if !w.IsWildcard(t.Context(), "wild.example.com") || w.IsWildcard(t.Context(), "example.com") {
		t.Error("the wrong zone is a wildcard zone")
	}
	if z := w.Zones(); !slices.Contains(z, "alias.example.com") || slices.Contains(z, "example.com") {
		t.Errorf("zones %v", z)
	}
}

func TestWildcardWithRotatingPool(t *testing.T) {
	// Each answer holds one of 12 addresses, as behind a load balancer.
	var n atomic.Int64
	s := testdns.Start(t, zoneText, func(s *testdns.Server) {
		s.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
			q := r.Question[0]
			if !strings.HasSuffix(q.Name, ".lb.example.com.") || q.Name == "real.lb.example.com." {
				if q.Name != "real.lb.example.com." {
					return false
				}
			}
			m := new(dns.Msg).SetReply(r)
			if q.Qtype == dns.TypeA {
				ip := fmt.Sprintf("198.51.100.%d", n.Add(1)%12)
				if q.Name == "real.lb.example.com." {
					ip = "192.0.2.77"
				}
				rr, _ := dns.NewRR(q.Name + " 60 A " + ip)
				m.Answer = []dns.RR{rr}
			}
			_ = w.WriteMsg(m)
			return true
		})
	})
	p := pool(t, Config{}, s)
	w := NewWildcards(p)
	for i := range 60 {
		h := fmt.Sprintf("guess%d.lb.example.com", i)
		if a := p.Lookup(t.Context(), h, true); !w.Match(t.Context(), h, a) {
			t.Errorf("%s with %v passed as real", h, a.A)
		}
	}
	h := "real.lb.example.com"
	if a := p.Lookup(t.Context(), h, true); w.Match(t.Context(), h, a) {
		t.Error("a real host was taken for the wildcard")
	}
}

func anywhere(string) bool { return true }

// The owner of a zone chooses its name servers, also their addresses.
func TestTransferIsBounded(t *testing.T) {
	s := testdns.Start(t, zoneText)
	s.Transfer.Store(true)
	p := pool(t, Config{}, s)
	if got, _ := p.Transfer(t.Context(), "example.com", []string{"ns1.example.com"}, s.Port, func(string) bool { return false }); len(got) != 0 {
		t.Errorf("a forbidden address was contacted: %v", got)
	}
	defer func(n int) { maxTransfer = n }(maxTransfer)
	maxTransfer = 1
	all, _ := p.Transfer(t.Context(), "example.com", []string{"ns1.example.com"}, s.Port, anywhere)
	if len(all) == 0 {
		t.Error("nothing kept")
	}
}

func TestTransfer(t *testing.T) {
	s := testdns.Start(t, zoneText)
	p := pool(t, Config{}, s)
	if got, _ := p.Transfer(t.Context(), "example.com", []string{"ns1.example.com"}, s.Port, anywhere); len(got) != 0 {
		t.Errorf("a refused transfer gave %v", got)
	}
	s.Transfer.Store(true)
	got, from := p.Transfer(t.Context(), "example.com", []string{"ns9.example.com", "ns1.example.com"}, s.Port, anywhere)
	if from != "ns1.example.com" || !slices.Contains(got, "deep.node.example.com") || !slices.Contains(got, "sip.example.com") {
		t.Errorf("from %q: %v", from, got)
	}
}

func TestWalkNSEC(t *testing.T) {
	signed := testdns.Start(t, `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
example.com. NSEC a.example.com. A NS
a.example.com. NSEC hidden.example.com. A
hidden.example.com. NSEC z.example.com. A
z.example.com. NSEC example.com. A
`)
	got := pool(t, Config{}, signed).WalkNSEC(t.Context(), "example.com", 100)
	if !slices.Equal(got, []string{"a.example.com", "hidden.example.com", "z.example.com"}) {
		t.Errorf("got %v", got)
	}
	if got := pool(t, Config{}, testdns.Start(t, zoneText)).WalkNSEC(t.Context(), "example.com", 100); len(got) != 0 {
		t.Errorf("an unsigned zone gave %v", got)
	}
	lies := testdns.Start(t, `example.com. NSEC \000.example.com. A NS`)
	if got := pool(t, Config{}, lies).WalkNSEC(t.Context(), "example.com", 100); len(got) != 0 {
		t.Errorf("synthesized records gave %v", got)
	}
}

func TestSRV(t *testing.T) {
	services, targets := pool(t, Config{}, testdns.Start(t, zoneText)).SRV(t.Context(), "example.com")
	if !slices.Equal(services, []string{"_sip._tcp.example.com"}) || !slices.Equal(targets, []string{"sip.example.com"}) {
		t.Errorf("got %v, %v", services, targets)
	}
}

func TestRateLimitAndCancel(t *testing.T) {
	p := pool(t, Config{QPS: 100}, testdns.Start(t, zoneText))
	begin := time.Now()
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() { p.Lookup(t.Context(), fmt.Sprintf("n%d.example.com", i), false) })
	}
	wg.Wait()
	if d := time.Since(begin); d < 300*time.Millisecond {
		t.Errorf("40 queries at 100/s took only %v", d)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if a := p.Lookup(ctx, "example.com", false); a.Status != model.Failed {
		t.Errorf("a cancelled lookup gave %s", a.Status)
	}
}

func TestAdaptiveRate(t *testing.T) {
	p := pool(t, Config{QPS: 1000}, testdns.Start(t, zoneText))
	for range 1000 {
		p.feedback(true)
	}
	if low := p.adapt.qps; low > 200 || low < 100 {
		t.Errorf("after heavy loss the rate is %v, want between 100 and 200", low)
	}
	for range 10000 {
		p.feedback(false)
	}
	if p.adapt.qps != 1000 {
		t.Errorf("the rate recovered to %v, want exactly the limit of 1000", p.adapt.qps)
	}
}

func TestServerAddr(t *testing.T) {
	for in, want := range map[string]string{"1.1.1.1": "1.1.1.1:53", "1.1.1.1:5353": "1.1.1.1:5353", "::1": "[::1]:53", "[::1]:54": "[::1]:54"} {
		if got, err := ServerAddr(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "dns.google", "1.1.1"} {
		if _, err := ServerAddr(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	p := pool(b, Config{}, testdns.Start(b, zoneText), testdns.Start(b, zoneText))
	b.SetParallelism(50)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			p.Lookup(context.Background(), "example.com", false)
		}
	})
}

// BenchmarkOneSocketPerQuery is the usual way to resolve names, for comparison.
func BenchmarkOneSocketPerQuery(b *testing.B) {
	s := testdns.Start(b, zoneText)
	b.SetParallelism(50)
	b.RunParallel(func(pb *testing.PB) {
		c := &dns.Client{Timeout: time.Second}
		for pb.Next() {
			_, _, _ = c.Exchange(new(dns.Msg).SetQuestion("example.com.", dns.TypeA), s.Addr)
		}
	})
}

func TestVotesExposeALiar(t *testing.T) {
	servers := []*testdns.Server{testdns.Start(t, zoneText), testdns.Start(t, zoneText), testdns.Start(t, zoneText), testdns.Start(t, zoneText)}
	servers[2].SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
		_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
		return true
	})
	p := pool(t, Config{}, servers...)
	for range 400 {
		a := p.Lookup(t.Context(), "mail.example.com", false)
		if a.Status == model.Dead {
			a, _ = p.Vote(t.Context(), "mail.example.com", a, false)
		}
		if a.Status != model.Live {
			t.Fatalf("the liar won: %+v", a)
		}
	}
	if d := p.Distrusted(); servers[2].Queries.Load() > 100 && !slices.Equal(d, []string{servers[2].Addr}) {
		t.Errorf("distrusted: %v", d)
	}
	// What does not exist stays dead, and nobody is blamed for it.
	a := p.Lookup(t.Context(), "nothing.example.com", false)
	if b, disputed := p.Vote(t.Context(), "nothing.example.com", a, false); b.Status != model.Dead || disputed {
		t.Errorf("%+v, disputed %v", b, disputed)
	}
}
