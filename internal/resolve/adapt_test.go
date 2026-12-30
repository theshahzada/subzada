package resolve

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/testdns"
)

// throttled sends queries at the pool's own rate for a while in simulated time.
// Of those beyond capacity per second, none is answered. It returns the share
// that was lost.
func throttled(p *Pool, now *time.Time, d time.Duration, capacity func(time.Duration) float64) float64 {
	const tick = 10 * time.Millisecond
	type past struct {
		at  time.Time
		bad int
	}
	var sent, lost int
	var due, room float64
	var late []past // a missing answer is noticed only after the time limit
	for t := time.Duration(0); t < d; t += tick {
		*now = now.Add(tick)
		qps, _ := p.Rate()
		due += qps * tick.Seconds()
		room = min(room+capacity(t)*tick.Seconds(), capacity(t)/10)
		n := int(due)
		due -= float64(n)
		good := min(n, int(room))
		room -= float64(good)
		sent, lost = sent+n, lost+n-good
		for range good {
			p.feedback(nil, false, *now)
		}
		late = append(late, past{at: now.Add(p.cfg.Timeout), bad: n - good})
		for len(late) > 0 && !late[0].at.After(*now) {
			for range late[0].bad {
				p.feedback(nil, true, *now)
			}
			late = late[1:]
		}
	}
	return float64(lost) / float64(sent)
}

func TestRateRisesOnlyWhileAnswersArrive(t *testing.T) {
	p := pool(t, Config{QPS: 1500, Start: 300, Timeout: 2 * time.Second}, testdns.Start(t, zoneText))
	now := time.Now()
	p.adapt.since = now
	if q, _ := p.Rate(); q != 300 {
		t.Fatalf("it starts at %v, want 300", q)
	}
	steady := func(c float64) func(time.Duration) float64 { return func(time.Duration) float64 { return c } }
	throttled(p, &now, 15*time.Second, steady(1e9))
	if q, cuts := p.Rate(); q != 1500 || cuts != 0 {
		t.Errorf("without a loss it is at %v after %d cuts, want exactly the limit of 1500", q, cuts)
	}
	// Now the resolvers answer no more than 600 a second.
	throttled(p, &now, 20*time.Second, steady(600))
	if q, cuts := p.Rate(); q > 750 || q < 250 || cuts == 0 || cuts > 4 {
		t.Errorf("at a capacity of 600 the rate is %v after %d cuts", q, cuts)
	}
	if loss := throttled(p, &now, 2*time.Minute, steady(600)); loss > 0.08 {
		t.Errorf("it keeps losing %.1f %% of the queries", 100*loss)
	}
	// They recover.
	throttled(p, &now, 3*time.Minute, steady(1e9))
	if q, _ := p.Rate(); q != 1500 {
		t.Errorf("it recovered to %v, want 1500", q)
	}
}

// A connection that fails for some seconds says nothing about the rate that
// it bears afterwards.
func TestRateRecoversFromAnOutage(t *testing.T) {
	p := pool(t, Config{QPS: 1500, Start: 300, Timeout: 2 * time.Second}, testdns.Start(t, zoneText))
	now := time.Now()
	p.adapt.since = now
	throttled(p, &now, 15*time.Second, func(time.Duration) float64 { return 1e9 })
	throttled(p, &now, 10*time.Second, func(time.Duration) float64 { return 0 })
	low, _ := p.Rate()
	if low > 400 {
		t.Errorf("during the outage the rate is %v", low)
	}
	took := 0
	for q := low; q < 1000 && took < 600; took++ {
		throttled(p, &now, time.Second, func(time.Duration) float64 { return 1e9 })
		q, _ = p.Rate()
	}
	t.Logf("from %.0f back to 1000 in %d seconds", low, took)
	if took > 60 {
		t.Errorf("it took %d seconds to recover from %.0f", took, low)
	}
}

func TestRateFloorAndUnusedRate(t *testing.T) {
	p := pool(t, Config{QPS: 1500, Start: 300, Timeout: time.Second}, testdns.Start(t, zoneText))
	now := time.Now()
	p.adapt.since = now
	for range 20_000 { // 20 queries a second say nothing about 300
		now = now.Add(50 * time.Millisecond)
		p.feedback(nil, false, now)
	}
	if q, _ := p.Rate(); q != 300 {
		t.Errorf("an unused rate went to %v", q)
	}
	for range 5000 {
		now = now.Add(20 * time.Millisecond)
		p.feedback(nil, true, now)
	}
	if q, _ := p.Rate(); q != 30 {
		t.Errorf("without any answer the rate is %v, want 30", q)
	}
	// A conservative limit is never exceeded, not even with a higher start.
	p = pool(t, Config{QPS: 50, Start: 300}, testdns.Start(t, zoneText))
	now = time.Now()
	throttled(p, &now, time.Minute, func(time.Duration) float64 { return 1e9 })
	if q, _ := p.Rate(); q != 50 {
		t.Errorf("the limit of 50 became %v", q)
	}
}

// Some targets have broken name servers, which lose queries at any rate.
// Being slow does not help then.
func TestLossThatDoesNotDependOnTheRate(t *testing.T) {
	p := pool(t, Config{QPS: 1500, Start: 300, Timeout: time.Second}, testdns.Start(t, zoneText))
	now := time.Now()
	p.adapt.since = now
	feed := func(d time.Duration, every int) {
		sent := 0
		for end := now.Add(d); now.Before(end); sent++ {
			q, _ := p.Rate()
			now = now.Add(time.Duration(float64(time.Second) / q))
			p.feedback(nil, sent%every == 0, now)
		}
	}
	feed(time.Minute, 6)
	if q, cuts := p.Rate(); q < 1000 || cuts > 2 {
		t.Errorf("with a constant loss of 17 %% the rate is %v after %d cuts", q, cuts)
	}
	feed(20*time.Second, 2) // now the resolvers have had enough as well
	if q, _ := p.Rate(); q > 200 {
		t.Errorf("with a loss of 50 %% the rate is %v", q)
	}
}

func TestRateDependsOnUsableServers(t *testing.T) {
	p := pool(t, Config{QPS: 1500, Start: 300, Each: 200}, testdns.Start(t, zoneText), testdns.Start(t, zoneText), testdns.Start(t, zoneText))
	if h := p.highest(); h != 600 {
		t.Errorf("three servers allow %v, want 600", h)
	}
	for range restAfter {
		p.servers[0].failed(time.Now())
		p.servers[1].failed(time.Now())
	}
	if h := p.highest(); h != 300 {
		t.Errorf("one server allows %v, want 300", h)
	}
}

// limited is a real resolver that drops what exceeds its limit.
func limited(t *testing.T, perSecond int) (addr string, dropped *atomic.Int64) {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dropped = new(atomic.Int64)
	var mu sync.Mutex
	room, last := 0.0, time.Now()
	s := &dns.Server{PacketConn: c, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		now := time.Now()
		room = min(room+now.Sub(last).Seconds()*float64(perSecond), float64(perSecond)/5)
		last = now
		ok := room >= 1
		if ok {
			room--
		}
		mu.Unlock()
		if !ok {
			dropped.Add(1)
			return
		}
		m := new(dns.Msg).SetReply(r)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(192, 0, 2, 1)}}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = s.ActivateAndServe() }()
	t.Cleanup(func() { _ = s.Shutdown() })
	return c.LocalAddr().String(), dropped
}

// One resolver of three limits its clients. The others take over, and no name
// is lost.
func TestThrottlingResolverGetsLess(t *testing.T) {
	slow, dropped := limited(t, 100)
	a, _ := limited(t, 1e6)
	b, _ := limited(t, 1e6)
	p, err := NewPool(Config{Servers: []string{slow, a, b}, QPS: 3000, Start: 1500, Timeout: 200 * time.Millisecond, Retries: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	var failed atomic.Int64
	var wg sync.WaitGroup
	next := make(chan int)
	for range 200 {
		wg.Go(func() {
			for i := range next {
				if len(p.Lookup(t.Context(), fmt.Sprintf("h%d.example.com", i), false).A) == 0 {
					failed.Add(1)
				}
			}
		})
	}
	const n = 5000
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
	if f := failed.Load(); f > 0 {
		t.Errorf("%d of %d names got no answer", f, n)
	}
	if d := dropped.Load(); d > n/20 {
		t.Errorf("the limited resolver still had to drop %d of %d queries", d, n)
	}
}

// Two resolvers of eight lose queries. They get a rest, and the others keep the
// rate. If most of them lose queries, it is lowered for all.
func TestOnlyStrugglingServersRest(t *testing.T) {
	run := func(bad int) (p *Pool, now time.Time) {
		var servers []*testdns.Server
		for range 8 {
			servers = append(servers, testdns.Start(t, zoneText))
		}
		p = pool(t, Config{QPS: 1500, Start: 1500, Timeout: time.Second}, servers...)
		now = time.Now()
		p.adapt.since = now
		for i := range 10_000 {
			now = now.Add(time.Second / 1500)
			n := i % 8
			p.feedback(p.servers[n], n < bad && i/8%3 == 0, now)
		}
		return p, now
	}
	p, now := run(2)
	if q, cuts := p.Rate(); q != 1500 || cuts != 0 {
		t.Errorf("two bad servers: the rate is %v after %d cuts", q, cuts)
	}
	for i, s := range p.servers {
		s.paused = s.paused.Add(time.Second)
		if ok, _ := s.available(now); ok != (i >= 2) {
			t.Errorf("server %d: available %v", i, ok)
		}
	}
	p, _ = run(6)
	if q, cuts := p.Rate(); cuts == 0 { // it may rise again, because this loss does not depend on it
		t.Errorf("six bad servers: the rate is %v after %d cuts", q, cuts)
	}
}

func TestPausesGrowAndEnd(t *testing.T) {
	s, now := &server{}, time.Now()
	for _, want := range []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second} {
		s.pause(now)
		if d := s.paused.Sub(now); d != want {
			t.Errorf("it rests for %v, want %v", d, want)
		}
		s.pause(now.Add(want / 2)) // late losses change nothing
		now = now.Add(want + firstRest)
		if ok, _ := s.available(now); !ok {
			t.Error("the rest does not end")
		}
	}
	now = now.Add(time.Minute)
	if s.pause(now); s.paused.Sub(now) != firstRest {
		t.Errorf("after a good minute it rests for %v", s.paused.Sub(now))
	}
}
