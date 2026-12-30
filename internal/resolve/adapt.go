package resolve

import (
	"math"
	"sync"
	"time"
)

// adapt holds what the query rate depends on.
type adapt struct {
	sync.Mutex
	sent, lost int // since the last decision
	by         map[*server]tally
	since      time.Time // of the last decision
	hold       time.Time // until then, answers to queries of an earlier, higher rate come in
	qps        float64
	limit      float64 // where answers went missing; 0 before that happened
	cuts       int
	past       int     // steps beyond limit since the last cut
	last       float64 // share that was missing when the rate was lowered, until the next decision
	usual      float64 // share that is missing at any rate
}

// tally counts the queries to one server since the last decision.
type tally struct{ sent, lost int }

const (
	window     = 200  // queries that a decision needs
	tooMany    = 0.10 // share of missing answers that lowers the rate
	few        = 0.03 // share below which it may rise
	most       = 0.30 // above this, the rate is lowered in any case
	same       = 0.70 // share of the former loss that counts as no improvement
	step       = time.Second
	climb      = 1.25 // for each step, until answers go missing for the first time
	safe       = 0.80 // up to this share of the rate where it happened, it rises as fast again
	climbAgain = 1.05 // then slower, up to that rate
	climbPast  = 1.01 // and beyond, at first
	careful    = 10   // steps beyond it after which the increase grows, because the limit was only for a while
)

// feedback adapts the query rate. Missing and refused answers usually mean that
// the network or the resolvers are overloaded, or that they limit this client,
// so the rate is halved at once. It rises step by step while answers arrive, and
// after a cut quickly to a safe distance from the rate where it had to be lowered,
// and slowly from there. Beyond the rate where that happened it is
// most careful, but if nothing goes missing for a while, the reason is gone, and
// the steps grow again. It never exceeds the configured limit.
//
// If only some resolvers lose queries, they alone have had enough. They get a
// rest, and the others go on at the same rate, see spare.
//
// Broken name servers of the target lose queries at any rate. If half the rate
// does not reduce a moderate loss, that is taken for the usual one.
func (p *Pool) feedback(s *server, lost bool, now time.Time) {
	if p.cfg.QPS <= 0 {
		return
	}
	a := &p.adapt
	a.Lock()
	defer a.Unlock()
	if now.Before(a.hold) {
		return
	}
	if a.by == nil {
		a.by = map[*server]tally{}
	}
	t := a.by[s]
	a.sent++
	t.sent++
	if lost {
		a.lost++
		t.lost++
	}
	a.by[s] = t
	if a.sent < window {
		return
	}
	took := now.Sub(a.since)
	loss := float64(a.lost) / float64(a.sent)
	if loss > few {
		loss = spare(a.by, loss, now)
	}
	a.usual = min(a.usual, loss)
	last := a.last
	a.last = 0
	switch {
	case loss-a.usual > tooMany && loss <= most && loss >= same*last && last > 0:
		a.usual, a.qps = loss, a.limit
		a.limit = 0
	case loss-a.usual > tooMany:
		a.limit, a.last = a.qps, loss
		a.qps = max(a.qps/2, float64(p.cfg.Start)/10, 1)
		a.cuts++
		a.past = 0
		a.hold = now.Add(p.cfg.Timeout)
	case took < step:
		return
	case loss-a.usual < few && float64(a.sent) >= a.qps/2*took.Seconds(): // a rate that is not used proves nothing
		by := climb
		if a.limit > 0 {
			if a.qps*climb > safe*a.limit {
				by = climbAgain
			}
			if a.qps*by > a.limit {
				a.past++
				by = min(1+(climbPast-1)*math.Pow(2, float64(max(a.past-careful, 0))/3), climb)
			}
		}
		a.qps = max(a.qps, min(a.qps*by, p.highest()))
	}
	a.sent, a.lost, a.since = 0, 0, now
	clear(a.by)
	if a.hold.After(now) {
		a.since = a.hold
	}
	p.limiter.SetRate(a.qps)
}

const (
	fewest    = 10              // queries to a server that say something about it
	firstRest = 2 * time.Second // for a server that loses queries while others do not; doubles each time
)

// spare finds servers that lose many queries while at least as many others
// answer, and gives them a rest. It returns the loss without them, or loss if
// the reason is not with single servers.
func spare(by map[*server]tally, loss float64, now time.Time) float64 {
	var bad []*server
	var rest tally
	for s, t := range by {
		if t.sent >= fewest && float64(t.lost) > tooMany*float64(t.sent) {
			bad = append(bad, s)
			continue
		}
		rest.sent += t.sent
		rest.lost += t.lost
	}
	if len(bad) == 0 || 2*len(bad) > len(by) || float64(rest.lost) > tooMany/2*float64(rest.sent) {
		return loss
	}
	for _, s := range bad {
		s.pause(now)
	}
	return float64(rest.lost) / float64(rest.sent)
}

// pause leaves s alone for a while, twice as long as the last time unless it
// did well since.
func (s *server) pause(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	since := now.Sub(s.paused)
	if since < firstRest {
		return // these are the queries that were under way when it began, or it goes on
	}
	if since > max(2*s.pausing, 4*firstRest) {
		s.pausing = 0
	}
	s.pausing = min(max(2*s.pausing, firstRest), maxRest)
	s.paused = now.Add(s.pausing)
}

// highest is the rate that must not be exceeded now.
func (p *Pool) highest() float64 {
	top := float64(p.cfg.QPS)
	if p.cfg.Each <= 0 {
		return top
	}
	n, now := 0, time.Now()
	for _, s := range p.servers {
		s.mu.Lock()
		if !s.distrusted && s.streak < restAfter && !now.Before(s.paused) {
			n++
		}
		s.mu.Unlock()
	}
	return min(top, max(float64(n*p.cfg.Each), float64(p.cfg.Start)))
}

// Rate returns the present limit in queries per second, 0 if there is none, and
// how often it was lowered because answers were missing.
func (p *Pool) Rate() (qps float64, cuts int) {
	p.adapt.Lock()
	defer p.adapt.Unlock()
	if p.cfg.QPS <= 0 {
		return 0, 0
	}
	return p.adapt.qps, p.adapt.cuts
}
