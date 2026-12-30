package resolve

import (
	"math"
	"sync"
	"time"
)

// adapt holds what the query rate depends on.
type adapt struct {
	sync.Mutex
	sent, lost int       // since the last decision
	since      time.Time // of the last decision
	hold       time.Time // until then, answers to queries of an earlier, higher rate come in
	qps        float64
	limit      float64 // where answers went missing; 0 before that happened
	cuts       int
	past       int     // steps beyond limit since the last cut
	last       float64 // share that was missing when the rate was lowered, until the next decision
	usual      float64 // share that is missing at any rate
}

const (
	window     = 200  // queries that a decision needs
	tooMany    = 0.10 // share of missing answers that lowers the rate
	few        = 0.03 // share below which it may rise
	most       = 0.30 // above this, the rate is lowered in any case
	same       = 0.70 // share of the former loss that counts as no improvement
	step       = time.Second
	climb      = 1.25 // for each step, until answers go missing for the first time
	climbAgain = 1.05 // after that, up to the rate where it happened
	climbPast  = 1.01 // and beyond, at first
	careful    = 10   // steps beyond it after which the increase grows, because the limit was only for a while
)

// feedback adapts the query rate. Missing and refused answers usually mean that
// the network or the resolvers are overloaded, or that they limit this client,
// so the rate is halved at once. It rises step by step while answers arrive, and
// only slowly once it had to be lowered. Beyond the rate where that happened it is
// most careful, but if nothing goes missing for a while, the reason is gone, and
// the steps grow again. It never exceeds the configured limit.
//
// Broken name servers of the target lose queries at any rate. If half the rate
// does not reduce a moderate loss, that is taken for the usual one.
func (p *Pool) feedback(lost bool, now time.Time) {
	if p.cfg.QPS <= 0 {
		return
	}
	a := &p.adapt
	a.Lock()
	defer a.Unlock()
	if now.Before(a.hold) {
		return
	}
	a.sent++
	if lost {
		a.lost++
	}
	if a.sent < window {
		return
	}
	took := now.Sub(a.since)
	loss := float64(a.lost) / float64(a.sent)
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
			if by = climbAgain; a.qps*by > a.limit {
				a.past++
				by = min(1+(climbPast-1)*math.Pow(2, float64(max(a.past-careful, 0))/3), climb)
			}
		}
		a.qps = max(a.qps, min(a.qps*by, p.highest()))
	}
	a.sent, a.lost, a.since = 0, 0, now
	if a.hold.After(now) {
		a.since = a.hold
	}
	p.limiter.SetRate(a.qps)
}

// highest is the rate that must not be exceeded now.
func (p *Pool) highest() float64 {
	top := float64(p.cfg.QPS)
	if p.cfg.Each <= 0 {
		return top
	}
	n := 0
	for _, s := range p.servers {
		s.mu.Lock()
		if !s.distrusted && s.streak < restAfter {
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
