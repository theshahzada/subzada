package engine

import (
	"math"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

// Below these numbers an estimate would be guesswork.
const (
	minSamples  = 3
	minObserved = 5
)

// passiveSources returns the names of the data sources that were asked, as
// opposed to the built-in techniques.
func (s *scan) passiveSources() map[string]bool {
	out := map[string]bool{}
	for _, x := range s.Runner.Sources() {
		out[x.Info().Name] = true
	}
	return out
}

// coverage estimates how many existing hosts the data sources know in total,
// from how much their answers overlap. This is the bias-corrected Chao2
// estimator, which ecologists use to estimate how many species live in an
// area from repeated samples: many hosts that only one source knows mean that
// more are likely to be missing. Sources that copy from each other make the
// overlap look larger, so the result is a lower bound.
func coverage(hosts []*model.Host, passive map[string]bool) *model.Coverage {
	samples := map[string]bool{}
	c := &model.Coverage{}
	for _, h := range hosts {
		// A name without an address is no host, and some domains have hundreds
		// of them that a single source knows.
		if h.Status != model.Live && h.Status != model.Dangling {
			continue
		}
		n := 0
		for _, src := range h.Sources {
			if passive[src] {
				n++
				samples[src] = true
			}
		}
		switch {
		case n == 1:
			c.Once++
		case n == 2:
			c.Twice++
		}
		if n > 0 {
			c.Observed++
		}
	}
	c.Sources = len(samples)
	if c.Sources < minSamples || c.Observed < minObserved {
		return nil
	}
	m, q1, q2 := float64(c.Sources), float64(c.Once), float64(c.Twice)
	c.Estimated = c.Observed + int(math.Round((m-1)/m*q1*(q1-1)/(2*(q2+1))))
	return c
}

// quiet is how long no new host may have turned up before the sources can be
// said to agree.
const quiet = 3 * time.Second

// smallDomain is the number of hosts below which the estimate alone is too
// coarse: with six hosts, one that a single source knows is a sign of more.
const smallDomain = 25

// agreed reports whether waiting for more sources is unlikely to pay: every
// name is checked, no host was new lately, and the overlap of the sources
// suggests that at most one host, or one in twenty, is missing. On a small
// domain, two sources must know every host. When the sources know different
// hosts, the slow ones are worth the wait.
func (s *scan) agreed() bool {
	if s.pending.Load() > 0 {
		return false
	}
	passive := s.passiveSources()
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.lastHost) < quiet {
		return false
	}
	hosts := make([]*model.Host, 0, len(s.hosts))
	for _, h := range s.hosts {
		if !h.Reportable() {
			continue
		}
		c := model.Host{Status: h.Status}
		for src := range h.sources {
			c.Sources = append(c.Sources, src)
		}
		hosts = append(hosts, &c)
	}
	c := coverage(hosts, passive)
	return c != nil && c.Complete() && (c.Observed >= smallDomain || c.Once == 0)
}
