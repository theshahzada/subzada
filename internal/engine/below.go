package engine

import (
	"context"
	"slices"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
)

// Below a name that does not exist, nothing exists either (RFC 8020). Old
// certificates and archives list thousands of names of zones that are gone, so
// it pays to find that out once instead of asking for each of them.
//
// The rule has exceptions, because some name servers make their answers up. So
// several resolvers must agree about the zone, names that more than one source
// knows are asked for in any case, and a single one that exists clears the zone.

// witnesses is how many resolvers must deny a zone.
const witnesses = 3

type zoneState int8

const (
	zoneUnknown zoneState = iota
	zoneAsked             // somebody is finding out
	zoneExists
	zoneGone
)

// above calls fn for each name between name and the root of the scan, the
// nearest first, until it returns false.
func (s *scan) above(name string, fn func(zone string) bool) {
	for z := names.Parent(name); names.Under(z, s.root) && fn(z); z = names.Parent(z) {
	}
}

// gone reports whether name lies below a zone that does not exist and no
// second source speaks for it. It then counts as dead without a query.
func (s *scan) gone(name string) bool {
	if s.everyName {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[name]
	if !h.lonely(s.passiveNames) || !s.zoneGone(name) {
		return false
	}
	h.Status, h.skipped = model.Dead, true
	return true
}

// zoneGone needs s.mu.
func (s *scan) zoneGone(name string) (gone bool) {
	s.above(name, func(z string) bool {
		gone = s.states[z] == zoneGone
		return !gone
	})
	return gone
}

// lonely reports whether a single source is all that speaks for the host.
// Names from the user, from earlier scans and from DNS records are not lonely.
func (h *host) lonely(passive map[string]bool) bool {
	return len(h.sources) == 1 && passive[h.sources[0]]
}

// exists notes that name exists, and so do all zones above it.
func (s *scan) exists(name string) {
	if s.everyName {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.above(name, func(z string) bool {
		known := s.states[z] == zoneExists
		s.states[z] = zoneExists
		return !known
	})
}

// zonesOf finds out whether the zones above name, which does not exist, do. It
// starts at the top, because one that is gone there answers for all below it.
func (s *scan) zonesOf(ctx context.Context, name string) {
	if s.everyName {
		return
	}
	var zones []string
	s.above(name, func(z string) bool {
		zones = append(zones, z)
		return true
	})
	for _, z := range slices.Backward(zones) {
		s.mu.Lock()
		known := s.states[z]
		if known == zoneUnknown {
			s.states[z] = zoneAsked
		}
		s.mu.Unlock()
		switch known {
		case zoneExists:
			continue
		case zoneAsked, zoneGone:
			return
		}
		state := zoneExists
		if s.Pool.Gone(ctx, z, witnesses) {
			state = zoneGone
		}
		s.mu.Lock()
		if s.states[z] == zoneAsked {
			s.states[z] = state
		}
		state = s.states[z]
		s.mu.Unlock()
		if state == zoneGone || ctx.Err() != nil {
			return
		}
	}
}

// secondLook asks for the names that were skipped although something speaks for
// them by now: another source, or a neighbour that exists. One that turns out
// to exist speaks for its own neighbours, so this goes on until nothing is left.
func (s *scan) secondLook(ctx context.Context) {
	for ctx.Err() == nil {
		s.mu.Lock()
		var again []string
		for n, h := range s.hosts {
			if h.skipped && (!h.lonely(s.passiveNames) || !s.zoneGone(n)) {
				h.skipped = false
				again = append(again, n)
			}
		}
		s.mu.Unlock()
		if len(again) == 0 {
			return
		}
		forEach(ctx, again, s.Options.DNSWorkers, func(n string) { s.check(ctx, n) })
	}
}
