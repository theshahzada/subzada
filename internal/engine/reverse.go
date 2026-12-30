package engine

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"

	"github.com/theshahzada/subzada/internal/names"
)

// The owner of an address says in the reverse DNS which name belongs to it.
// Large organizations keep such records for all their servers, also for those
// that no certificate or archive ever mentioned.

const (
	maxReverse    = 20_000 // addresses of hosts that are looked up
	reverseSample = 500    // if so many bring nothing, the rest is left out
	maxRanges     = 256    // ranges that are searched for neighbours
	rangeBatch    = 16     // after so many without a new name, the rest is left out
	sweepSeconds  = 60     // the search takes no more queries than the rate allows in this time
)

// reverse looks for more hosts in the reverse DNS of the known addresses. With
// Options.Network, it also searches their neighbours, and asks a service.
func (s *scan) reverse(ctx context.Context) {
	addrs := s.addresses()
	if len(addrs) == 0 || ctx.Err() != nil {
		return
	}
	// In a fixed random order, a part of them represents all.
	rand.New(rand.NewPCG(1, 2)).Shuffle(len(addrs), func(i, j int) { addrs[i], addrs[j] = addrs[j], addrs[i] })
	l := addrs[:min(len(addrs), maxReverse)]
	s.Observer.Phase(s.root, "reverse DNS", len(l))
	own := map[netip.Prefix]int{} // ranges with names of the domain
	var found []string
	// The first ones are a sample. The rest is asked for at once, because every
	// batch waits for its slowest answer.
	first := min(len(l), reverseSample)
	for _, batch := range [][]string{l[:first], l[first:]} {
		got := s.pointers(ctx, batch)
		if len(got) == 0 {
			break // the addresses of a hosting service, for example
		}
		fresh := false
		for a, n := range got {
			found = append(found, n...)
			fresh = fresh || slices.ContainsFunc(n, s.unseen)
			if ip := netip.MustParseAddr(a); ip.Is4() {
				p, _ := ip.Prefix(24)
				own[p]++
			}
		}
		if !fresh && !s.Options.Network {
			break // the sources knew them all already
		}
	}
	s.resolveFresh(ctx, srcReverse, found)
	if s.Options.Network {
		s.neighbours(ctx, own, addrs)
		s.namesOfAddresses(ctx, addrs)
	}
}

// neighbours searches the ranges in which reverse DNS has names of the domain,
// those with the most first.
func (s *scan) neighbours(ctx context.Context, own map[netip.Prefix]int, asked []string) {
	ranges := make([]netip.Prefix, 0, len(own))
	for p := range own {
		ranges = append(ranges, p)
	}
	slices.SortFunc(ranges, func(a, b netip.Prefix) int {
		if own[a] != own[b] {
			return own[b] - own[a]
		}
		return a.Addr().Compare(b.Addr())
	})
	limit := maxRanges
	if qps, _ := s.Pool.Rate(); qps > 0 {
		limit = min(limit, max(int(qps*sweepSeconds/256), 1))
	}
	ranges = ranges[:min(len(ranges), limit)]
	if len(ranges) == 0 || ctx.Err() != nil {
		return
	}
	known := make(map[string]bool, len(asked))
	for _, a := range asked {
		known[a] = true
	}
	s.Observer.Phase(s.root, "reverse DNS of neighbouring addresses", 256*len(ranges))
	for batch := range slices.Chunk(ranges, rangeBatch) {
		var l []string
		for _, p := range batch {
			for ip := p.Addr(); p.Contains(ip); ip = ip.Next() {
				if a := ip.String(); !known[a] {
					l = append(l, a)
				}
			}
		}
		var fresh []string
		for _, n := range s.pointers(ctx, l) {
			fresh = append(fresh, n...)
		}
		if !slices.ContainsFunc(fresh, s.unseen) {
			return
		}
		s.resolveFresh(ctx, srcReverse, fresh)
	}
}

// unseen tells whether nothing has named a host so far.
func (s *scan) unseen(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts[name] == nil
}

// pointers returns the names in scope that addresses point back to.
func (s *scan) pointers(ctx context.Context, addrs []string) map[string][]string {
	var mu sync.Mutex
	out := map[string][]string{}
	forEach(ctx, addrs, s.Options.DNSWorkers, func(a string) {
		for _, raw := range s.Pool.Reverse(ctx, a) {
			if n, ok := names.Normalize(raw); ok && s.scope.Contains(n) {
				mu.Lock()
				out[a] = append(out[a], n)
				mu.Unlock()
			}
		}
		s.Observer.Tick(s.root, 1)
	})
	return out
}
