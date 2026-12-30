package engine

import (
	"cmp"
	"context"
	"maps"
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
	sweepSeconds  = 120    // the search takes no more queries than the rate allows in this time

	// Where so many ranges of a block of 65,536 addresses have names of the domain,
	// the other ranges are tried with a few addresses.
	enoughRanges = 3
	maxBlocks    = 8
	typicalLast  = 4 // addresses for each range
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
	last := map[netip.Prefix]map[byte]int{}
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
				b, _ := ip.Prefix(16)
				if last[b] == nil {
					last[b] = map[byte]int{}
				}
				last[b][ip.As4()[3]]++
			}
		}
		if !fresh && !s.Options.Network {
			break // the sources knew them all already
		}
	}
	s.resolveFresh(ctx, srcReverse, found)
	if s.Options.Network {
		s.scout(ctx, own, last)
		s.neighbours(ctx, own, addrs)
		s.namesOfAddresses(ctx, addrs)
	}
}

// scout looks for further ranges with names of the domain and adds them to own.
// Owners of many ranges number the servers in all of them alike, so it asks
// for the last numbers that are most frequent in the block.
func (s *scan) scout(ctx context.Context, own map[netip.Prefix]int, last map[netip.Prefix]map[byte]int) {
	ranges := map[netip.Prefix]int{}
	for p := range own {
		b, _ := p.Addr().Prefix(16)
		ranges[b]++
	}
	blocks := slices.DeleteFunc(slices.Collect(maps.Keys(ranges)), func(b netip.Prefix) bool { return ranges[b] < enoughRanges })
	slices.SortFunc(blocks, func(a, b netip.Prefix) int {
		return cmp.Or(ranges[b]-ranges[a], a.Addr().Compare(b.Addr()))
	})
	var l []string
	for _, b := range blocks[:min(len(blocks), maxBlocks)] {
		n := last[b]
		typical := slices.SortedFunc(maps.Keys(n), func(x, y byte) int { return cmp.Or(n[y]-n[x], int(x)-int(y)) })
		typical = typical[:min(len(typical), typicalLast)]
		a := b.Addr().As4()
		for i := range 256 {
			a[2], a[3] = byte(i), 0
			if own[netip.PrefixFrom(netip.AddrFrom4(a), 24)] > 0 {
				continue
			}
			for _, x := range typical {
				a[3] = x
				l = append(l, netip.AddrFrom4(a).String())
			}
		}
	}
	if len(l) == 0 || ctx.Err() != nil {
		return
	}
	s.Observer.Phase(s.root, "reverse DNS of further address ranges", len(l))
	var found []string
	for a, n := range s.pointers(ctx, l) {
		p, _ := netip.MustParseAddr(a).Prefix(24)
		own[p]++
		found = append(found, n...)
	}
	s.resolveFresh(ctx, srcReverse, found)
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
