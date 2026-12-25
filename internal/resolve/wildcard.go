package resolve

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
)

// Wildcards detects names that exist only because of a wildcard record.
//
// It tests the zone directly above each host, so nested wildcards such as
// *.dev.example.com are found, and it learns the set of wildcard answers
// gradually, because load balancers rotate them.
type Wildcards struct {
	pool  *Pool
	mu    sync.Mutex
	zones map[string]*zone
}

type zone struct {
	mu        sync.Mutex
	tested    bool
	wildcard  bool
	addresses bool // some probe got addresses without an alias
	probes    int
	quiet     int // probes in a row that brought nothing new at all
	ipQuiet   int // the same for addresses, networks and aliases alone
	netQuiet  int
	nameQuiet int
	ips       map[string]bool
	nets      map[string]bool
	aliases   map[string]bool
	sticky    int8 // whether a random name keeps its answer: 0 unknown, 1 yes, -1 no
}

const (
	negativeProbes = 2  // consecutive misses that rule a wildcard out
	quietProbes    = 2  // consecutive probes without news that end the first round of learning
	maxProbes      = 30 // per zone

	// If a pool had one more member than the n that are known, equally likely
	// to be drawn, n*completeProbes probes would all miss it with a
	// probability below 0.5 %.
	completeProbes = 8

	// opinions is how many other resolvers repeat a lookup to see whether an
	// answer changes. Fewer than minOpinions answers prove nothing.
	opinions    = 3
	minOpinions = 2
)

// complete reports whether n known members are probably all there are.
func complete(n, quiet int) bool { return quiet >= n*completeProbes }

// NewWildcards returns a detector that uses p.
func NewWildcards(p *Pool) *Wildcards {
	return &Wildcards{pool: p, zones: map[string]*zone{}}
}

func (w *Wildcards) zone(name string) *zone {
	w.mu.Lock()
	defer w.mu.Unlock()
	z := w.zones[name]
	if z == nil {
		z = &zone{ips: map[string]bool{}, nets: map[string]bool{}, aliases: map[string]bool{}}
		w.zones[name] = z
	}
	return z
}

// Zones returns the zones found to have a wildcard record.
func (w *Wildcards) Zones() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for n, z := range w.zones {
		z.mu.Lock()
		if z.wildcard {
			out = append(out, n)
		}
		z.mu.Unlock()
	}
	slices.Sort(out)
	return out
}

// IsWildcard reports whether zoneName has a wildcard record.
func (w *Wildcards) IsWildcard(ctx context.Context, zoneName string) bool {
	z := w.zone(zoneName)
	z.mu.Lock()
	defer z.mu.Unlock()
	w.test(ctx, z, zoneName)
	return z.wildcard
}

// Match reports whether answer a for host is what its zone's wildcard gives.
//
// A small set of wildcard answers can be learned completely, and then anything
// else is a real host. Load balancers with many addresses cannot be learned
// with few queries. There, an unknown answer only counts as real if it lies
// outside the wildcard's networks, or if it stays the same at several
// resolvers while the answers for invented names change.
func (w *Wildcards) Match(ctx context.Context, host string, a Answer) bool {
	parent := names.Parent(host)
	z := w.zone(parent)
	match, decided := w.compare(ctx, z, parent, a, host)
	if decided {
		return match
	}
	// Without the lock: this asks once or more per host, and hosts of one zone
	// should not wait for each other.
	if w.steady(ctx, host, a) {
		return w.isSticky(ctx, z, parent)
	}
	return true
}

// compare judges an answer by what is known about the zone, after learning more
// if necessary. decided is false if that is not enough.
func (w *Wildcards) compare(ctx context.Context, z *zone, parent string, a Answer, host string) (match, decided bool) {
	z.mu.Lock()
	defer z.mu.Unlock()
	w.test(ctx, z, parent)
	if !z.wildcard {
		return false, true
	}
	alias, addrs := len(a.CNAME) > 0, a.Addrs()
	if !alias && len(addrs) == 0 {
		return false, true
	}
	for {
		if z.matches(host, a) {
			return true, true
		}
		if alias && len(z.aliases) == 0 || !alias && !z.addresses {
			return false, true // a record of its own, of another type than the wildcard's
		}
		if alias && complete(len(z.aliases), z.nameQuiet) || !alias && complete(len(z.ips), z.ipQuiet) {
			return false, true
		}
		if z.probes >= maxProbes || ctx.Err() != nil {
			break
		}
		w.probe(ctx, z, parent)
	}
	if !alias && complete(len(z.nets), z.netQuiet) && !slices.ContainsFunc(addrs, func(ip string) bool { return z.nets[network(ip)] }) {
		return false, true
	}
	return false, false
}

// steady reports whether other resolvers give the same answer for host.
func (w *Wildcards) steady(ctx context.Context, host string, a Answer) bool {
	qtype := dns.TypeA
	if len(a.A) == 0 && len(a.AAAA) > 0 {
		qtype = dns.TypeAAAA
	}
	asked, same := []*server{a.from}, 0
	for range opinions {
		m, s, err := w.pool.Exchange(ctx, host, qtype, asked...)
		if err != nil || slices.Contains(asked, s) {
			break // the same resolver would answer from its cache
		}
		asked = append(asked, s)
		var b Answer
		b.read(host, m)
		if len(a.CNAME) > 0 && (len(b.CNAME) == 0 || a.CNAME[0] != b.CNAME[0]) ||
			len(a.CNAME) == 0 && (len(b.CNAME) > 0 || qtype == dns.TypeA && !slices.Equal(a.A, b.A) || qtype == dns.TypeAAAA && !slices.Equal(a.AAAA, b.AAAA)) {
			return false
		}
		same++
	}
	return same >= minOpinions
}

// isSticky reports whether the wildcard gives each name a fixed answer, as load
// balancers do that choose by a hash of the name. A steady answer proves nothing then.
func (w *Wildcards) isSticky(ctx context.Context, z *zone, parent string) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.sticky == 0 {
		z.sticky = 1
		for range 3 { // one name can repeat its answer by chance
			host := randomLabel() + "." + parent
			a := w.pool.Lookup(ctx, host, false)
			if (len(a.Addrs()) > 0 || len(a.CNAME) > 0) && !w.steady(ctx, host, a) {
				z.sticky = -1
				break
			}
		}
	}
	return z.sticky > 0
}

func (z *zone) matches(host string, a Answer) bool {
	if len(a.CNAME) > 0 {
		return z.aliases[aliasShape(host, a.CNAME[0])]
	}
	if !z.addresses {
		return false
	}
	addrs := a.Addrs()
	hit := 0
	for _, ip := range addrs {
		if z.ips[ip] {
			hit++
		}
	}
	return len(addrs) > 0 && hit*2 >= len(addrs)
}

// network returns the /24 of an IPv4 or the /48 of an IPv6 address.
func network(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	bits := 48
	if a.Is4() {
		bits = 24
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// aliasShape hides the host's own label inside an alias target, so that a
// wildcard such as *.x.com CNAME <label>.cdn.net has one shape for all names.
func aliasShape(host, target string) string {
	label, _, _ := strings.Cut(host, ".")
	if len(label) < 3 {
		return target
	}
	return strings.ReplaceAll(target, label, "{}")
}

// test runs once per zone.
func (w *Wildcards) test(ctx context.Context, z *zone, name string) {
	if z.tested {
		return
	}
	for range negativeProbes {
		if w.probe(ctx, z, name) {
			w.learn(ctx, z, name)
			break
		}
	}
	z.tested = ctx.Err() == nil
}

func (w *Wildcards) learn(ctx context.Context, z *zone, name string) {
	for z.quiet < quietProbes && z.probes < maxProbes && ctx.Err() == nil {
		w.probe(ctx, z, name)
	}
}

// probe resolves one random name and records the answer.
func (w *Wildcards) probe(ctx context.Context, z *zone, name string) bool {
	z.probes++
	host := randomLabel() + "." + name
	if len(host) > 253 {
		return false
	}
	a := w.pool.Lookup(ctx, host, true)
	if !a.Status.Exists() || a.Status == model.NoAddress && len(a.CNAME) == 0 {
		return false
	}
	z.wildcard = true
	ips, nets, aliases := len(z.ips), len(z.nets), len(z.aliases)
	for _, ip := range a.Addrs() {
		z.ips[ip] = true
		z.nets[network(ip)] = true
	}
	if len(a.CNAME) > 0 {
		z.aliases[aliasShape(host, a.CNAME[0])] = true
	} else {
		z.addresses = true
	}
	count := func(quiet *int, news bool) {
		if *quiet++; news {
			*quiet = 0
		}
	}
	count(&z.ipQuiet, len(z.ips) > ips)
	count(&z.netQuiet, len(z.nets) > nets)
	count(&z.nameQuiet, len(z.aliases) > aliases)
	z.quiet = min(z.ipQuiet, z.nameQuiet)
	return true
}
