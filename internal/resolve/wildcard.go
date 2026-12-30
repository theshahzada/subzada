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
	pool   *Pool
	direct *Direct // nil: the target's own servers must not be asked
	mu     sync.Mutex
	zones  map[string]*zone
}

type zone struct {
	mu        sync.Mutex
	tested    bool
	wildcard  bool
	unknown   bool // the probes got no answer, so far
	changed   bool // invented names exist only since some time in the scan
	noData    bool // even invented names exist, without an address
	failures  int
	addresses bool // some probe got addresses without an alias
	probes    int
	quiet     int // probes in a row that brought nothing new at all
	ipQuiet   int // the same for addresses, networks and aliases alone
	netQuiet  int
	nameQuiet int
	ips       map[string]bool
	nets      map[string]bool
	aliases   map[string]bool
	shape     shape
	auth      *authority
	sticky    int8 // whether a random name keeps its answer: 0 unknown, 1 yes, -1 no
}

const (
	negativeProbes = 2  // answers that rule a wildcard out
	maxFailures    = 9  // unanswered probes after which a zone stays unknown
	quietProbes    = 2  // consecutive probes without news that end the first round of learning
	maxProbes      = 30 // per zone
	probesAtOnce   = 4  // more would often be wasted, because one can be enough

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

// Verdict says what an answer means in view of the zone's wildcard.
type Verdict int

const (
	Own     Verdict = iota // the host has a record of its own
	Same                   // the wildcard answers the same, or might
	Unknown                // whether there is a wildcard could not be found out
	Weak                   // a record of its own, by so few opinions that chance can explain it
)

// Match reports whether answer a for host is what its zone's wildcard gives.
func (w *Wildcards) Match(ctx context.Context, host string, a Answer) bool {
	return w.Judge(ctx, host, a) == Same
}

// Canary asks for one more invented name in the zone. It reports true if such
// names began to exist since the first test, because a resolver invents
// answers now or the owner added a wildcard. Judge then knows the new answers.
func (w *Wildcards) Canary(ctx context.Context, zoneName string) bool {
	z := w.zone(zoneName)
	host := randomLabel() + "." + zoneName
	if len(host) > 253 {
		return false
	}
	a := w.pool.Lookup(ctx, host, true)
	news := (a.Status == model.Live || len(a.CNAME) > 0) && w.Judge(ctx, host, a) == Own && w.pool.Confirm(ctx, host, a) && ctx.Err() == nil
	z.mu.Lock()
	defer z.mu.Unlock()
	if news {
		z.changed = true
		z.record(host, a)
		z.probes, z.quiet, z.ipQuiet, z.netQuiet, z.nameQuiet = 0, 0, 0, 0, 0
		w.learn(ctx, z, zoneName)
	}
	return z.changed
}

// NoData reports whether every name in the zone exists without an address, so
// that such an answer does not hint at a sub-zone.
func (w *Wildcards) NoData(ctx context.Context, zoneName string) bool {
	z := w.zone(zoneName)
	z.mu.Lock()
	defer z.mu.Unlock()
	w.test(ctx, z, zoneName)
	return z.noData
}

// Judge compares answer a for host with what its zone's wildcard gives.
//
// A small set of wildcard answers can be learned completely, and then anything
// else is a real host. Load balancers with many addresses cannot be learned
// with few queries. There, an unknown answer only counts as real if it lies
// outside the wildcard's networks, or if it stays the same at several
// resolvers while the answers for invented names change.
func (w *Wildcards) Judge(ctx context.Context, host string, a Answer) Verdict {
	parent := names.Parent(host)
	z := w.zone(parent)
	v, decided := w.compare(ctx, z, parent, a, host)
	if decided {
		return v
	}
	// Without the lock: this asks once or more per host, and hosts of one zone
	// should not wait for each other.
	n := w.agreeing(ctx, host, a)
	if n < minOpinions || w.isSticky(ctx, z, parent) {
		return Same
	}
	if n < opinions {
		return Weak
	}
	return Own
}

// compare judges an answer by what is known about the zone, after learning more
// if necessary. decided is false if that is not enough.
func (w *Wildcards) compare(ctx context.Context, z *zone, parent string, a Answer, host string) (v Verdict, decided bool) {
	z.mu.Lock()
	defer z.mu.Unlock()
	w.test(ctx, z, parent)
	if z.unknown {
		return Unknown, true
	}
	if !z.wildcard {
		return Own, true
	}
	alias, addrs := len(a.CNAME) > 0, a.Addrs()
	if !alias && len(addrs) == 0 {
		return Own, true
	}
	for {
		all, most := z.matches(host, a)
		if all {
			return Same, true
		}
		if alias && len(z.aliases) == 0 || !alias && !z.addresses {
			return Own, true // a record of its own, of another type than the wildcard's
		}
		if alias && complete(len(z.aliases), z.nameQuiet) || !alias && complete(len(z.ips), z.ipQuiet) {
			return Own, true
		}
		if z.probes >= maxProbes || ctx.Err() != nil {
			if most {
				return Same, true
			}
			break
		}
		// The answers that are still missing before the set counts as complete.
		missing := len(z.ips)*completeProbes - z.ipQuiet
		if alias {
			missing = len(z.aliases)*completeProbes - z.nameQuiet
		}
		w.probe(ctx, z, parent, min(max(missing, 1), probesAtOnce, maxProbes-z.probes))
	}
	if !alias && complete(len(z.nets), z.netQuiet) && !slices.ContainsFunc(addrs, func(ip string) bool { return z.nets[network(ip)] }) {
		return Own, true
	}
	return Same, false
}

// steady reports whether other resolvers give the same answer for host.
func (w *Wildcards) steady(ctx context.Context, host string, a Answer) bool {
	return w.agreeing(ctx, host, a) >= minOpinions
}

// agreeing counts the other resolvers that give the same answer for host, up
// to opinions. It is 0 if one of them gives another answer.
func (w *Wildcards) agreeing(ctx context.Context, host string, a Answer) int {
	qtype := dns.TypeA
	if len(a.A) == 0 && len(a.AAAA) > 0 {
		qtype = dns.TypeAAAA
	}
	asked, same := []*server{a.from}, 0
	for range 2 * opinions { // some may have no opinion
		if same == opinions {
			break
		}
		m, s, err := w.pool.Exchange(ctx, host, qtype, asked...)
		if err != nil || slices.Contains(asked, s) {
			break // the same resolver would answer from its cache
		}
		asked = append(asked, s)
		var b Answer
		b.read(host, m)
		if len(b.CNAME)+len(b.A)+len(b.AAAA) == 0 {
			continue // a denial is no other address, only no opinion
		}
		if len(a.CNAME) > 0 && (len(b.CNAME) == 0 || a.CNAME[0] != b.CNAME[0]) ||
			len(a.CNAME) == 0 && (len(b.CNAME) > 0 || qtype == dns.TypeA && !slices.Equal(a.A, b.A) || qtype == dns.TypeAAAA && !slices.Equal(a.AAAA, b.AAAA)) {
			return 0
		}
		same++
	}
	return same
}

// isSticky reports whether the wildcard gives each name a fixed answer, as load
// balancers do that choose by a hash of the name. A steady answer proves nothing then.
func (w *Wildcards) isSticky(ctx context.Context, z *zone, parent string) bool {
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.sticky == 0 {
		z.sticky = 1
		// One name can repeat its answer by chance, so three are tried. A denial
		// or silence comes from a bad resolver and says nothing: ask another name.
		for tries, answered := 0, 0; answered < 3 && tries < maxFailures && ctx.Err() == nil; tries++ {
			host := randomLabel() + "." + parent
			a := w.pool.Lookup(ctx, host, false)
			if len(a.Addrs()) == 0 && len(a.CNAME) == 0 {
				continue
			}
			if answered++; !w.steady(ctx, host, a) {
				z.sticky = -1
				break
			}
		}
	}
	return z.sticky > 0
}

// matches reports whether everything, or at least half, of what the answer
// holds was seen for invented names too.
func (z *zone) matches(host string, a Answer) (all, most bool) {
	if len(a.CNAME) > 0 {
		// The label can also be part of the target by chance: lab.x.com and
		// a wildcard alias to cdn-lab.net.
		same := z.aliases[aliasShape(host, a.CNAME[0])] || z.aliases[a.CNAME[0]]
		return same, same
	}
	if !z.addresses {
		return false, false
	}
	addrs := a.Addrs()
	hit := 0
	for _, ip := range addrs {
		if z.ips[ip] {
			hit++
		}
	}
	return len(addrs) > 0 && hit == len(addrs), len(addrs) > 0 && hit*2 >= len(addrs)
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

// test runs once per zone, unless the probes get no answer. Taking silence for
// "no wildcard" would let every invented name of the zone pass.
func (w *Wildcards) test(ctx context.Context, z *zone, name string) {
	if z.tested {
		return
	}
	answers := 0
	for failed := 0; answers < negativeProbes && failed < negativeProbes+1 && ctx.Err() == nil; {
		before, n := z.failures, negativeProbes-answers
		if w.probe(ctx, z, name, n) {
			w.learn(ctx, z, name)
			answers = negativeProbes
		} else {
			failed += z.failures - before
			answers += n - (z.failures - before)
		}
	}
	z.unknown = answers < negativeProbes
	z.tested = ctx.Err() == nil && (!z.unknown || z.failures >= maxFailures)
}

func (w *Wildcards) learn(ctx context.Context, z *zone, name string) {
	for z.quiet < quietProbes && z.probes < maxProbes && ctx.Err() == nil {
		w.probe(ctx, z, name, min(quietProbes-z.quiet, maxProbes-z.probes))
	}
}

// probe resolves n random names at once, because the hosts of the zone wait for
// the result, and records the answers. It reports whether any of them exists.
func (w *Wildcards) probe(ctx context.Context, z *zone, name string, n int) (exists bool) {
	hosts, answers := make([]string, n), make([]Answer, n)
	known := z.wildcard
	var wg sync.WaitGroup
	for i := range n {
		hosts[i] = randomLabel() + "." + name
		if len(hosts[i]) > 253 {
			answers[i].Status = model.Dead
			continue
		}
		wg.Go(func() {
			a := w.pool.Lookup(ctx, hosts[i], true)
			if a.Status == model.Dead && !known && !a.Seconded() {
				// This decides about every name in the zone, so a single resolver that
				// denies everything must not be the only witness.
				a, _ = w.pool.Vote(ctx, hosts[i], a, true)
			}
			answers[i] = a
		})
	}
	wg.Wait()
	for i, a := range answers {
		exists = z.note(hosts[i], a) || exists
	}
	return exists
}

// note takes the answer for an invented name into account and reports whether
// that name exists.
func (z *zone) note(host string, a Answer) bool {
	z.probes++
	if a.Status == model.Failed {
		z.failures++
		return false
	}
	z.noData = a.Status == model.NoAddress && len(a.CNAME) == 0
	if !a.Status.Exists() || a.Status == model.NoAddress && len(a.CNAME) == 0 {
		return false
	}
	z.record(host, a)
	return true
}

// record learns from the answer for an invented name.
func (z *zone) record(host string, a Answer) {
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
}
