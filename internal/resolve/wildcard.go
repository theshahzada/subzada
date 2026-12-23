package resolve

import (
	"context"
	"slices"
	"strings"
	"sync"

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
	mu       sync.Mutex
	tested   bool
	wildcard bool
	probes   int
	ips      map[string]bool
	aliases  map[string]bool
}

const (
	negativeProbes = 2  // consecutive misses that rule a wildcard out
	quietProbes    = 2  // consecutive probes without news that end learning
	maxProbes      = 30 // per zone
)

// NewWildcards returns a detector that uses p.
func NewWildcards(p *Pool) *Wildcards {
	return &Wildcards{pool: p, zones: map[string]*zone{}}
}

func (w *Wildcards) zone(name string) *zone {
	w.mu.Lock()
	defer w.mu.Unlock()
	z := w.zones[name]
	if z == nil {
		z = &zone{ips: map[string]bool{}, aliases: map[string]bool{}}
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
func (w *Wildcards) Match(ctx context.Context, host string, a Answer) bool {
	parent := names.Parent(host)
	z := w.zone(parent)
	z.mu.Lock()
	defer z.mu.Unlock()
	w.test(ctx, z, parent)
	if !z.wildcard {
		return false
	}
	if z.matches(host, a) {
		return true
	}
	// The answer is new. Either the host is real, or it got an address from
	// the wildcard's pool that has not been seen yet. Learn more before
	// deciding.
	if a.Status == model.Live && len(a.CNAME) == 0 || len(z.aliases) > 0 && len(a.CNAME) > 0 {
		before := len(z.ips) + len(z.aliases)
		w.learn(ctx, z, parent)
		if len(z.ips)+len(z.aliases) > before {
			return z.matches(host, a)
		}
	}
	return false
}

func (z *zone) matches(host string, a Answer) bool {
	if len(a.CNAME) > 0 && len(z.aliases) > 0 {
		return z.aliases[aliasShape(host, a.CNAME[0])]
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
	for quiet := 0; quiet < quietProbes && z.probes < maxProbes && ctx.Err() == nil; {
		before := len(z.ips) + len(z.aliases)
		w.probe(ctx, z, name)
		if len(z.ips)+len(z.aliases) == before {
			quiet++
		} else {
			quiet = 0
		}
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
	for _, ip := range a.Addrs() {
		z.ips[ip] = true
	}
	if len(a.CNAME) > 0 {
		z.aliases[aliasShape(host, a.CNAME[0])] = true
	}
	return true
}
