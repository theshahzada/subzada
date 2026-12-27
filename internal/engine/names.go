package engine

import (
	"cmp"
	"context"
	"hash/maphash"
	"slices"
	"sync"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/resolve"
)

// CheckNames asks DNS about names that somebody else collected, and about
// nothing else but what it takes to recognize the wildcards of their zones. It
// uses the rules of a scan: a second resolver has to agree that a name is gone.
//
// groups holds the names by the domain that they belong to. done hears the
// verdict on each name once, from several goroutines. A name without a verdict
// was not checked, because ctx ended.
func (e *Engine) CheckNames(ctx context.Context, groups map[string][]string, done func(model.Host)) {
	owner := map[string]*scan{}
	var all []string
	for root, list := range groups {
		s := &scan{Engine: e, root: root, wild: resolve.NewWildcards(e.Pool), hosts: map[string]*host{}, hints: map[string]bool{},
			series: map[string]int{}, everyName: true, seed: maphash.MakeSeed()}
		for _, n := range list {
			if owner[n] == nil {
				owner[n] = s
				s.hosts[n] = &host{Host: model.Host{Name: n, Status: model.Failed}, sources: map[string]bool{srcKnown: true}, settled: true}
				all = append(all, n)
			}
		}
	}
	slices.Sort(all)
	report := func(n string) {
		h := owner[n].hosts[n]
		h.Confidence, h.Basis = h.confidence()
		if !h.unsure && !h.disputed && !h.weak {
			h.Basis = cmp.Or(map[model.Status]string{
				model.Live:      "it has an address, and it is no wildcard answer",
				model.NoAddress: "it exists, but has no address",
				model.Wildcard:  "its zone gives the same answer for names that do not exist",
				model.Dead:      "DNS says that it does not exist",
				model.Failed:    "no resolver gave a usable answer",
			}[h.Status], h.Basis)
		}
		done(h.Host)
	}
	var mu sync.Mutex
	var again []string
	forEach(ctx, all, e.Options.DNSWorkers, func(n string) {
		owner[n].check(ctx, n)
		if ctx.Err() != nil {
			return
		}
		if h := owner[n].hosts[n]; h.Status == model.Failed || h.unsure {
			mu.Lock()
			again = append(again, n)
			mu.Unlock()
			return
		}
		report(n)
	})
	forEach(ctx, again, e.Options.DNSWorkers, func(n string) {
		if owner[n].check(ctx, n); ctx.Err() == nil {
			report(n)
		}
	})
}
