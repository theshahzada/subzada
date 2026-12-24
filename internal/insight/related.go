package insight

import (
	"maps"
	"slices"

	"golang.org/x/net/publicsuffix"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
)

// maxShared is the number of domains above which a certificate is taken for
// one that a hosting service shares between its customers.
const maxShared = 30

// Related lists other registered domains on the certificates of the target. A
// shared certificate suggests one owner. These domains are out of scope and
// nothing is sent to them.
func Related(r *model.Result) []model.Related {
	own, err := publicsuffix.EffectiveTLDPlusOne(r.Domain)
	if err != nil {
		return nil
	}
	hosts := map[string][]string{}
	for _, h := range r.Hosts {
		for _, p := range h.HTTP {
			if p.TLS == nil || p.CDN != "" {
				continue
			}
			others, ours := map[string]bool{}, false
			for _, raw := range p.TLS.SANs {
				n, ok := names.Normalize(raw)
				if !ok {
					continue
				}
				d, err := publicsuffix.EffectiveTLDPlusOne(n)
				if err != nil {
					continue
				}
				if d == own {
					ours = true
				} else {
					others[d] = true
				}
			}
			if !ours || len(others) > maxShared {
				continue
			}
			for d := range others {
				if !slices.Contains(hosts[d], h.Name) {
					hosts[d] = append(hosts[d], h.Name)
				}
			}
		}
	}
	var out []model.Related
	for _, d := range slices.Sorted(maps.Keys(hosts)) {
		slices.Sort(hosts[d])
		out = append(out, model.Related{Domain: d, Hosts: hosts[d]})
	}
	return out
}
