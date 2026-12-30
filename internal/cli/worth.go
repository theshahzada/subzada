package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/store"
)

// sourceWorth is what one source contributed to the stored scans.
type sourceWorth struct {
	Name     string  `json:"name"`
	Asked    int     `json:"asked"`  // scans that asked it
	Failed   int     `json:"failed"` // of those, without a single name because of an error
	Domains  int     `json:"domains"`
	Hosts    int     `json:"hosts"`     // existing hosts that it named
	OnlyHere int     `json:"only_here"` // of those, named by no other source
	Seconds  float64 `json:"median_seconds"`
	Overlap  string  `json:"most_similar_to,omitempty"` // the source that knew most of the same hosts
	Shared   int     `json:"shared_with_it,omitempty"`

	millis []int64
}

// worth measures the sources with the stored scans: hosts in the newest
// complete scan of each domain, failures and times in all of them.
func worth(s *store.Store, domains []string, known map[string]bool) (out []*sourceWorth, scans int, err error) {
	at := map[string]*sourceWorth{}
	of := func(name string) *sourceWorth {
		if at[name] == nil {
			at[name] = &sourceWorth{Name: name}
		}
		return at[name]
	}
	shared := map[[2]string]int{}
	for _, d := range domains {
		ids, err := s.List(d)
		if err != nil {
			return nil, 0, err
		}
		for _, id := range ids {
			r, err := s.Load(d, id)
			if err != nil {
				continue // damaged; "history" shows it
			}
			for _, x := range r.Sources {
				if !known[x.Name] || x.Status == "skipped" {
					continue
				}
				w := of(x.Name)
				w.Asked++
				if x.Status == "failed" {
					w.Failed++
				} else {
					w.millis = append(w.millis, x.Millis)
				}
			}
		}
		r, err := s.Baseline(d, true)
		if err != nil || r == nil {
			continue
		}
		scans++
		named := map[string]bool{}
		for _, h := range r.Hosts {
			if h.Status != model.Live && h.Status != model.Dangling {
				continue
			}
			l := slices.DeleteFunc(slices.Clone(h.Sources), func(n string) bool { return !known[n] })
			for _, n := range l {
				of(n).Hosts++
				named[n] = true
				for _, o := range l {
					if o != n {
						shared[[2]string{n, o}]++
					}
				}
			}
			if len(l) == 1 {
				of(l[0]).OnlyHere++
			}
		}
		for n := range named {
			of(n).Domains++
		}
	}
	for pair, n := range shared {
		if w := at[pair[0]]; n > w.Shared || n == w.Shared && pair[1] < w.Overlap {
			w.Overlap, w.Shared = pair[1], n
		}
	}
	for _, w := range at {
		if len(w.millis) > 0 {
			slices.Sort(w.millis)
			w.Seconds = float64(w.millis[len(w.millis)/2]) / 1000
		}
		out = append(out, w)
	}
	slices.SortFunc(out, func(a, b *sourceWorth) int {
		return cmp.Or(b.OnlyHere-a.OnlyHere, b.Hosts-a.Hosts, cmp.Compare(a.Name, b.Name))
	})
	return out, scans, nil
}

func (a *App) sourceStats(domain string, only []string, srcs []source.Source, asJSON bool, st style) error {
	s, err := a.openStore()
	if err != nil {
		return err
	}
	var domains []string
	if domain != "" {
		d, err := names.ParseRoot(domain)
		if err != nil {
			return usageError{err}
		}
		domains = []string{d}
	} else if domains, err = s.Domains(); err != nil {
		return err
	}
	known := map[string]bool{}
	for _, x := range srcs {
		known[x.Info().Name] = true
	}
	l, scans, err := worth(s, domains, known)
	if err != nil {
		return err
	}
	if len(only) > 0 {
		l = slices.DeleteFunc(l, func(w *sourceWorth) bool { return !slices.Contains(only, w.Name) })
	}
	if asJSON {
		e := json.NewEncoder(a.Stdout)
		e.SetIndent("", "  ")
		return e.Encode(map[string]any{"domains": scans, "sources": append([]*sourceWorth{}, l...)})
	}
	if len(l) == 0 {
		fmt.Fprintln(a.Stdout, "No stored scan has asked a source yet. Run a scan first.")
		return nil
	}
	fmt.Fprintf(a.Stdout, "%s\n", st.bold(fmt.Sprintf("%-16s %7s %10s %8s %8s %8s  %s", "SOURCE", "HOSTS", "ONLY HERE", "DOMAINS", "FAILED", "TIME", "KNOWS MOSTLY THE SAME AS")))
	for _, w := range l {
		same := ""
		if w.Shared > 0 {
			same = fmt.Sprintf("%s (%d of %d)", w.Overlap, w.Shared, w.Hosts)
		}
		fmt.Fprintf(a.Stdout, "%-16s %7d %10d %8d %8s %7.1fs  %s\n", w.Name, w.Hosts, w.OnlyHere, w.Domains, fmt.Sprintf("%d/%d", w.Failed, w.Asked), w.Seconds, same)
	}
	fmt.Fprintf(a.Stdout, "\nExisting hosts in the newest complete scan of %s. ONLY HERE: no other source\nnamed them, so they would be missing without it. A source with 0 there can still\nmatter for another domain, or when others fail.\n", count(scans, "domain"))
	return nil
}
