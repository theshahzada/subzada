package cli

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/store"
)

// sighting is what one stored scan says about a host.
type sighting struct {
	Scan    string    `json:"scan"`
	Started time.Time `json:"started"`
	State   string    `json:"state"` // a status, or absent, unconfirmed or damaged
	A       []string  `json:"a,omitempty"`
	AAAA    []string  `json:"aaaa,omitempty"`
	CNAME   []string  `json:"cname,omitempty"`
	Web     []string  `json:"web,omitempty"` // addresses with their status codes
	Partial bool      `json:"partial,omitempty"`
}

const (
	absent      = "absent"
	unconfirmed = "unconfirmed" // known from earlier, and DNS gave no usable answer
	damaged     = "damaged"
)

// timeline shows what each stored scan says about one host.
func (a *App) timeline(s *store.Store, domain, raw string, asJSON bool) error {
	name, ok := names.Normalize(raw)
	if !ok {
		return usagef("%q is not a host name", raw)
	}
	var err error
	if domain == "" {
		if domain, err = covering(s, name); err != nil {
			return err
		}
	} else if name != domain && !names.Under(name, domain) {
		return usagef("%s does not belong to %s", name, domain)
	}
	ids, err := s.List(domain)
	if err != nil {
		return err
	}
	l, seen := make([]sighting, 0, len(ids)), 0
	for _, id := range ids {
		x := look(s, domain, id, name)
		if x.State != absent && x.State != damaged {
			seen++
		}
		l = append(l, x)
	}
	if asJSON {
		e := json.NewEncoder(a.Stdout)
		e.SetIndent("", "  ")
		return e.Encode(struct {
			Host   string     `json:"host"`
			Domain string     `json:"domain"`
			Scans  []sighting `json:"scans"`
		}{name, domain, l})
	}
	if seen == 0 {
		return fmt.Errorf("%s is in none of the %s of %s", name, count(len(ids), "stored scan"), domain)
	}
	fmt.Fprintf(a.Stdout, "%s: in %d of %s of %s\n", name, seen, count(len(ids), "stored scan"), domain)
	for _, x := range l {
		note := ""
		if x.Partial {
			note = "  (interrupted scan)"
		}
		what := strings.Join(slices.Concat(x.CNAME[:min(len(x.CNAME), 1)], x.A, x.AAAA, x.Web), " ")
		fmt.Fprintf(a.Stdout, "%s  %-11s %s\n", x.Scan, x.State, strings.TrimSpace(clean(what)+note))
	}
	return nil
}

func look(s *store.Store, domain, id, name string) sighting {
	x := sighting{Scan: id, State: damaged}
	r, err := s.Load(domain, id)
	if err != nil {
		return x
	}
	x.Started, x.Partial, x.State = r.Started, r.Partial, absent
	is := func(h *model.Host) bool { return h.Name == name }
	if slices.ContainsFunc(r.Unconfirmed, is) {
		x.State = unconfirmed
	}
	if i := slices.IndexFunc(r.Hosts, is); i >= 0 {
		h := r.Hosts[i]
		x.State, x.A, x.AAAA, x.CNAME = string(h.Status), h.A, h.AAAA, h.CNAME
		for _, p := range h.HTTP {
			x.Web = append(x.Web, fmt.Sprintf("%s=%d", p.URL, p.StatusCode))
		}
	}
	return x
}
