package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/store"
)

// explain shows the evidence for one host from the stored scans.
func (a *App) explain(args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return usagef("explain needs one host, such as subzada explain www.example.com")
	}
	name, ok := names.Normalize(args[0])
	if !ok {
		return usagef("%q is not a host name", args[0])
	}
	s, err := a.openStore()
	if err != nil {
		return err
	}
	domain, err := covering(s, name)
	if err != nil {
		return err
	}
	ids, err := s.List(domain)
	if err != nil {
		return err
	}
	var latest *model.Result
	var h *model.Host
	seen, id := 0, ""
	for _, x := range slices.Backward(ids) {
		r, err := s.Load(domain, x)
		if err != nil {
			continue
		}
		if latest == nil {
			latest = r
		}
		if i := slices.IndexFunc(r.Hosts, func(h *model.Host) bool { return h.Name == name }); i >= 0 {
			if seen++; h == nil {
				h, id = r.Hosts[i], x
			}
		}
	}
	if h == nil {
		return fmt.Errorf("%s is in none of the %s of %s: no source named it, or DNS did not confirm it", name, count(len(ids), "stored scan"), domain)
	}
	out := func(k, v string) {
		if v != "" {
			fmt.Fprintf(a.Stdout, "  %-12s %s\n", k, clean(v))
		}
	}
	fmt.Fprintf(a.Stdout, "%s\n", h.Name)
	out("In scans", fmt.Sprintf("%d of %d stored, last in %s", seen, len(ids), id))
	if ids[len(ids)-1] != id {
		out("Now", "missing from the latest scan")
		if slices.ContainsFunc(latest.Unconfirmed, func(x *model.Host) bool { return x.Name == name }) {
			out("", "that scan could neither confirm it nor rule it out")
		}
	}
	out("First seen", h.FirstSeen.Local().Format("2006-01-02 15:04"))
	out("DNS", string(h.Status)+"  "+strings.Join(slices.Concat(h.A, h.AAAA), " "))
	if h.Confidence != "" {
		out("Confidence", h.Confidence+": "+h.Basis)
	}
	out("Alias of", strings.Join(h.CNAME, " -> "))
	out("Hosted by", h.Hosting)
	for _, n := range h.Networks {
		out("Network", strings.TrimSpace(fmt.Sprintf("AS%d %s  %s %s", n.ASN, n.Name, n.Prefix, n.Country)))
	}
	var data, own []string
	for _, src := range h.Sources {
		if what := techniques[src]; what != "" {
			own = append(own, what)
		} else {
			data = append(data, src)
		}
	}
	out("Named by", strings.Join(data, ", "))
	out("Also found", strings.Join(own, ", "))
	var first []string
	for _, src := range h.FirstSources {
		if what := techniques[src]; what != "" {
			src = what
		}
		first = append(first, src)
	}
	out("First found", strings.Join(first, ", "))
	if h.WildcardMatch {
		out("Caution", "answers like the wildcard of its zone; kept because of a certificate, several sources or an earlier scan")
	}
	for _, p := range h.HTTP {
		out("Web", strings.TrimSpace(fmt.Sprintf("%s  %d  %s", p.URL, p.StatusCode, p.Title)))
	}
	out("Priority", fmt.Sprintf("%s (%d points)", h.Priority, h.Score))
	for _, r := range h.Reasons {
		out("", "+ "+r)
	}
	for i, x := range ids[1:] {
		before, err1 := s.Load(domain, ids[i])
		after, err2 := s.Load(domain, x)
		if err1 != nil || err2 != nil {
			continue
		}
		for _, c := range store.CompareSnapshots(before, after) {
			if c.Host == name {
				out("Change", after.Started.Local().Format("2006-01-02 15:04")+"  "+strings.TrimSpace(c.Kind+" "+c.Field+" "+c.Before+" -> "+c.After))
			}
		}
	}
	return nil
}

// covering returns the most specific scanned domain that name belongs to.
func covering(s *store.Store, name string) (domain string, err error) {
	domains, err := s.Domains()
	if err != nil {
		return "", err
	}
	for _, d := range domains {
		if names.Under(name, d) && len(d) > len(domain) || name == d {
			domain = d
		}
	}
	if domain == "" {
		return "", fmt.Errorf("no stored scan covers %s", name)
	}
	return domain, nil
}

// techniques describes the names that the engine uses for its own methods.
var techniques = map[string]string{
	"input": "given as the target", "history": "known from an earlier scan", "dns-records": "mentioned in a DNS record",
	"zone-transfer": "zone transfer", "nsec-walk": "NSEC walk", "srv-records": "SRV record", "bruteforce": "guessed from the wordlist",
	"permutation": "guessed from similar names", "http-response": "mentioned by a web server or certificate",
	"imported": "in the file given with --known", "reverse-dns": "reverse DNS of a known address",
	"javascript":       "mentioned in a JavaScript file of the target",
	"learned-patterns": "guessed from the naming patterns of the target",
	"ai-model":         "guessed by a language model, then confirmed by DNS",
}
