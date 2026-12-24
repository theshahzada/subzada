package insight

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

// Analyze compares the hosts of r with each other. The most urgent conclusions
// come first.
func Analyze(r *model.Result) []model.Insight {
	var out []model.Insight
	add := func(kind, text string, hosts []string) {
		if len(hosts) > 0 {
			slices.Sort(hosts)
			out = append(out, model.Insight{Kind: kind, Text: text, Hosts: hosts})
		}
	}
	add("takeover", "alias to a service or name that nobody seems to use; check whether somebody else could claim it", takeover(r))
	for _, x := range r.Storage {
		what := x.Provider + " \"" + x.Name + "\""
		switch x.Access {
		case "missing":
			add("missing-storage", "uses "+what+", which does not exist; check whether somebody else could create it", slices.Clone(x.Hosts))
		case "listable":
			add("open-storage", "uses "+what+", whose files anyone can list", slices.Clone(x.Hosts))
		}
	}
	var v []string
	for _, x := range r.VHosts {
		if !slices.Contains(v, x.Name) {
			v = append(v, x.Name)
		}
	}
	add("hidden-site", "delivered by a server although DNS does not lead there", v)
	add("copy", "same page as the production host, so a copy of it is public", copies(r))
	expired, soon := certificates(r)
	add("certificate", "expired certificate", expired)
	add("certificate", "certificate ends within 14 days", soon)
	add("internal-address", "internal address in public DNS", internal(r))
	if name, hosts := outliers(r); name != "" {
		add("outlier", "outside "+name+", which nearly all others use; forgotten, or run by somebody else?", hosts)
	}
	if r.Baseline != nil {
		var fresh []string
		for _, h := range r.Hosts {
			if h.New && len(h.HTTP) > 0 {
				fresh = append(fresh, h.Name)
			}
		}
		add("new-service", "new since the last scan, with a web service", fresh)
	}
	for _, g := range groups(r) {
		add("same-application", "probably one application ("+g.title+"); what is true for one is probably true for all", g.hosts)
	}
	return out
}

func takeover(r *model.Result) (l []string) {
	for _, h := range r.Hosts {
		if h.Status == model.Dangling || slices.ContainsFunc(h.HTTP, func(p model.HTTP) bool { return p.Unclaimed != "" }) {
			l = append(l, h.Name)
		}
	}
	return l
}

var testWords = []string{"dev", "develop", "test", "qa", "uat", "stage", "staging", "stg", "preprod", "sandbox", "beta", "old", "new"}

// title returns the title of the page that h delivers, if it is a real page.
func title(h *model.Host) string {
	for _, p := range h.HTTP {
		if p.StatusCode == 200 && len(p.Title) > 3 {
			return p.Title
		}
	}
	return ""
}

// copies finds test systems with the page of their production system. The
// name without the test word leads there: staging.shop to shop, dev to www.
func copies(r *model.Result) (l []string) {
	titles := map[string]string{}
	for _, h := range r.Hosts {
		titles[h.Name] = title(h)
	}
	for _, h := range r.Hosts {
		sub, ok := strings.CutSuffix(h.Name, "."+r.Domain)
		if !ok || titles[h.Name] == "" {
			continue
		}
		var rest []string
		found := false
		for label := range strings.SplitSeq(sub, ".") {
			parts := strings.Split(label, "-")
			kept := slices.DeleteFunc(slices.Clone(parts), func(p string) bool {
				return slices.Contains(testWords, strings.TrimRight(p, "0123456789"))
			})
			found = found || len(kept) < len(parts)
			if len(kept) > 0 {
				rest = append(rest, strings.Join(kept, "-"))
			}
		}
		if !found {
			continue
		}
		twins := []string{strings.Join(append(rest, r.Domain), ".")}
		if len(rest) == 0 {
			twins = append(twins, "www."+r.Domain)
		}
		if slices.ContainsFunc(twins, func(t string) bool { return titles[t] == titles[h.Name] }) {
			l = append(l, h.Name)
		}
	}
	return l
}

func certificates(r *model.Result) (expired, soon []string) {
	for _, h := range r.Hosts {
		for _, p := range h.HTTP {
			if p.TLS == nil {
				continue
			}
			if p.TLS.NotAfter.Before(r.Started) {
				expired = append(expired, h.Name)
				break
			}
			if p.TLS.NotAfter.Before(r.Started.Add(14 * 24 * time.Hour)) {
				soon = append(soon, h.Name)
				break
			}
		}
	}
	return expired, soon
}

func internal(r *model.Result) (l []string) {
	for _, h := range r.Hosts {
		if slices.ContainsFunc(slices.Concat(h.A, h.AAAA), func(a string) bool {
			ip, err := netip.ParseAddr(a)
			return err == nil && ip.IsPrivate()
		}) {
			l = append(l, h.Name)
		}
	}
	return l
}

// outliers returns the hosts outside the network that nearly all others share.
// With fewer than eight hosts there is no usual network to speak of.
func outliers(r *model.Result) (usual string, hosts []string) {
	on := map[int][]string{}
	names := map[int]string{}
	total := 0
	for _, h := range r.Hosts {
		if len(h.Networks) > 0 {
			n := h.Networks[0]
			on[n.ASN] = append(on[n.ASN], h.Name)
			names[n.ASN] = n.Name
			total++
		}
	}
	for asn, l := range on {
		if total < 8 || len(l) == total || len(l)*10 < total*8 {
			continue
		}
		for other, x := range on {
			if other != asn {
				hosts = append(hosts, x...)
			}
		}
		if usual = names[asn]; usual == "" {
			usual = fmt.Sprintf("AS%d", asn)
		}
		return usual, hosts
	}
	return "", nil
}

type group struct {
	title string
	hosts []string
}

// groups finds applications that run on at least three hosts. Icon and title
// must both agree, because many different sites share one of them.
func groups(r *model.Result) []group {
	by := map[string]*group{}
	for _, h := range r.Hosts {
		for _, p := range h.HTTP {
			if p.StatusCode != 200 || p.FaviconHash == nil || p.Title == "" {
				continue
			}
			k := fmt.Sprint(*p.FaviconHash, " ", p.Title)
			if by[k] == nil {
				by[k] = &group{title: p.Title}
			}
			by[k].hosts = append(by[k].hosts, h.Name)
			break
		}
	}
	var out []group
	for _, k := range slices.Sorted(maps.Keys(by)) {
		if len(by[k].hosts) >= 3 {
			out = append(out, *by[k])
		}
	}
	return out
}
