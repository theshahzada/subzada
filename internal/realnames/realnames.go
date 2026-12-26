// Package realnames reads a public list of host names, such as the Cisco Umbrella
// list of popular ones, to measure guessing without contacting anybody. Only
// tests and the benchmark use it, and no part of such a list is in Subzada.
package realnames

import (
	"bufio"
	"hash/fnv"
	"os"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Org is what the list says about one organization.
type Org struct {
	Domain string
	Given  []string
	Hidden map[string]bool
}

// Hash decides things that must be the same in every run.
func Hash(parts ...string) uint64 {
	h := fnv.New64a()
	for _, p := range parts {
		_, _ = h.Write([]byte(p + "\x00"))
	}
	x := h.Sum64() // FNV alone spreads short texts badly over the high bits
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	return x ^ x>>33
}

// Read groups a list of host names, one per line and optionally with a
// rank in front, by organization. Every organization belongs to one of two parts:
// rules may be made and tuned with "dev", and only "test" gives results.
//
// Popularity lists add every level above a name (eu.example.com for
// api.eu.example.com), whether it is a host or not. Such names say nothing, so
// they are left out.
func Read(path, part string, least, most int) ([]Org, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	hosts := map[string][]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if _, name, ok := strings.Cut(line, ","); ok {
			line = name
		}
		h := strings.ToLower(strings.TrimSuffix(line, "."))
		d, err := publicsuffix.EffectiveTLDPlusOne(h)
		if err != nil || d == h || strings.HasSuffix(h, ".arpa") {
			continue // reverse DNS is no organization, only endless numbers
		}
		if inTest := Hash("part", d)%2 == 1; inTest == (part == "test") {
			hosts[d] = append(hosts[d], h)
		}
	}
	var out []Org
	for d, l := range hosts {
		slices.Sort(l)
		l = slices.Compact(l)
		above := map[string]bool{}
		for _, h := range l {
			for _, p, ok := strings.Cut(h, "."); ok && p != d; _, p, ok = strings.Cut(p, ".") {
				above[p] = true
			}
		}
		l = slices.DeleteFunc(l, func(h string) bool { return above[h] })
		if len(l) < least || len(l) > most {
			continue
		}
		o := Org{Domain: d, Hidden: map[string]bool{}}
		for _, h := range l {
			if Hash("hide", h)%2 == 0 {
				o.Hidden[h] = true
			} else {
				o.Given = append(o.Given, h)
			}
		}
		if len(o.Hidden) > 0 && len(o.Given) > 0 {
			out = append(out, o)
		}
	}
	slices.SortFunc(out, func(a, b Org) int { return strings.Compare(a.Domain, b.Domain) })
	return out, sc.Err()
}
