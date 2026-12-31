package engine

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/wordlist"
)

// nextSteps looks at what this scan did not do and what it found, and says
// what the missing techniques would try and cost. It sends nothing.
func (s *scan) nextSteps() []model.NextStep {
	o := s.Options
	if !o.Resolve || len(s.hosts) == 0 {
		return nil
	}
	known := s.existing()
	var out []model.NextStep
	// Cheap and certain steps first, then those that find most for their queries.
	if !o.ZoneChecks {
		levels := 0
		seen := map[string]bool{}
		for _, h := range known {
			if z := names.Parent(h); z != s.root && names.Under(z, s.root) && !seen[z] {
				seen[z] = true
				levels++
			}
		}
		q := 50 + 3*min(levels, maxDelegated)
		out = append(out, model.NextStep{Flags: "--zone-checks", Reason: fmt.Sprintf("zone transfers, NSEC walks and SRV records not tried for the root and %s",
			plural(min(levels, maxDelegated), "possible sub-zone")), Queries: q})
	}
	if !o.Brute {
		n := len(s.Words)
		if n == 0 { // the list is only read for a scan that uses it
			n = len(wordlist.Builtin())
		}
		out = append(out, model.NextStep{Flags: "--brute", Reason: plural(n, "built-in label") + " not tried", Candidates: n, Queries: n})
	}
	if !o.Recursive {
		var busy []string
		for _, z := range s.zones(s.visited, 50) {
			if z.hosts >= minZoneHosts && z.name != s.root {
				busy = append(busy, z.name)
			}
		}
		if len(busy) > 0 {
			flags := "--recursive"
			if !o.Brute {
				flags += " --brute" // recursion guesses labels only with brute force
			}
			out = append(out, model.NextStep{Flags: flags, Reason: fmt.Sprintf("%s with %d or more hosts each not searched: %s",
				plural(len(busy), "sub-zone"), minZoneHosts, listShort(busy, 3)),
				Candidates: len(busy), Queries: len(busy) * recursiveWord})
		}
	}
	if !o.Permute {
		reason := "variations of the names found were not tried"
		if l := numberedSeries(known); len(l) > 0 {
			reason += fmt.Sprintf(", with %s such as %s", plural(len(l), "numbered series", "numbered series"), l[0])
		}
		out = append(out, model.NextStep{Flags: "--permute", Reason: reason, Queries: o.Permutations})
	}
	return out
}

// numberedSeries returns name patterns such as "web#.example.com" that have
// two or more known members, the largest first.
func numberedSeries(known []string) []string {
	count := map[string]int{}
	for _, h := range known {
		label, rest, _ := strings.Cut(h, ".")
		word := strings.TrimRight(label, "0123456789")
		if word != label && word != "" {
			count[word+"#."+rest]++
		}
	}
	var out []string
	for p, n := range count {
		if n >= 2 {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(count[b]-count[a], strings.Compare(a, b)) })
	return out
}

func listShort(l []string, n int) string {
	if len(l) <= n {
		return strings.Join(l, ", ")
	}
	return strings.Join(l[:n], ", ") + fmt.Sprintf(" and %d more", len(l)-n)
}
