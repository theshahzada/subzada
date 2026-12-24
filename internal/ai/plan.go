package ai

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/theshahzada/subzada/internal/model"
)

// Step is a scan or command that would add something to a result.
type Step struct {
	ID      string `json:"id"`
	Command string `json:"command,omitempty"`
	Why     string `json:"why"`
}

// Plan returns what to do next, most useful first. Fixed rules decide, from
// what the scan did and found. A model may only reorder these steps and give
// reasons: it cannot add a command, and nothing runs by itself.
func Plan(r *model.Result) []Step {
	var out []Step
	add := func(id, command, why string, args ...any) {
		out = append(out, Step{id, strings.ReplaceAll(command, "DOMAIN", r.Domain), fmt.Sprintf(why, args...)})
	}
	auto := r.HasMode("auto")
	for _, h := range r.Hosts {
		if takeover(h) {
			add("takeover", "subzada explain "+h.Name, "may be open to a takeover: confirm the evidence before anything else")
			break
		}
	}
	if !r.HasMode("resolve") {
		add("resolve", "subzada -d DOMAIN", "no name was checked with DNS yet")
		return out
	}
	failed := 0
	for _, s := range r.Sources {
		if s.Status == "failed" {
			failed++
		}
	}
	if failed > 0 {
		add("sources", "subzada sources test", "%d data sources failed, so names may be missing", failed)
	}
	if !r.HasMode("probe") && !auto && r.Stats.Live > 0 {
		add("probe", "subzada -d DOMAIN --probe", "no web server was looked at yet")
	}
	if !auto && !r.HasMode("brute") && !r.HasMode("permute") {
		add("active", "subzada -d DOMAIN --active --learn", "only names from data sources were checked, none were guessed")
	}
	if r.HasMode("probe") && !r.HasMode("scripts") && !auto {
		add("scripts", "subzada -d DOMAIN --probe --scripts", "JavaScript files were not searched for host names")
	}
	if slices.ContainsFunc(r.Storage, func(s model.Storage) bool { return s.Access == "" }) {
		add("cloud", "subzada -d DOMAIN --probe --cloud", "the target uses cloud storage whose access was not checked")
	}
	if !r.HasMode("network") && !auto && r.Stats.Live > 1 {
		add("network", "subzada -d DOMAIN --network", "it is not known which networks the hosts are in")
	}
	if n := len(r.Related); n > 0 {
		add("related", "subzada -d "+r.Related[0].Domain, "%d other domains share a certificate with the target: check that they are in scope first", n)
	}
	return out
}

var (
	hostLike = regexp.MustCompile(`(?i)[a-z0-9_](?:[a-z0-9_.-]*[a-z0-9])?`)
	cveLike  = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)
)

// checked marks what a model claims without evidence: hosts of the target
// that the scan does not have, and numbers of vulnerabilities, which no scan
// reports. It returns the text on one line and how much was marked.
func checked(s, root string, known map[string]bool) (string, int) {
	n := 0
	s = hostLike.ReplaceAllStringFunc(oneLine(s), func(w string) string {
		h := strings.ToLower(w)
		if h == root || !strings.HasSuffix(h, "."+root) || known[h] {
			return w
		}
		n++
		return w + " (not in the scan)"
	})
	s = cveLike.ReplaceAllStringFunc(s, func(w string) string {
		n++
		return w + " (not from the scan)"
	})
	return s, n
}
