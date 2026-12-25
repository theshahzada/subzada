// Package permute guesses new names from the names that were already found.
//
// It learns how the target builds its names - which words it uses, which
// separators, which numbers - and applies that vocabulary to the known names.
// Candidates are scored, so a limited query budget goes to the most plausible
// guesses first.
package permute

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/theshahzada/subzada/internal/names"
)

// swaps are groups of words that commonly replace each other.
var swaps = [][]string{
	{"dev", "development", "test", "testing", "qa", "uat", "stage", "staging", "stg", "preprod", "pre", "sandbox", "demo", "beta", "prod", "production"},
	{"internal", "int", "external", "ext", "public", "private"},
	{"us", "eu", "uk", "asia", "apac", "emea"},
	{"east", "west", "north", "south", "central"},
	{"blue", "green", "canary"},
	{"primary", "secondary", "backup", "dr"},
	{"admin", "api", "app", "web", "portal", "auth", "static", "cdn"},
	{"v1", "v2", "v3"},
}

// affixes are added to known names when the target has no better words.
var affixes = []string{"dev", "test", "staging", "stg", "qa", "uat", "prod", "api", "admin", "internal", "old", "new", "beta", "v2", "backup"}

// Generate returns up to limit candidates for root, the best first. hosts are
// names that are known to exist. Candidates that skip accepts are left out and do
// not count; skip may be nil.
func Generate(hosts []string, root string, limit int, skip func(string) bool) []string {
	if limit <= 0 {
		return nil
	}
	known := make(map[string]bool, len(hosts))
	vocab := map[string]int{}
	seps := map[string]int{}
	numbered := 0 // names of the target that end in a number
	var bases []string
	for _, h := range hosts {
		if known[h] || !names.Under(h, root) || strings.Contains(h, "_") {
			continue
		}
		known[h] = true
		bases = append(bases, h)
		for l := range strings.SplitSeq(strings.TrimSuffix(h, "."+root), ".") {
			toks := strings.Split(l, "-")
			seps["-"] += len(toks) - 1
			for _, t := range toks {
				w := strings.TrimRight(t, "0123456789")
				if w != "" && w != t {
					numbered++
				}
				if len(w) >= 2 && len(w) <= 12 {
					vocab[w]++
				}
			}
		}
	}
	slices.Sort(bases)

	// score maps a candidate to its best score. Very large result sets would
	// need much memory, so when the map is full, the worse half goes and
	// nothing as bad as it comes in again.
	score := map[string]int{}
	maxEntries := max(limit*8, 50_000)
	floor := 0
	add := func(label, rest string, s int) {
		if s <= floor {
			return
		}
		h := label + "." + rest
		if old, ok := score[h]; ok {
			score[h] = max(old, s) + 1 // reached in more than one way
			return
		}
		if known[h] || !names.Valid(h) || skip != nil && skip(h) {
			return
		}
		if len(score) >= maxEntries {
			floor = max(floor, prune(score, maxEntries/2, limit))
			maxEntries = max(maxEntries, 2*len(score))
		}
		score[h] = s
	}

	words := topWords(vocab, 40)
	// A target that never uses dashes probably joins words directly.
	joiners := []string{"-"}
	if seps["-"] == 0 {
		joiners = []string{"-", ""}
	}
	first := 25 + 10*min(numbered, 3) // a target that numbers its hosts does so again
	for _, h := range bases {
		label, rest, _ := strings.Cut(h, ".")
		toks := strings.Split(label, "-")
		for i, t := range toks {
			with := func(n string) string {
				c := slices.Clone(toks)
				c[i] = n
				return strings.Join(c, "-")
			}
			for _, n := range neighbours(t) {
				add(with(n), rest, 100)
			}
			word := strings.TrimRight(t, "0123456789")
			if word == t && i == len(toks)-1 && len(t) > 1 { // mail suggests mail2
				for _, n := range []string{"1", "2", "01", "02"} {
					add(with(t+n), rest, first)
				}
			}
			for _, g := range swaps {
				if !slices.Contains(g, word) {
					continue
				}
				for _, alt := range g {
					if alt != word {
						// Words that the target uses elsewhere come first.
						add(with(alt+t[len(word):]), rest, 60+10*min(vocab[alt], 4))
					}
				}
			}
			if len(toks) > 1 {
				for _, w := range words {
					add(with(w), rest, 20+5*min(vocab[w], 6))
				}
			}
		}
		if len(toks) > 1 { // api-dev suggests api
			add(strings.Join(toks[:len(toks)-1], "-"), rest, 55)
			add(strings.Join(toks[1:], "-"), rest, 55)
		}
		for _, j := range joiners {
			for k, list := range [][]string{affixes, words} {
				for _, w := range list {
					if w == label {
						continue
					}
					s := 30 - 15*k + 5*min(vocab[w], 5)
					if j == "" {
						s -= 10
					}
					add(label+j+w, rest, s)
					add(w+j+label, rest, s)
				}
			}
		}
		// The words of one zone often repeat in its siblings.
		if rest != root {
			for _, w := range words {
				add(w, rest, 25+5*min(vocab[w], 6))
			}
		}
	}

	out := make([]string, 0, len(score))
	for h := range score {
		out = append(out, h)
	}
	slices.SortFunc(out, func(a, b string) int {
		return cmp.Or(cmp.Compare(score[b], score[a]), cmp.Compare(a, b))
	})
	return out[:min(limit, len(out))]
}

// prune removes the worst entries until at most keep are left, but never so
// many that fewer than need remain. It returns the highest score that it removed.
func prune(score map[string]int, keep, need int) (floor int) {
	count := map[int]int{}
	for _, s := range score {
		count[s]++
	}
	left := len(score)
	for _, s := range slices.Sorted(maps.Keys(count)) {
		if left <= keep || left-count[s] < need {
			break
		}
		left -= count[s]
		floor = s
	}
	maps.DeleteFunc(score, func(_ string, s int) bool { return s <= floor })
	return floor
}

func topWords(vocab map[string]int, n int) []string {
	out := make([]string, 0, len(vocab))
	for w := range vocab {
		out = append(out, w)
	}
	slices.SortFunc(out, func(a, b string) int {
		return cmp.Or(cmp.Compare(vocab[b], vocab[a]), cmp.Compare(a, b))
	})
	return out[:min(n, len(out))]
}

// neighbours returns tokens with nearby numbers and the same zero padding:
// web03 gives web01, web02, web04 and so on. It adds the word without a number
// and the start of the series in the other common padding.
func neighbours(tok string) []string {
	word := strings.TrimRight(tok, "0123456789")
	digits := tok[len(word):]
	if digits == "" || len(digits) > 4 {
		return nil
	}
	n, _ := strconv.Atoi(digits)
	lo, hi := max(n-3, 0), n+3
	if n < 10 {
		lo, hi = 0, max(10, hi)
	}
	var out []string
	for i := lo; i <= hi; i++ {
		if i != n {
			out = append(out, fmt.Sprintf("%s%0*d", word, len(digits), i))
		}
	}
	if len(word) > 1 {
		out = append(out, word)
		switch len(digits) {
		case 1:
			out = append(out, word+"01", word+"02")
		case 2:
			out = append(out, word+"1", word+"2")
		}
	}
	return out
}
