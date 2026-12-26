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

// chance is how often a guess for each reason was right on the host names of
// some 2,700 real organizations, half of whose names were hidden. TestCalibrate
// measures it. The list has popular names only, which leaves out most hosts for
// tests and internal use, so the values marked "set by hand" are higher than measured.
var chance = [features]float32{
	nextNumber: 0.139, nearNumber: 0.042, lowNumber: 0.0038, noNumber: 0.023,
	firstNumber:    0.0020, // set by hand, 0.0008 measured
	firstNumberFew: 0.0010, // set by hand, 0.0007 measured
	swapKnown:      0.047, swapNew: 0.0058,
	wordOften: 0.0028, wordSome: 0.0023, wordOnce: 0.0010,
	dropped:    0.032,
	affixKnown: 0.0020, // set by hand, 0.0002 measured
	affixNew:   0.0005, // set by hand, 0.00002 measured
	joinOften:  0.00011, joinSome: 0.00006, glued: 0.00001,
	partOften: 0.0015, partSome: 0.0036,
	kinMany: 0.242, kinClose: 0.086, kinTwo: 0.034, kinSibling: 0.064, kinOneOften: 0.039, kinOne: 0.0065,
	siblingOften: 0.023, siblingSome: 0.012, siblingOnce: 0.0017,
	rootOften: 0.016, rootOnce: 0.0026, topOften: 0.0008,
	// The list has every level above its names, host or not, so it cannot tell
	// about these. They are set by hand after checked scans of nsf.gov and
	// ftc.gov: 22 of 42 levels were hosts, and 25 of 272 hosts had a www name.
	level: 0.5, wwwOften: 0.1, wwwSome: 0.03, wwwNever: 0.002,
	series: 0.023,
}

// feature is a reason to believe that a name exists.
type feature int

// The features, with the share of names that existed among those guessed for
// this reason only or together with others.
const (
	nextNumber     feature = iota // web03 for web02 or web04
	nearNumber                    // up to three away
	lowNumber                     // web07 for web1, web01 for web1
	noNumber                      // web for web2
	firstNumber                   // mail2 for mail
	firstNumberFew                // the same, where the target numbers few hosts
	swapKnown                     // api-dev for api-prod, dev is used elsewhere
	swapNew                       // the same with a word new to the target
	wordOften                     // a word of the target in place of another one
	wordSome
	wordOnce
	dropped    // api for api-dev
	affixKnown // api-dev for api, dev is used elsewhere
	affixNew   // the same with a word new to the target
	joinOften  // api-shop for api, shop is a common word of the target
	joinSome   // the same with a rare one
	partOften  // a part of names, such as api of api-dev, alone in a zone
	partSome
	glued        // apidev for api
	kinMany      // the label of several zones, each with two labels or more in common
	kinClose     // the label of a zone that has three labels or more in common
	kinTwo       // two in common
	kinSibling   // one in common, side by side
	kinOneOften  // one in common, and the label is in several zones
	kinOne       // one in common
	siblingOften // zones side by side, and the label is in three zones or more
	siblingSome  // in two zones
	siblingOnce
	rootOften // the label of a sub-zone at the top, seen in several zones
	rootOnce
	topOften // the label at the top in a sub-zone, or from any other zone
	level    // a level between a known host and the root
	wwwOften // www in front of a host, where a tenth of the names have it
	wwwSome  // where fewer have it
	wwwNever // where none has it, apart from the main domain
	series   // all short numbers or letters, where a zone has some of them
	features
)

// Generate returns up to limit candidates for root, the best first. hosts are
// names that are known to exist. Candidates that skip accepts are left out and do
// not count; skip may be nil.
func Generate(hosts []string, root string, limit int, skip func(string) bool) []string {
	return generate(hosts, root, limit, skip, nil)
}

// generate calls trace, if set, for every candidate and every reason for it.
func generate(hosts []string, root string, limit int, skip func(string) bool, trace func(string, feature)) []string {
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

	// score maps a candidate to the chance that it exists. Very large result
	// sets would need much memory, so when the map is full, the worse half goes
	// and nothing as bad as it comes in again.
	score := map[string]float32{}
	maxEntries := max(limit*4, 10_000)
	floor := float32(0)
	add := func(label, rest string, f feature) {
		p := chance[f]
		if p <= floor {
			return
		}
		h := label + "." + rest
		if old, ok := score[h]; ok {
			score[h] = 1 - (1-old)*(1-p) // independent reasons add up
			if trace != nil {
				trace(h, f)
			}
			return
		}
		if known[h] || !names.Valid(h) || skip != nil && skip(h) {
			return
		}
		if len(score) >= maxEntries {
			floor = max(floor, prune(score, maxEntries/2, limit))
			maxEntries = max(maxEntries, 2*len(score))
		}
		score[h] = p
		if trace != nil {
			trace(h, f)
		}
	}

	kin(bases, root, add)
	above(bases, root, add)
	words := topWords(vocab, 40)
	// A target that never uses dashes probably joins words directly.
	joiners := []string{"-"}
	if seps["-"] == 0 {
		joiners = []string{"-", ""}
	}
	for _, h := range bases {
		label, rest, _ := strings.Cut(h, ".")
		toks := strings.Split(label, "-")
		for i, t := range toks {
			with := func(n string) string {
				c := slices.Clone(toks)
				c[i] = n
				return strings.Join(c, "-")
			}
			neighbours(t, func(n string, f feature) { add(with(n), rest, f) })
			word := strings.TrimRight(t, "0123456789")
			if word == t && i == len(toks)-1 && len(t) > 1 { // mail suggests mail2
				f := firstNumberFew
				if numbered >= 3 {
					f = firstNumber
				}
				for _, n := range []string{"1", "2", "01", "02"} {
					add(with(t+n), rest, f)
				}
			}
			for _, g := range swaps {
				if !slices.Contains(g, word) {
					continue
				}
				for _, alt := range g {
					if alt == word {
						continue
					}
					f := swapNew
					if vocab[alt] > 0 {
						f = swapKnown
					}
					add(with(alt+t[len(word):]), rest, f)
				}
			}
			if len(toks) > 1 {
				for _, w := range words {
					if w == word {
						continue
					}
					f := wordOnce
					if vocab[w] >= 5 {
						f = wordOften
					} else if vocab[w] >= 2 {
						f = wordSome
					}
					add(with(w), rest, f)
				}
			}
		}
		if len(toks) > 1 { // api-dev suggests api
			add(strings.Join(toks[:len(toks)-1], "-"), rest, dropped)
			add(strings.Join(toks[1:], "-"), rest, dropped)
		}
		for _, j := range joiners {
			for k, list := range [][]string{affixes, words} {
				for _, w := range list {
					if w == label {
						continue
					}
					var f feature
					switch {
					case j == "":
						f = glued
					case k == 0 && vocab[w] > 0:
						f = affixKnown
					case k == 0:
						f = affixNew
					case vocab[w] >= 3:
						f = joinOften
					default:
						f = joinSome
					}
					add(label+j+w, rest, f)
					add(w+j+label, rest, f)
				}
			}
		}
	}

	done := map[string]bool{}
	for _, h := range bases {
		_, zone, _ := strings.Cut(h, ".")
		if h == root || done[zone] {
			continue
		}
		done[zone] = true
		for _, w := range words {
			if vocab[w] >= 3 {
				add(w, zone, partOften)
			} else {
				add(w, zone, partSome)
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

// maxKin limits how many zones are compared with each other.
const maxKin = 400

// kin suggests the labels of one zone for others. Zones that have labels in
// common were often set up in the same way: if eu and us both have api and
// login, then a cdn in eu suggests one in us.
func kin(bases []string, root string, add func(label, rest string, f feature)) {
	zones := map[string]map[string]bool{} // zone -> labels
	for _, h := range bases {
		for {
			label, zone, _ := strings.Cut(h, ".")
			if zones[zone] == nil {
				zones[zone] = map[string]bool{}
			}
			zones[zone][label] = true
			if zone == root || zone == "" {
				break
			}
			h = zone
		}
	}
	// The zones with the most labels say the most.
	list := slices.SortedFunc(maps.Keys(zones), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(zones[b]), len(zones[a])), cmp.Compare(a, b))
	})
	list = list[:min(len(list), maxKin)]
	in := map[string]int{} // in how many zones a label is
	for _, z := range list {
		for l := range zones[z] {
			in[l]++
		}
	}
	for _, z := range list {
		best := map[string]feature{}
		votes := map[string]int{} // zones with two labels or more in common that have it
		_, up, _ := strings.Cut(z, ".")
		for _, other := range list {
			if other == z {
				continue
			}
			common := 0
			for l := range zones[z] {
				if zones[other][l] {
					common++
				}
			}
			_, otherUp, _ := strings.Cut(other, ".")
			sibling := z != root && other != root && up == otherUp
			for l := range zones[other] {
				if zones[z][l] {
					continue
				}
				if common >= 2 {
					votes[l]++
				}
				var f feature
				switch {
				case common >= 3:
					f = kinClose
				case common == 2:
					f = kinTwo
				case common == 1 && sibling:
					f = kinSibling
				case common == 1 && in[l] >= 2:
					f = kinOneOften
				case common == 1:
					f = kinOne
				case sibling && in[l] >= 3:
					f = siblingOften
				case sibling && in[l] == 2:
					f = siblingSome
				case sibling:
					f = siblingOnce
				case z == root && in[l] >= 2:
					f = rootOften
				case z == root:
					f = rootOnce
				case in[l] >= 3:
					f = topOften
				default:
					continue
				}
				if old, ok := best[l]; !ok || chance[f] > chance[old] {
					best[l] = f
				}
			}
		}
		for l, f := range best {
			if votes[l] >= 2 {
				f = kinMany
			}
			add(l, z, f)
		}
		letters, numbers := 0, 0
		for l := range zones[z] {
			if len(l) == 1 && l[0] >= 'a' && l[0] <= 'z' {
				letters++
			} else if _, err := strconv.Atoi(l); err == nil && len(l) <= 2 {
				numbers++
			}
		}
		if letters >= 2 {
			for c := 'a'; c <= 'z'; c++ {
				add(string(c), z, series)
			}
		}
		if numbers >= 2 {
			for i := range 100 {
				add(strconv.Itoa(i), z, series)
			}
		}
	}
}

// prune removes the worst entries until at most keep are left, but never so
// many that fewer than need remain. It returns the highest score that it removed.
func prune(score map[string]float32, keep, need int) (floor float32) {
	count := map[float32]int{}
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
	maps.DeleteFunc(score, func(_ string, s float32) bool { return s <= floor })
	return floor
}

// above suggests the levels between known hosts and the root, which exist and are
// often hosts themselves (login.unit7.example.com suggests unit7.example.com),
// and www in front of each host.
func above(bases []string, root string, add func(label, rest string, f feature)) {
	levels := map[string]bool{}
	www := 0
	for _, h := range bases {
		for p := names.Parent(h); names.Under(p, root); p = names.Parent(p) {
			levels[p] = true
		}
		if strings.HasPrefix(h, "www.") && h != "www."+root {
			www++
		}
	}
	for _, p := range slices.Sorted(maps.Keys(levels)) {
		label, rest, _ := strings.Cut(p, ".")
		add(label, rest, level)
	}
	f := wwwNever
	switch {
	case www*10 >= len(bases):
		f = wwwOften
	case www > 0:
		f = wwwSome
	}
	for _, h := range bases {
		if !strings.HasPrefix(h, "www.") {
			add("www", h, f)
		}
	}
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

// neighbours proposes tokens with nearby numbers and the same zero padding:
// web03 gives web01, web02, web04 and so on. It adds the word without a number
// and the start of the series in the other common padding.
func neighbours(tok string, add func(string, feature)) {
	word := strings.TrimRight(tok, "0123456789")
	digits := tok[len(word):]
	if digits == "" || len(digits) > 4 {
		return
	}
	n, _ := strconv.Atoi(digits)
	lo, hi := max(n-3, 0), n+3
	if n < 10 {
		lo, hi = 0, max(10, hi)
	}
	for i := lo; i <= hi; i++ {
		f := lowNumber
		switch d := max(i-n, n-i); {
		case d == 0:
			continue
		case d == 1:
			f = nextNumber
		case d <= 3:
			f = nearNumber
		}
		add(fmt.Sprintf("%s%0*d", word, len(digits), i), f)
	}
	if len(word) > 1 {
		add(word, noNumber)
		switch len(digits) {
		case 1:
			add(word+"01", lowNumber)
			add(word+"02", lowNumber)
		case 2:
			add(word+"1", lowNumber)
			add(word+"2", lowNumber)
		}
	}
}
