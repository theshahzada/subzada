package ai

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/theshahzada/subzada/internal/names"
)

// The pattern miner is deterministic and needs no model. It learns the shapes
// in which a target builds its names, such as {service}-{env}.{region}, and
// fills the shapes with words of the same kind. Where the permutation stage
// changes one known name at a time, the miner works on the level of shapes: if
// api-dev and web-prod exist, it proposes api-prod and web-dev, and if the
// target uses eu and us in one position, it proposes the other regions there.

// Word classes. A word belongs to the first class that lists it.
const (
	classEnv     = "env"
	classRegion  = "region"
	classService = "service"
	classVersion = "version"
	classWord    = "word"
	classNumber  = "number"
)

var classWords = []struct {
	class string
	words []string // the common ones first; they are also used as defaults
}{
	{classEnv, []string{"dev", "staging", "test", "qa", "uat", "prod", "stage", "stg", "preprod", "sandbox", "demo", "beta",
		"development", "testing", "tst", "production", "prd", "pre", "alpha", "canary", "perf", "sbx", "int", "lab"}},
	{classRegion, []string{"us", "eu", "uk", "ap", "asia", "apac", "emea", "ca", "au", "in", "sg", "jp", "de", "fr",
		"east", "west", "north", "south", "central", "latam", "me", "ae"}},
	{classService, []string{"api", "app", "admin", "auth", "mail", "vpn", "portal", "web", "cdn", "static", "sso", "login",
		"dashboard", "status", "docs", "git", "ci", "monitor", "grafana", "kibana", "jenkins", "db", "redis", "search",
		"gateway", "gw", "ws", "m", "mobile", "assets", "media", "img", "files", "upload", "smtp", "imap", "mx", "ftp",
		"shop", "store", "blog", "support", "help", "id", "accounts", "pay", "payments", "internal", "intranet"}},
}

var wordClass = func() map[string]string {
	m := map[string]string{}
	for _, c := range classWords {
		for _, w := range c.words {
			if _, dup := m[w]; !dup {
				m[w] = c.class
			}
		}
	}
	return m
}()

func classDefaults(class string) []string {
	for _, c := range classWords {
		if c.class == class {
			return c.words
		}
	}
	return nil
}

// token is one part of a relative name: a word, an optional trailing number
// and the separator that follows it ("-", "." or nothing at the end).
type token struct{ word, num, sep string }

func (t token) class() string {
	switch {
	case t.word == "":
		return classNumber
	case t.word == "v" && t.num != "":
		return classVersion
	}
	if c, ok := wordClass[t.word]; ok {
		return c
	}
	return classWord
}

func (t token) text() string { return t.word + t.num }

func parse(rel string) []token {
	var out []token
	labels := strings.Split(rel, ".")
	for i, l := range labels {
		parts := strings.Split(l, "-")
		for j, p := range parts {
			w := strings.TrimRight(p, "0123456789")
			t := token{word: w, num: p[len(w):]}
			switch {
			case j < len(parts)-1:
				t.sep = "-"
			case i < len(labels)-1:
				t.sep = "."
			}
			out = append(out, t)
		}
	}
	return out
}

func shapeOf(toks []token) string {
	var b strings.Builder
	for _, t := range toks {
		switch c := t.class(); c {
		case classNumber:
			b.WriteString("{n}")
		case classVersion:
			b.WriteString("{version}")
		default:
			b.WriteString("{" + c + "}")
			if t.num != "" {
				b.WriteString("{n}")
			}
		}
		b.WriteString(t.sep)
	}
	return b.String()
}

// Count is a value with how often it was seen.
type Count struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// Patterns is what the miner learned about one domain.
type Patterns struct {
	Root    string             `json:"root"`
	Names   int                `json:"names"`             // names learned from
	Shapes  []Count            `json:"shapes"`            // most common first
	Classes map[string][]Count `json:"classes,omitempty"` // env, region, service, word
	Series  []Count            `json:"series,omitempty"`  // words that carry numbers, with the highest number

	shapes  map[string][][]token        // shape -> parsed names
	slots   map[string][]map[string]int // shape -> slot -> token text -> count
	classes map[string]map[string]int
	memo    map[string][]Count // ranked slot and class words, computed once
}

// rankedSlot returns the words seen in slot i of shape, most common first.
func (p *Patterns) rankedSlot(shape string, i int) []Count {
	k := shape + "\x00" + strconv.Itoa(i)
	if l, ok := p.memo[k]; ok {
		return l
	}
	l := ranked(p.slots[shape][i])
	p.memo[k] = l
	return l
}

// Learn studies the names below root. Names outside root, the root itself and
// names with underscores (service records) are ignored.
func Learn(hosts []string, root string) *Patterns {
	p := &Patterns{Root: root, shapes: map[string][][]token{}, slots: map[string][]map[string]int{}, classes: map[string]map[string]int{}, memo: map[string][]Count{}}
	seen := map[string]bool{}
	series := map[string]int{}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		if seen[h] || h == root || !names.Under(h, root) || strings.Contains(h, "_") {
			continue
		}
		seen[h] = true
		toks := parse(strings.TrimSuffix(h, "."+root))
		shape := shapeOf(toks)
		p.shapes[shape] = append(p.shapes[shape], toks)
		if p.slots[shape] == nil {
			p.slots[shape] = make([]map[string]int, len(toks))
			for i := range toks {
				p.slots[shape][i] = map[string]int{}
			}
		}
		for i, t := range toks {
			p.slots[shape][i][t.text()]++
			c := t.class()
			if c == classNumber || c == classVersion {
				continue
			}
			if p.classes[c] == nil {
				p.classes[c] = map[string]int{}
			}
			p.classes[c][t.word]++
			if n, err := strconv.Atoi(t.num); err == nil && t.num != "" {
				series[t.word] = max(series[t.word], n)
			}
		}
	}
	p.Names = len(seen)
	for s, l := range p.shapes {
		p.Shapes = append(p.Shapes, Count{s, len(l)})
	}
	sortCounts(p.Shapes)
	p.Classes = map[string][]Count{}
	for c, m := range p.classes {
		p.Classes[c] = ranked(m)
	}
	for w, n := range series {
		p.Series = append(p.Series, Count{w, n})
	}
	sortCounts(p.Series)
	return p
}

func ranked(m map[string]int) []Count {
	out := make([]Count, 0, len(m))
	for v, n := range m {
		out = append(out, Count{v, n})
	}
	sortCounts(out)
	return out
}

func sortCounts(l []Count) {
	slices.SortFunc(l, func(a, b Count) int { return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Value, b.Value)) })
}

func values(l []Count, n int) []string {
	out := make([]string, 0, min(n, len(l)))
	for _, c := range l[:min(n, len(l))] {
		out = append(out, c.Value)
	}
	return out
}

// Describe returns a short plain-text summary, used in reports and prompts.
func (p *Patterns) Describe() string {
	if p.Names == 0 {
		return "No names to learn from."
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Learned from %d names below %s.\n", p.Names, p.Root)
	list := func(title string, l []Count, n int) {
		if len(l) == 0 {
			return
		}
		parts := make([]string, 0, n)
		for _, c := range l[:min(n, len(l))] {
			parts = append(parts, fmt.Sprintf("%s (%d)", c.Value, c.Count))
		}
		fmt.Fprintf(&b, "%s: %s\n", title, strings.Join(parts, ", "))
	}
	list("Name shapes", p.Shapes, 8)
	list("Environment words", p.Classes[classEnv], 10)
	list("Region words", p.Classes[classRegion], 10)
	list("Service words", p.Classes[classService], 12)
	list("Other words", p.Classes[classWord], 15)
	if len(p.Series) > 0 {
		parts := make([]string, 0, 8)
		for _, c := range p.Series[:min(8, len(p.Series))] {
			parts = append(parts, fmt.Sprintf("%s up to %d", c.Value, c.Count))
		}
		fmt.Fprintf(&b, "Numbered names: %s\n", strings.Join(parts, ", "))
	}
	return b.String()
}

// option is a token text that can fill a slot, with how plausible it is.
type option struct {
	text  string
	score int
}

// options lists what may stand in slot i of shape, for a name whose token there
// is cur.
func (p *Patterns) options(shape string, i int, cur token) []option {
	var out []option
	seen := map[string]bool{cur.text(): true}
	add := func(t string, s int) {
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, option{t, s})
		}
	}
	for _, c := range p.rankedSlot(shape, i) {
		add(c.Value, 40+5*min(c.Count, 4))
	}
	switch c := cur.class(); c {
	case classEnv, classRegion, classService:
		for _, w := range p.Classes[c] {
			add(w.Value, 25+5*min(w.Count, 4))
		}
		for k, w := range classDefaults(c) {
			if k >= 12 {
				break
			}
			add(w, 12-k/4)
		}
	case classVersion:
		n, _ := strconv.Atoi(cur.num)
		for k := 1; k <= max(n+2, 3); k++ {
			add("v"+strconv.Itoa(k), 20)
		}
	case classWord:
		// Other words only replace each other inside compound names, where
		// one part is fixed; alone they would be a wordlist.
		if len(p.slots[shape]) > 1 {
			for _, w := range p.Classes[classWord][:min(15, len(p.Classes[classWord]))] {
				add(w.Value, 10+3*min(w.Count, 5))
			}
		}
	}
	if cur.num != "" { // web03 suggests web01 to web06, in the same width
		n, _ := strconv.Atoi(cur.num)
		for k := max(n-3, 0); k <= n+3; k++ {
			add(cur.word+fmt.Sprintf("%0*d", len(cur.num), k), 30)
		}
	}
	return out
}

// Candidates returns up to limit new names, the most plausible first. Names
// that skip accepts are left out; skip may be nil.
func (p *Patterns) Candidates(limit int, skip func(string) bool) []string {
	if limit <= 0 || p.Names == 0 {
		return nil
	}
	known := map[string]bool{}
	for _, l := range p.shapes {
		for _, toks := range l {
			known[render(toks, -1, "")] = true
		}
	}
	score := map[string]int{}
	add := func(rel string, s int) {
		if known[rel] {
			return
		}
		h := rel + "." + p.Root
		if !names.Valid(h) {
			return
		}
		if old, ok := score[h]; ok {
			score[h] = max(old, s) + 1 // reached in more than one way
		} else if len(score) < max(limit*8, 20_000) {
			score[h] = s
		}
	}
	for _, sc := range p.Shapes {
		weight := 5 * min(sc.Count, 8)
		for _, toks := range p.shapes[sc.Value] {
			for i, t := range toks {
				for _, o := range p.options(sc.Value, i, t) {
					add(render(toks, i, o.text), o.score+weight)
				}
			}
		}
		// Combinations of the words seen in each position of a common shape.
		slots := p.slots[sc.Value]
		if sc.Count < 2 || len(slots) < 2 || len(slots) > 3 {
			continue
		}
		size := 1
		for _, s := range slots {
			size *= len(s)
		}
		if size > 400 {
			continue
		}
		template := p.shapes[sc.Value][0]
		for _, combo := range product(slots) {
			toks := slices.Clone(template)
			for i := range toks {
				toks[i].word, toks[i].num = combo[i], ""
			}
			add(render(toks, -1, ""), 35+weight)
		}
	}
	out := make([]string, 0, len(score))
	for h := range score {
		if skip == nil || !skip(h) {
			out = append(out, h)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return cmp.Or(cmp.Compare(score[b], score[a]), cmp.Compare(a, b)) })
	return out[:min(limit, len(out))]
}

// render joins toks, with slot i replaced by text when i >= 0.
func render(toks []token, i int, text string) string {
	var b strings.Builder
	for k, t := range toks {
		if k == i {
			b.WriteString(text)
		} else {
			b.WriteString(t.text())
		}
		b.WriteString(t.sep)
	}
	return b.String()
}

// product returns every combination of one key from each slot, in a stable
// order.
func product(slots []map[string]int) [][]string {
	out := [][]string{{}}
	for _, s := range slots {
		keys := slices.Sorted(maps.Keys(s))
		var next [][]string
		for _, prefix := range out {
			for _, k := range keys {
				next = append(next, append(slices.Clone(prefix), k))
			}
		}
		out = next
	}
	return out
}
