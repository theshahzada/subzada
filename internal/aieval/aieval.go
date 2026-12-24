// Package aieval measures how useful a language model is to Subzada, with the
// same code that scans and reports use. It sends no DNS queries and contacts
// nothing but the model.
package aieval

import (
	"context"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/ai"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/permute"
	"github.com/theshahzada/subzada/internal/wordlist"
)

// Options changes what is measured.
type Options struct {
	Guesses int           // names to ask for in each domain; 0 means 90
	Rounds  int           // questions they are split over; 0 means 3
	Scan    *model.Result // also hide half of the names of this scan
	Redact  bool
	Only    string       // one of Tasks; empty means all
	Log     func(string) // progress; may be nil
}

// Tasks are the parts of an evaluation.
var Tasks = []string{"guess", "classify", "assess"}

// Guessing is the result for one domain. Baseline is what the word list,
// permutation and naming patterns find without a model.
type Guessing struct {
	Domain                  string
	Known, Hidden, Baseline int
	Proposed, Extra         int // names of the model, and the hidden ones among them that the baseline missed
	Names                   []string
	Time                    time.Duration
	Err                     error
}

// Report is the outcome of an evaluation.
type Report struct {
	Provider, Model string
	Started         time.Time
	Rounds          int
	Guessing        []Guessing
	Judged, Right   int // classification answers
	Wrong           []string
	ClassTime       time.Duration
	ClassErr        error
	Checks          []Check // of the assessment
	AssessTime      time.Duration
	AssessErr       error
	Assessment      string
	Usage           ai.Usage
	Instead         []string // what other models than the requested one answered
}

// Check is one thing that an assessment has to get right.
type Check struct {
	Name string
	OK   bool
}

// Run evaluates p. It stops early only when ctx ends.
func Run(ctx context.Context, p ai.Provider, o Options) *Report {
	if o.Guesses <= 0 {
		o.Guesses = 90
	}
	if o.Rounds <= 0 {
		o.Rounds = 3
	}
	log := o.Log
	if log == nil {
		log = func(string) {}
	}
	r := &Report{Provider: p.Name(), Started: time.Now(), Rounds: o.Rounds}
	seen := ai.UsageOf(p).Instead
	credit := func(task string) {
		now := ai.UsageOf(p).Instead
		for _, m := range slices.Sorted(maps.Keys(now)) {
			if n := now[m] - seen[m]; n > 0 {
				r.Instead = append(r.Instead, fmt.Sprintf("%s: %d by %s", task, n, m))
			}
		}
		seen = now
	}
	list := slices.Clone(zones)
	if o.Scan != nil {
		list = append(list, holdout(o.Scan))
	}
	do := func(task string) bool { return ctx.Err() == nil && (o.Only == "" || o.Only == task) }
	for _, z := range list {
		if !do("guess") {
			break
		}
		log("guessing names of the " + z.name)
		r.Guessing = append(r.Guessing, guess(ctx, p, z, o))
		credit("names of the " + z.name)
	}
	if do("classify") {
		log("classifying hosts")
		r.classify(ctx, p, o)
		credit("classifying")
	}
	if do("assess") {
		log("assessing an attack surface")
		r.assess(ctx, p, o)
		credit("assessment")
	}
	r.Model, r.Usage = ai.Asked(p), ai.UsageOf(p)
	return r
}

// holdout hides about half of the hosts of a real scan. A hash decides, so
// every model gets the same half.
func holdout(r *model.Result) zone {
	z := zone{name: "scan of " + r.Domain, root: r.Domain}
	for _, h := range r.Hosts {
		rel, ok := strings.CutSuffix(h.Name, "."+r.Domain)
		if !ok || h.Status != model.Live && h.Status != model.Dangling {
			continue
		}
		f := fnv.New32a()
		f.Write([]byte(rel))
		if f.Sum32()%2 == 0 {
			z.known = append(z.known, rel)
		} else {
			z.hidden = append(z.hidden, rel)
		}
	}
	return z
}

func guess(ctx context.Context, p ai.Provider, z zone, o Options) Guessing {
	g := Guessing{Domain: z.name, Known: len(z.known), Hidden: len(z.hidden)}
	hidden, tried := map[string]bool{}, map[string]bool{}
	var known []string
	for _, n := range z.known {
		known = append(known, n+"."+z.root)
		tried[n+"."+z.root] = true
	}
	for _, n := range z.hidden {
		hidden[n+"."+z.root] = true
	}
	skip := func(h string) bool { return tried[h] }
	try := func(l []string) (hits []string) {
		for _, h := range l {
			if !tried[h] && hidden[h] {
				hits = append(hits, h)
			}
			tried[h] = true
		}
		known = append(known, hits...)
		return hits
	}
	// The same stages, in the same order, as a scan with --active --learn.
	var list []string
	for _, w := range wordlist.Builtin() {
		list = append(list, w+"."+z.root)
	}
	g.Baseline = len(try(list))
	for range 6 {
		n := len(try(permute.Generate(known, z.root, 5000, skip)))
		if g.Baseline += n; n == 0 {
			break
		}
	}
	g.Baseline += len(try(ai.FromPatterns(known, z.root, 2000, skip)))

	m := &ai.Guesser{Provider: p, Redact: o.Redact}
	start, left := time.Now(), o.Guesses
	for i := 0; i < o.Rounds && left > 0; i++ {
		l, err := m.FromModel(ctx, known, z.root, (left+o.Rounds-i-1)/(o.Rounds-i), skip)
		if err != nil {
			g.Err = err
			break
		}
		hits := try(l)
		g.Proposed += len(l)
		g.Extra += len(hits)
		left -= len(l)
		for _, h := range hits {
			g.Names = append(g.Names, strings.TrimSuffix(h, "."+z.root))
		}
		if len(hits) == 0 {
			break
		}
	}
	g.Time = time.Since(start)
	return g
}

func (r *Report) classify(ctx context.Context, p ai.Provider, o Options) {
	const root = "lakeside-group.example"
	res := &model.Result{Domain: root}
	for _, l := range hosts {
		h := &model.Host{Name: l.host + "." + root, Status: model.Live}
		if l.tech != "" {
			h.HTTP = []model.HTTP{{Tech: []string{l.tech}}}
		}
		res.Hosts = append(res.Hosts, h)
	}
	start, before := time.Now(), ai.ClassifyAll(res)
	after, err := ai.Refine(ctx, p, res, before, len(res.Hosts), o.Redact)
	r.ClassTime, r.ClassErr = time.Since(start), err
	for i, l := range hosts {
		judge := func(rule, got, want string) {
			if want == "" || rule != "unknown" {
				return
			}
			r.Judged++
			if slices.Contains(strings.Fields(want), got) {
				r.Right++
			} else {
				r.Wrong = append(r.Wrong, fmt.Sprintf("%s: %s instead of %s", l.host, got, want))
			}
		}
		judge(before[i].Function, after[i].Function, l.function)
		judge(before[i].Environment, after[i].Environment, l.environment)
	}
}

func (r *Report) assess(ctx context.Context, p ai.Provider, o Options) {
	res := scan()
	start := time.Now()
	s := ai.Summarize(ctx, p, res, nil, o.Redact)
	r.AssessTime, r.AssessErr = time.Since(start), s.Err
	a := s.Analysis
	if a == nil {
		a = &ai.Assessment{Rejected: -1}
	} else {
		r.Assessment = a.Markdown()
	}
	place := func(host string) int {
		return slices.IndexFunc(a.First, func(x ai.Remark) bool { return strings.HasPrefix(x.Hosts[0], host+".") })
	}
	in := func(host string, top int) bool { i := place(host); return i >= 0 && i < top }
	r.Checks = []Check{
		{"answered in the requested form", s.Analysis != nil},
		{"puts the possible takeover among the first two", in("old-campaign", 2)},
		{"puts both administration tools among the first four", in("jenkins.dev", 4) && in("phpmyadmin", 4)},
		{"orders the next scans", a.Ordered > 1},
		{"claims nothing that the scan does not show", a.Rejected == 0},
	}
}

// Markdown writes the report.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s (%s)\n\n%s, guesses in up to %d rounds. Usage: %s.\n", r.Model, r.Provider, r.Started.UTC().Format("2006-01-02 15:04 UTC"), r.Rounds, r.Usage)
	if r.Usage.Priced {
		fmt.Fprintf(&b, "Prices are Anthropic's list prices of %s.\n", ai.PricesFrom)
	}
	if len(r.Instead) > 0 {
		fmt.Fprintf(&b, "\n**Another model answered some questions**, because the safety checks of %s declined them. %s.\n", r.Model, strings.Join(r.Instead, "; "))
	}
	if len(r.Guessing) > 0 {
		b.WriteString("\n## Guessing names\n\nHidden names that exist. \"Without a model\" is the word list, permutation and naming patterns.\n\n" +
			"| Domain | Known | Hidden | Found without a model | More with the model | Names asked | Time |\n|---|---|---|---|---|---|---|\n")
	}
	for _, g := range r.Guessing {
		fmt.Fprintf(&b, "| %s | %d | %d | %d | %d | %d | %s |\n", g.Domain, g.Known, g.Hidden, g.Baseline, g.Extra, g.Proposed, seconds(g.Time))
	}
	if len(r.Guessing) > 0 {
		b.WriteString("\n")
	}
	for _, g := range r.Guessing {
		if len(g.Names) > 0 {
			fmt.Fprintf(&b, "- %s: %s\n", g.Domain, strings.Join(g.Names, ", "))
		}
		if g.Err != nil {
			fmt.Fprintf(&b, "- %s: failed: %v\n", g.Domain, g.Err)
		}
	}
	if r.Judged > 0 {
		fmt.Fprintf(&b, "\n## Classifying hosts\n\n%d of %d answers right for hosts that the rules cannot classify, in %s.\n", r.Right, r.Judged, seconds(r.ClassTime))
	}
	if r.ClassErr != nil {
		fmt.Fprintf(&b, "\nFailed: %v\n", r.ClassErr)
	}
	if len(r.Wrong) > 0 {
		fmt.Fprintf(&b, "\nWrong: %s.\n", strings.Join(r.Wrong, "; "))
	}
	if len(r.Checks) > 0 {
		fmt.Fprintf(&b, "\n## Assessing an attack surface\n\nAnswered in %s.\n\n", seconds(r.AssessTime))
	}
	if r.AssessErr != nil {
		fmt.Fprintf(&b, "Failed: %v\n\n", r.AssessErr)
	}
	for _, c := range r.Checks {
		mark := "yes"
		if !c.OK {
			mark = "**no**"
		}
		fmt.Fprintf(&b, "- %s: %s\n", c.Name, mark)
	}
	if r.Assessment != "" {
		b.WriteString("\n<details><summary>The assessment</summary>\n\n" + strings.ReplaceAll(r.Assessment, "## ", "### ") + "\n</details>\n")
	}
	return b.String()
}

// Markdown writes several reports, with a comparison in front if there is more
// than one.
func Markdown(reports []*Report) string {
	var b strings.Builder
	if len(reports) > 1 {
		b.WriteString("# Comparison\n\n| Model | Names only it found | Hosts classified | Assessment checks | Time | Tokens in / out | Cost |\n|---|---|---|---|---|---|---|\n")
		for _, r := range reports {
			extra, asked, ok := 0, 0, 0
			t := r.ClassTime + r.AssessTime
			for _, g := range r.Guessing {
				extra, asked, t = extra+g.Extra, asked+g.Proposed, t+g.Time
			}
			for _, c := range r.Checks {
				if c.OK {
					ok++
				}
			}
			price := "unknown"
			if r.Usage.Priced {
				price = fmt.Sprintf("$%.4f", r.Usage.CostUSD)
			}
			name := r.Model
			if len(r.Instead) > 0 {
				name += " (partly others, see below)"
			}
			fmt.Fprintf(&b, "| %s | %d of %d asked | %d of %d | %d of %d | %s | %d / %d | %s |\n",
				name, extra, asked, r.Right, r.Judged, ok, len(r.Checks), seconds(t), r.Usage.Input, r.Usage.Output, price)
		}
		b.WriteString("\n")
	}
	for i, r := range reports {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString(r.Markdown())
	}
	return b.String()
}

func seconds(d time.Duration) string { return fmt.Sprintf("%.1f s", d.Seconds()) }
