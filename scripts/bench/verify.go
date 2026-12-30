package main

import (
	"context"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// checker is a program that is given names and prints the ones that exist.
type checker struct {
	name string
	argv func(j checkJob) []string
}

type checkJob struct {
	bins      binFlag
	list      string // file with the names
	servers   []string
	resolvers string // file with the servers
	rate      int    // queries per second, 0 for no limit
	domains   []string
}

func rated(rate int) string {
	if rate == 0 {
		return "1000000"
	}
	return fmt.Sprint(rate)
}

func dnsxArgs(j checkJob) []string {
	return []string{j.bins.path("dnsx"), "-l", j.list, "-r", strings.Join(j.servers, ","), "-a", "-aaaa", "-silent", "-duc", "-nc", "-rl", rated(j.rate)}
}

// checkers start with the options that a user would take for this job. Subzada
// and puredns filter wildcards by themselves, dnsx only when told to.
var checkers = []checker{
	{"subzada", func(j checkJob) []string {
		return []string{j.bins.path("subzada"), "check", "-l", j.list, "-r", strings.Join(j.servers, ","), "--no-resolver-check", "--silent", "--dns-rate", fmt.Sprint(j.rate)}
	}},
	{"dnsx", dnsxArgs},
	{"dnsx-wildcard", func(j checkJob) []string {
		return append(dnsxArgs(j), "-wd", j.domains[0]) // it takes one domain only
	}},
	// what dnsx advises when names fail to resolve
	{"dnsx-patient", func(j checkJob) []string { return append(dnsxArgs(j), "-retry", "5", "-t", "25") }},
	{"dnsx-auto-patient", func(j checkJob) []string {
		return append(dnsxArgs(j), "-auto-wildcard", "-retry", "5", "-t", "25")
	}},
	{"dnsx-auto", func(j checkJob) []string { return append(dnsxArgs(j), "-auto-wildcard") }},
	{"puredns", func(j checkJob) []string {
		argv := []string{j.bins.path("puredns"), "resolve", j.list, "-r", j.resolvers, "--resolvers-trusted", j.resolvers, "-b", j.bins.path("massdns"), "-q"}
		if j.rate > 0 { // with "0", which should mean no limit, version 2.1.1 hangs
			argv = append(argv, "-l", fmt.Sprint(j.rate), "--rate-limit-trusted", fmt.Sprint(j.rate))
		}
		return argv
	}},
}

// VerifyScore is one run of one checker.
type VerifyScore struct {
	Run
	Setting  string   `json:"setting"`
	Round    int      `json:"round"`
	Reported int      `json:"reported"`
	Right    int      `json:"right"`
	Wildcard int      `json:"wildcard"` // reported, but only a wildcard answers
	Dead     int      `json:"dead"`     // reported, but without an address
	Open     int      `json:"open"`     // reported, and the judge could not decide
	Lost     int      `json:"lost"`     // existing hosts that were not reported
	Queries  int64    `json:"dns_queries,omitempty"`
	Wrong    []string `json:"wrong_names,omitempty"`
	Missing  []string `json:"lost_names,omitempty"`
}

// VerifyResult is the outcome of the comparison of checkers.
type VerifyResult struct {
	When     time.Time      `json:"when"`
	Real     bool           `json:"real"` // real names, judged by the verifier; otherwise the lab
	Names    int            `json:"names"`
	Existing int            `json:"existing"`
	Verdicts map[string]int `json:"verdicts"`
	Rate     int            `json:"rate"`
	Servers  int            `json:"resolvers"`
	Versions []string       `json:"versions"`
	Runs     []VerifyScore  `json:"runs"`
}

func scoreVerify(r Run, verdict map[string]string) VerifyScore {
	s := VerifyScore{Run: r}
	seen := map[string]bool{}
	for l := range strings.Lines(string(r.Stdout)) {
		f := strings.Fields(ansi.ReplaceAllString(l, ""))
		if len(f) == 0 {
			continue
		}
		n := strings.TrimSuffix(strings.ToLower(f[0]), ".")
		v, given := verdict[n]
		if seen[n] || !given {
			continue
		}
		seen[n] = true
		s.Reported++
		switch v {
		case "exists":
			s.Right++
			continue
		case "wildcard":
			s.Wildcard++
		case "dead":
			s.Dead++
		default: // an alias without an address, or undecided
			s.Open++
			continue
		}
		s.Wrong = append(s.Wrong, n)
	}
	for n, v := range verdict {
		if v == "exists" && !seen[n] {
			s.Lost++
			s.Missing = append(s.Missing, n)
		}
	}
	slices.Sort(s.Wrong)
	slices.Sort(s.Missing)
	s.Wrong, s.Missing = s.Wrong[:min(maxNamed, len(s.Wrong))], s.Missing[:min(maxNamed, len(s.Missing))]
	return s
}

// verify compares programs that check given names. Without -list, the names
// come from an invented organization and the truth is known. With it, they are
// real, and an independent client judges them afterwards.
func verify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	n := fs.Int("hosts", 2000, "hosts of the invented organization")
	list := fs.String("list", "", "file with real names, instead of the lab; needs -domains")
	doms := fs.String("domains", "", "comma-separated domains of the names in -list, which you may test")
	servers := fs.String("resolvers", "1.1.1.1,8.8.8.8,9.9.9.9,8.8.4.4", "resolvers for -list")
	rate := fs.Int("rate", 300, "DNS queries per second for -list")
	rounds := fs.Int("rounds", 3, "runs of each tool")
	names := fs.String("tools", "subzada", "comma-separated: subzada, dnsx, dnsx-wildcard, dnsx-auto, dnsx-patient, dnsx-auto-patient, puredns")
	out := fs.String("out", "bench-results", "directory for results")
	limit := fs.Duration("timeout", 5*time.Minute, "time limit for each run")
	seed := fs.Uint64("seed", 1, "seed for the organization")
	count := fs.Int("servers", 4, "resolvers of the lab; the last one is the liar")
	port53 := fs.Bool("port53", false, "the lab's resolvers listen on port 53, which puredns needs: run it in a network namespace")
	pause := fs.Duration("pause", 2*time.Second, "pause between runs with -list")
	var bins binFlag = map[string]string{}
	fs.Var(&bins, "bin", "path of a tool, as name=path; puredns also needs massdns")
	_ = fs.Parse(args)

	var use []checker
	for _, w := range strings.Split(*names, ",") {
		i := slices.IndexFunc(checkers, func(c checker) bool { return c.name == w || strings.HasPrefix(w, "subzada") && c.name == "subzada" })
		if i < 0 {
			return fmt.Errorf("unknown tool %q", w)
		}
		c := checkers[i]
		if w != c.name { // another build of Subzada
			b := binFlag{"subzada": bins.path(w)}
			own := c.argv
			c = checker{w, func(j checkJob) []string { j.bins = b; return own(j) }}
		}
		use = append(use, c)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "subzada-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	home, err := emptyHome(work)
	if err != nil {
		return err
	}
	env := []string{"SUBZADA_HOME=" + home}
	job := checkJob{bins: bins, list: filepath.Join(work, "names.txt"), resolvers: filepath.Join(work, "resolvers.txt")}
	res := VerifyResult{When: time.Now().UTC(), Real: *list != "", Verdicts: map[string]int{}}

	verdict := map[string]string{}
	settings := []fault{{name: "public"}}
	var state atomic.Pointer[fault]
	var queries atomic.Int64
	if res.Real {
		if *doms == "" {
			return fmt.Errorf("-list needs -domains")
		}
		b, err := os.ReadFile(*list)
		if err != nil {
			return err
		}
		job.domains, job.servers, job.rate = strings.Split(*doms, ","), strings.Split(*servers, ","), *rate
		v := newVerifier(slices.Clone(job.servers[:min(3, len(job.servers))]))
		for _, d := range job.domains {
			l := slices.Sorted(maps.Keys(extract(string(b), d)))
			fmt.Fprintf(os.Stderr, "judging %d names of %s...\n", len(l), d)
			maps.Copy(verdict, v.check(context.Background(), d, l))
		}
	} else {
		c := buildCompany(*n, *seed)
		settings, job.domains = faults, []string{companyDomain}
		state.Store(&faults[0])
		for id := range *count {
			h := companyDNS{c, id, &state, &queries, *count - 1}
			var addr string
			var stop func()
			var err error
			if *port53 {
				addr, stop, err = serveDNSAt(h, fmt.Sprintf("127.0.0.%d:53", id+1))
			} else {
				addr, stop, err = serveDNS(h)
			}
			if err != nil {
				return err
			}
			defer stop()
			job.servers = append(job.servers, strings.TrimSuffix(addr, ":53"))
		}
		for _, h := range c.given {
			verdict[h] = "dead"
			if c.known[h] {
				verdict[h] = "exists"
			} else if _, zone, _ := strings.Cut(h, "."); wildZones[zone] != "" {
				verdict[h] = "wildcard"
			}
		}
	}
	res.Rate, res.Names, res.Servers = job.rate, len(verdict), len(job.servers)
	for _, v := range verdict {
		res.Verdicts[v]++
	}
	res.Existing = res.Verdicts["exists"]
	if err := os.WriteFile(job.list, []byte(strings.Join(slices.Sorted(maps.Keys(verdict)), "\n")+"\n"), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(job.resolvers, []byte(strings.Join(job.servers, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	vers := map[string][]string{}
	for _, c := range use {
		switch bin := c.argv(job)[0]; {
		case strings.HasPrefix(c.name, "subzada"):
			vers[c.name] = []string{bin, "version"}
		case c.name == "puredns":
			vers[c.name] = []string{bin, "--version"}
		default:
			vers["dnsx"] = []string{bin, "-version", "-duc"}
		}
	}
	res.Versions = versions(vers)
	for round := range *rounds {
		for _, f := range settings {
			for i := range use {
				c := use[(i+round)%len(use)]
				state.Store(&f)
				before := queries.Load()
				r := execute(context.Background(), c.name, f.name, *limit, env, c.argv(job)...)
				s := scoreVerify(r, verdict)
				s.Setting, s.Round, s.Queries = f.name, round+1, queries.Load()-before
				res.Runs = append(res.Runs, s)
				if res.Real {
					time.Sleep(*pause)
				}
			}
		}
	}
	return write(*out, "verify", res, verifyMarkdown(res))
}

func verifyMarkdown(r VerifyResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Checking given names, %s\n\n", r.When.Format(time.DateTime))
	if r.Real {
		fmt.Fprintf(&b, "%d real names, of which %d exist by an independent check with other code. Limit: %d queries per second.\n", r.Names, r.Existing, r.Rate)
	} else {
		fmt.Fprintf(&b, "%d names of an invented organization: %d hosts, %d that only a wildcard answers, %d dead. %d resolvers.\n", r.Names, r.Existing, r.Verdicts["wildcard"], r.Verdicts["dead"], r.Servers)
	}
	b.WriteString("Mean ± standard deviation.\n\n")
	for _, v := range r.Versions {
		fmt.Fprintf(&b, "- %s\n", v)
	}
	b.WriteString("\n| Resolvers | Tool | Runs | Existing hosts kept | Lost | Wildcard names reported | Dead names reported | Undecided | DNS queries | Seconds | CPU s | Max RSS MB |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	type key struct{ setting, tool string }
	groups := map[key][]VerifyScore{}
	var order []key
	for _, s := range r.Runs {
		k := key{s.Setting, s.Tool}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], s)
	}
	for _, k := range order {
		g := groups[k]
		col := func(digits int, f func(VerifyScore) float64) string {
			var v []float64
			for _, s := range g {
				v = append(v, f(s))
			}
			return meanSD(v, digits)
		}
		name, asked, rss := k.tool, "not counted", "not measured"
		for _, s := range g {
			if s.status() != "ok" {
				name += " (" + s.status() + ")"
				break
			}
		}
		if !r.Real {
			asked = col(0, func(s VerifyScore) float64 { return float64(s.Queries) })
		}
		if g[0].MaxRSSMB > 0 {
			rss = col(0, func(s VerifyScore) float64 { return s.MaxRSSMB })
		}
		fmt.Fprintf(&b, "| %s | %s | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", k.setting, name, len(g),
			col(0, func(s VerifyScore) float64 { return float64(s.Right) }), col(0, func(s VerifyScore) float64 { return float64(s.Lost) }),
			col(0, func(s VerifyScore) float64 { return float64(s.Wildcard) }), col(0, func(s VerifyScore) float64 { return float64(s.Dead) }),
			col(0, func(s VerifyScore) float64 { return float64(s.Open) }), asked,
			col(1, func(s VerifyScore) float64 { return s.Seconds }), col(1, func(s VerifyScore) float64 { return s.CPU }), rss)
	}
	return b.String()
}
