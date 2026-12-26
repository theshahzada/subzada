package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/realnames"
)

// The names mode measures guessing on host names of real organizations,
// without contacting them. A public list of popular host names is the truth. Half of
// each organization's names are given to the tool, and a DNS server on this
// machine answers for all of them.

type namesDNS struct {
	exists  map[string]bool // true: a host, false: only a parent of hosts
	queries map[string]*atomic.Int64
}

func newNamesDNS(orgs []realnames.Org) *namesDNS {
	s := &namesDNS{exists: map[string]bool{}, queries: map[string]*atomic.Int64{}}
	for _, o := range orgs {
		s.queries[o.Domain] = new(atomic.Int64)
		s.exists[o.Domain] = true
		add := func(h string) {
			s.exists[h] = true
			for _, p, ok := strings.Cut(h, "."); ok && p != o.Domain; _, p, ok = strings.Cut(p, ".") {
				if _, seen := s.exists[p]; !seen {
					s.exists[p] = false
				}
			}
		}
		for _, h := range o.Given {
			add(h)
		}
		for h := range o.Hidden {
			add(h)
		}
	}
	return s
}

func (s *namesDNS) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	m := new(dns.Msg).SetReply(q)
	name := strings.ToLower(strings.TrimSuffix(q.Question[0].Name, "."))
	for d := name; d != ""; {
		if n := s.queries[d]; n != nil {
			n.Add(1)
			break
		}
		_, d, _ = strings.Cut(d, ".")
	}
	host, ok := s.exists[name]
	switch {
	case !ok:
		m.Rcode = dns.RcodeNameError
	case host && q.Question[0].Qtype == dns.TypeA:
		m.Answer = append(m.Answer, mustRR(fmt.Sprintf("%s 60 A 192.0.2.%d", q.Question[0].Name, 1+realnames.Hash("addr", name)%250)))
	}
	_ = w.WriteMsg(m)
}

// NamesScore is one run for one organization.
type NamesScore struct {
	Run
	Given  int `json:"given"`
	Hidden int `json:"hidden"`
	Found  int `json:"hidden_found"`
	// The same without names that contain a digit, because long series of
	// numbered servers are easy and can outweigh everything else.
	Worded      int      `json:"hidden_without_digits"`
	WordedFound int      `json:"found_without_digits"`
	Queries     int64    `json:"dns_queries"`
	Names       []string `json:"found_names,omitempty"`
}

// NamesResult is the outcome of the names mode.
type NamesResult struct {
	When     time.Time    `json:"when"`
	Part     string       `json:"part"`
	Orgs     int          `json:"organizations"`
	Args     []string     `json:"arguments"`
	Versions []string     `json:"versions"`
	Runs     []NamesScore `json:"runs"`
}

func realNames(args []string) error {
	fs := flag.NewFlagSet("names", flag.ExitOnError)
	list := fs.String("list", "", "file with host names, one per line, optionally as rank,name")
	part := fs.String("part", "dev", "dev for work on the rules, test for results")
	n := fs.Int("orgs", 100, "organizations, chosen at random")
	seed := fs.Uint64("seed", 1, "seed for the choice")
	least := fs.Int("min", 10, "fewest names of an organization")
	most := fs.Int("max", 1000, "most names of an organization")
	opts := fs.String("args", "--active --recursive --learn --zone-checks=false", "options for the scans")
	out := fs.String("out", "bench-results", "directory for results")
	limit := fs.Duration("timeout", 2*time.Minute, "time limit for each run")
	cases := fs.String("cases", "", "also write <domain>.given and <domain>.hidden to this directory, to try other tools")
	workers := fs.Int("parallel", max(runtime.NumCPU()/4, 1), "scans at once")
	var bins binFlag = map[string]string{}
	fs.Var(&bins, "bin", "a build of subzada to test, as label=path; may be repeated")
	_ = fs.Parse(args)
	if *list == "" || *part != "dev" && *part != "test" {
		return errors.New("names needs -list, and -part dev or test")
	}
	if len(bins) == 0 {
		bins["subzada"] = "subzada"
	}
	orgs, err := realnames.Read(*list, *part, *least, *most)
	if err != nil {
		return err
	}
	r := rand.New(rand.NewPCG(*seed, 77))
	r.Shuffle(len(orgs), func(i, j int) { orgs[i], orgs[j] = orgs[j], orgs[i] })
	orgs = orgs[:min(*n, len(orgs))]

	if *cases != "" {
		if err := os.MkdirAll(*cases, 0o755); err != nil {
			return err
		}
		for _, o := range orgs {
			for ext, l := range map[string][]string{"given": o.Given, "hidden": slices.Sorted(maps.Keys(o.Hidden))} {
				if err := os.WriteFile(filepath.Join(*cases, o.Domain+"."+ext), []byte(strings.Join(l, "\n")+"\n"), 0o644); err != nil {
					return err
				}
			}
		}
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
	labels, vers := []string{}, map[string][]string{}
	for l, p := range bins {
		labels = append(labels, l)
		vers[l] = []string{p, "version"}
	}
	slices.Sort(labels)
	res := NamesResult{When: time.Now().UTC(), Part: *part, Orgs: len(orgs), Args: strings.Fields(*opts), Versions: versions(vers)}
	for _, l := range labels {
		srv := newNamesDNS(orgs) // counts queries, so each build gets its own
		addr, stop, err := serveDNS(srv)
		if err != nil {
			return err
		}
		runs := make([]NamesScore, len(orgs))
		slots := make(chan struct{}, *workers)
		var wg sync.WaitGroup
		for i, o := range orgs {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				given := filepath.Join(work, o.Domain+".txt")
				if err := os.WriteFile(given, []byte(strings.Join(o.Given, "\n")+"\n"), 0o644); err != nil {
					runs[i] = NamesScore{Run: Run{Tool: l, Target: o.Domain, Skipped: err.Error()}}
					return
				}
				argv := append([]string{bins[l], "--known", given, "-s", "lab-none", "-r", addr, "--no-resolver-check",
					"--no-history", "--json", "-d", o.Domain, "--dns-rate", "0"}, res.Args...)
				run := execute(context.Background(), l, o.Domain, *limit, []string{"SUBZADA_HOME=" + home}, argv...)
				s := NamesScore{Run: run, Given: len(o.Given), Hidden: len(o.Hidden), Queries: srv.queries[o.Domain].Load()}
				var doc subzadaJSON
				_ = json.Unmarshal(run.Stdout, &doc)
				if len(doc.Scans) > 0 {
					for _, h := range doc.Scans[0].Hosts {
						if o.Hidden[h.Host] && h.Status == "live" {
							s.Names = append(s.Names, h.Host)
						}
					}
				}
				slices.Sort(s.Names)
				s.Found = len(s.Names)
				s.Worded, s.WordedFound = worded(slices.Collect(maps.Keys(o.Hidden))), worded(s.Names)
				runs[i] = s
			})
		}
		wg.Wait()
		stop()
		res.Runs = append(res.Runs, runs...)
	}
	return write(*out, "names", res, namesMarkdown(res))
}

// worded counts the names without a digit.
func worded(l []string) (n int) {
	for _, h := range l {
		if !strings.ContainsAny(h, "0123456789") {
			n++
		}
	}
	return n
}

func namesMarkdown(r NamesResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Guessing real host names, %s\n\n", r.When.Format(time.DateTime))
	fmt.Fprintf(&b, "%d organizations of the part %q. The tool is given about half of the names that the list has of each, and has to guess the others. A DNS server on this machine answers; nobody else is asked. Options: `%s`\n\n", r.Orgs, r.Part, strings.Join(r.Args, " "))
	for _, v := range r.Versions {
		fmt.Fprintf(&b, "- %s\n", v)
	}
	b.WriteString("\n| Tool | Hidden names | Found | Share of all | Mean share per organization | Names without digits | DNS queries | Found per 1,000 queries | Runs with errors |\n|---|---|---|---|---|---|---|---|---|\n")
	var order []string
	for _, s := range r.Runs {
		if !slices.Contains(order, s.Tool) {
			order = append(order, s.Tool)
		}
	}
	for _, t := range order {
		var hidden, found, words, wordsFound, bad, n int
		var queries int64
		var share float64
		for _, s := range r.Runs {
			if s.Tool != t {
				continue
			}
			n++
			hidden, found, queries = hidden+s.Hidden, found+s.Found, queries+s.Queries
			words, wordsFound = words+s.Worded, wordsFound+s.WordedFound
			if s.Hidden > 0 {
				share += float64(s.Found) / float64(s.Hidden)
			}
			if s.status() != "ok" {
				bad++
			}
		}
		fmt.Fprintf(&b, "| %s | %d | %d | %.1f%% | %.1f%% | %d of %d | %d | %.2f | %d |\n", t, hidden, found, 100*float64(found)/float64(max(hidden, 1)),
			100*share/float64(max(n, 1)), wordsFound, words, queries, 1000*float64(found)/float64(max(queries, 1)), bad)
	}
	b.WriteString("\nThe list has only popular names, so some guesses that count as wrong here may exist.\n")
	return b.String()
}
