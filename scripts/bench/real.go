package main

import (
	"context"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// tool is how one program is run on one domain in its passive mode.
type tool struct {
	name string
	argv func(bin, domain, outFile string) []string
	file bool // results are in outFile instead of standard output
	// then, if set, runs after argv and prints the names; Amass 5 keeps its
	// results in a database that "amass subs" reads.
	then func(bin, domain string) []string
}

var tools = []tool{
	{name: "subzada", argv: func(b, d, _ string) []string { return []string{b, "-d", d, "--silent", "--no-history"} }},
	{name: "subfinder", argv: func(b, d, _ string) []string { return []string{b, "-d", d, "-silent"} }},
	{name: "subfinder-nW", argv: func(b, d, _ string) []string { return []string{b, "-d", d, "-silent", "-nW"} }},
	{name: "assetfinder", argv: func(b, d, _ string) []string { return []string{b, "--subs-only", d} }},
	{name: "amass", argv: func(b, d, _ string) []string { return []string{b, "enum", "-d", d} },
		then: func(b, d string) []string { return []string{b, "subs", "-names", "-d", d} }},
	{name: "sublist3r", file: true, argv: func(b, d, f string) []string { return []string{b, "-d", d, "-o", f, "-n"} }},
}

// RealResult is the outcome on real domains.
type RealResult struct {
	When      time.Time      `json:"when"`
	Resolvers []string       `json:"resolvers"`
	Versions  []string       `json:"versions"`
	Rows      []RealScore    `json:"rows"`
	Union     map[string]int `json:"existing_hosts_found_by_any_tool"`
}

// RealScore is one tool on one domain.
type RealScore struct {
	Run
	Reported int     `json:"reported"`
	Existing int     `json:"existing"` // confirmed by the independent check
	Dead     int     `json:"dead"`     // no address at any resolver
	Wildcard int     `json:"wildcard"` // answers like the zone's wildcard
	Unknown  int     `json:"unknown"`  // the resolvers disagreed or failed
	Unique   int     `json:"unique"`   // existing hosts that no other tool found
	Coverage float64 `json:"coverage"` // existing / all existing found by any tool
}

func real(args []string) error {
	fs := flag.NewFlagSet("real", flag.ExitOnError)
	domains := fs.String("domains", "", "comma-separated domains that you may scan")
	only := fs.String("tools", "", "comma-separated tools (default all): "+toolNames())
	resolvers := fs.String("resolvers", "1.1.1.1,8.8.8.8,9.9.9.9", "resolvers for the independent check")
	limit := fs.Duration("timeout", 5*time.Minute, "time limit for each tool and domain")
	out := fs.String("out", "bench-results", "directory for results")
	var bins binFlag = map[string]string{}
	fs.Var(&bins, "bin", "path of a tool, as name=path; may be repeated (sublist3r=/path/sublist3r.py works)")
	_ = fs.Parse(args)
	if *domains == "" {
		return fmt.Errorf("-domains is required; scan only domains that you own or may test")
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "subzada-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	selected := tools
	if *only != "" {
		want := strings.Split(*only, ",")
		selected = slices.DeleteFunc(slices.Clone(tools), func(t tool) bool { return !slices.Contains(want, t.name) })
	}
	res := RealResult{When: time.Now().UTC(), Resolvers: strings.Split(*resolvers, ","), Union: map[string]int{}}
	vers := map[string][]string{}
	for _, t := range selected {
		bin := bins.path(t.name)
		switch t.name {
		case "subzada":
			vers[t.name] = []string{bin, "version"}
		case "subfinder", "subfinder-nW", "amass":
			vers[strings.TrimSuffix(t.name, "-nW")] = []string{bin, "-version"}
		}
	}
	res.Versions = versions(vers)
	ctx := context.Background()
	v := newVerifier(res.Resolvers)
	for d := range strings.SplitSeq(*domains, ",") {
		d = strings.ToLower(strings.TrimSpace(d))
		found := map[string]map[string]bool{} // tool -> names
		var runs []Run
		for _, t := range selected {
			f := filepath.Join(work, t.name+"-"+d+".txt")
			argv := t.argv(bins.path(t.name), d, f)
			if strings.HasSuffix(argv[0], ".py") {
				argv = append([]string{python()}, argv...)
			}
			fmt.Fprintf(os.Stderr, "%s on %s...\n", t.name, d)
			r := execute(ctx, t.name, d, *limit, []string{"SUBZADA_HOME=" + filepath.Join(work, "home")}, argv...)
			text := string(r.Stdout)
			if t.then != nil && r.Skipped == "" {
				r2 := execute(ctx, t.name, d, *limit, nil, t.then(bins.path(t.name), d)...)
				text += "\n" + string(r2.Stdout)
				r.Seconds += r2.Seconds
				r.CPU += r2.CPU
				r.MaxRSSMB = max(r.MaxRSSMB, r2.MaxRSSMB)
				r.Command = append(append(slices.Clone(r.Command), "&&"), r2.Command...)
			}
			if t.file {
				b, _ := os.ReadFile(f)
				text = string(b)
			}
			found[t.name] = extract(text, d)
			runs = append(runs, r)
		}
		var all []string
		for _, names := range found {
			for n := range names {
				all = append(all, n)
			}
		}
		slices.Sort(all)
		all = slices.Compact(all)
		fmt.Fprintf(os.Stderr, "checking %d names of %s with %d resolvers...\n", len(all), d, len(res.Resolvers))
		verdict := v.check(ctx, d, all)
		existing := map[string]int{} // name -> tools that found it
		for _, names := range found {
			for n := range names {
				if verdict[n] == "exists" {
					existing[n]++
				}
			}
		}
		res.Union[d] = len(existing)
		for _, r := range runs {
			s := RealScore{Run: r}
			for n := range found[r.Tool] {
				s.Reported++
				switch verdict[n] {
				case "exists":
					s.Existing++
					if existing[n] == 1 {
						s.Unique++
					}
				case "dead":
					s.Dead++
				case "wildcard":
					s.Wildcard++
				default:
					s.Unknown++
				}
			}
			if len(existing) > 0 {
				s.Coverage = float64(s.Existing) / float64(len(existing))
			}
			res.Rows = append(res.Rows, s)
		}
	}
	return write(*out, "real", res, realMarkdown(res))
}

// python is the usual name of the Python 3 program. On Windows, python3 is often
// only a link to the store.
func python() string {
	if runtime.GOOS == "windows" {
		return "python"
	}
	return "python3"
}

func toolNames() string {
	var l []string
	for _, t := range tools {
		l = append(l, t.name)
	}
	return strings.Join(l, ", ")
}

type binFlag map[string]string

func (b *binFlag) String() string { return "" }
func (b *binFlag) Set(s string) error {
	k, v, ok := strings.Cut(s, "=")
	if !ok {
		return fmt.Errorf("want name=path")
	}
	(*b)[k] = v
	return nil
}

func (b binFlag) path(name string) string {
	name = strings.TrimSuffix(name, "-nW")
	if p := b[name]; p != "" {
		return p
	}
	return name
}

var nameRE = regexp.MustCompile(`(?i)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}`)

// extract finds every name below domain in a tool's output, whatever its
// format, which also handles Amass's lines of relations and colour codes.
func extract(text, domain string) map[string]bool {
	out := map[string]bool{}
	for _, m := range nameRE.FindAllString(ansi.ReplaceAllString(text, ""), -1) {
		n := strings.ToLower(strings.TrimPrefix(m, "*."))
		if n == domain || strings.HasSuffix(n, "."+domain) {
			out[n] = true
		}
	}
	return out
}

// verifier checks names with a DNS client of its own, independent of the
// tools: a name exists when at least two resolvers (or the only one) give it an
// address that differs from its zone's wildcard answer.
type verifier struct {
	servers []string
	client  *dns.Client
	mu      sync.Mutex
	wild    map[string][]string // zone -> wildcard addresses, nil when none
}

func newVerifier(servers []string) *verifier {
	for i, s := range servers {
		if _, _, err := net.SplitHostPort(s); err != nil {
			servers[i] = net.JoinHostPort(s, "53")
		}
	}
	return &verifier{servers: servers, client: &dns.Client{Timeout: 3 * time.Second}, wild: map[string][]string{}}
}

func (v *verifier) lookup(name, server string) (addrs []string, nx bool, ok bool) {
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		var m *dns.Msg
		var err error
		for try := 0; try < 2; try++ {
			q := new(dns.Msg)
			q.SetQuestion(dns.Fqdn(name), qt)
			if m, _, err = v.client.Exchange(q, server); err == nil {
				break
			}
		}
		if err != nil {
			return nil, false, false
		}
		if m.Rcode == dns.RcodeNameError {
			return nil, true, true
		}
		if m.Rcode != dns.RcodeSuccess {
			return nil, false, false
		}
		for _, rr := range m.Answer {
			switch r := rr.(type) {
			case *dns.A:
				addrs = append(addrs, r.A.String())
			case *dns.AAAA:
				addrs = append(addrs, r.AAAA.String())
			}
		}
	}
	slices.Sort(addrs)
	return addrs, false, true
}

func (v *verifier) wildcard(zone string) []string {
	v.mu.Lock()
	if w, ok := v.wild[zone]; ok {
		v.mu.Unlock()
		return w
	}
	v.mu.Unlock()
	var all []string
	for range 2 {
		label := fmt.Sprintf("zz%08x", rand.Uint32())
		if a, _, ok := v.lookup(label+"."+zone, v.servers[0]); ok {
			all = append(all, a...)
		}
	}
	slices.Sort(all)
	all = slices.Compact(all)
	v.mu.Lock()
	v.wild[zone] = all
	v.mu.Unlock()
	return all
}

func (v *verifier) check(ctx context.Context, domain string, list []string) map[string]string {
	out := map[string]string{}
	var mu sync.Mutex
	sem := make(chan struct{}, 30)
	var wg sync.WaitGroup
	for _, n := range list {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			verdict := v.one(domain, n)
			mu.Lock()
			out[n] = verdict
			mu.Unlock()
		})
	}
	wg.Wait()
	return out
}

func (v *verifier) one(domain, name string) string {
	yes, dead, answers := 0, 0, 0
	var addrs []string
	for _, s := range v.servers {
		a, nx, ok := v.lookup(name, s)
		if !ok {
			continue
		}
		answers++
		switch {
		case nx || len(a) == 0:
			dead++
		default:
			yes++
			addrs = a
		}
	}
	need := min(2, len(v.servers))
	switch {
	case yes >= need:
		if name != domain {
			if w := v.wildcard(name[strings.IndexByte(name, '.')+1:]); len(w) > 0 && subset(addrs, w) {
				return "wildcard"
			}
		}
		return "exists"
	case dead >= need || answers > 0 && dead == answers:
		return "dead"
	}
	return "unknown"
}

func subset(a, of []string) bool {
	for _, x := range a {
		if !slices.Contains(of, x) {
			return false
		}
	}
	return len(a) > 0
}

func realMarkdown(r RealResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Benchmark on real domains, %s\n\n", r.When.Format(time.DateTime))
	fmt.Fprintf(&b, "Every name that a tool reported was checked afterwards with a separate DNS client against %s. A name exists when two resolvers give it an address that is not its zone's wildcard answer.\n\n", strings.Join(r.Resolvers, ", "))
	for _, v := range r.Versions {
		fmt.Fprintf(&b, "- %s\n", v)
	}
	b.WriteString("\n| Domain | Tool | Status | Reported | Existing | Dead | Wildcard | Unclear | Unique | Coverage | Seconds | CPU s | Max RSS MB |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range r.Rows {
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %d | %d | %d | %d | %.0f%% of %d | %.1f | %.1f | %s |\n", s.Target, s.Tool, s.status(),
			s.Reported, s.Existing, s.Dead, s.Wildcard, s.Unknown, s.Unique, 100*s.Coverage, r.Union[s.Target], s.Seconds, s.CPU, s.memory())
	}
	b.WriteString("\nCoverage compares with all existing hosts that any of the tools found, which is not every host there is.\n")
	return b.String()
}
