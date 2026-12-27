package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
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
	then   func(bin, domain string) []string
	result func(outFile string) string // reads the names, if they are not simply in outFile
}

var tools = []tool{
	{name: "subzada", argv: func(b, d, _ string) []string { return []string{b, "-d", d, "--silent", "--no-history"} }},
	{name: "subzada-fast", argv: func(b, d, _ string) []string {
		return []string{b, "-d", d, "--silent", "--no-history", "--source-timeout", "10s"}
	}},
	{name: "findomain", argv: func(b, d, _ string) []string { return []string{b, "-t", d, "-q"} }},
	{name: "findomain-resolved", argv: func(b, d, _ string) []string { return []string{b, "-t", d, "-q", "-r"} }},
	{name: "subfinder", argv: func(b, d, _ string) []string { return []string{b, "-d", d, "-silent"} }},
	{name: "subfinder-nW", argv: func(b, d, _ string) []string { return []string{b, "-d", d, "-silent", "-nW"} }},
	{name: "assetfinder", argv: func(b, d, _ string) []string { return []string{b, "--subs-only", d} }},
	{name: "amass", argv: func(b, d, _ string) []string { return []string{b, "enum", "-d", d} },
		then: func(b, d string) []string { return []string{b, "subs", "-names", "-d", d} }},
	// BBOT writes into a directory.
	{name: "bbot", file: true, argv: func(b, d, f string) []string {
		return []string{b, "-t", d, "-p", "subdomain-enum", "-rf", "passive", "-y", "-om", "subdomains", "-o", filepath.Dir(f), "-n", filepath.Base(f)}
	}, result: bbotNames},
	{name: "sublist3r", file: true, argv: func(b, d, f string) []string { return []string{b, "-d", d, "-o", f, "-n"} }},
}

// RealResult is the outcome on real domains.
type RealResult struct {
	When      time.Time           `json:"when"`
	Machine   string              `json:"machine"`
	Resolvers []string            `json:"resolvers"`
	Limit     string              `json:"time_limit"`
	OwnConfig bool                `json:"own_config"`
	Versions  []string            `json:"versions"`
	Rows      []RealScore         `json:"rows"`
	Existing  map[string][]string `json:"existing"`       // per domain, found by any tool in any round
	Verdicts  map[string]string   `json:"other_verdicts"` // names that were not confirmed
}

// RealScore is one run of one tool on one domain.
type RealScore struct {
	Run
	Round      int      `json:"round"`
	Began      string   `json:"began"`
	Names      []string `json:"names"`
	Reported   int      `json:"reported"`
	Existing   int      `json:"existing"`   // confirmed by the independent check
	Alias      int      `json:"alias"`      // an alias (CNAME) exists, but its target has no address
	Dead       int      `json:"dead"`       // two resolvers say, twice, that there is no address and no alias
	Wildcard   int      `json:"wildcard"`   // answers like the zone's wildcard
	Unverified int      `json:"unverified"` // the resolvers disagreed or failed
	Unique     int      `json:"unique"`     // existing hosts that no other tool found in this round
	Coverage   float64  `json:"coverage"`   // existing / all existing found by any tool in any round
}

func real(args []string) error {
	fs := flag.NewFlagSet("real", flag.ExitOnError)
	domains := fs.String("domains", "", "comma-separated domains that you may scan")
	only := fs.String("tools", "", "comma-separated tools (default all): "+toolNames())
	resolvers := fs.String("resolvers", "1.1.1.1,8.8.8.8,9.9.9.9", "resolvers for the independent check")
	limit := fs.Duration("timeout", 5*time.Minute, "time limit for each tool and domain")
	rounds := fs.Int("rounds", 3, "runs of each tool on each domain")
	pause := fs.Duration("pause", 5*time.Second, "pause between runs, for the sake of the free services")
	ownConfig := fs.Bool("own-config", false, "let the tools use your own settings and API keys instead of none")
	out := fs.String("out", "bench-results", "directory for results")
	again := fs.String("judge", "", "run no tools; check the names in this earlier real.json again")
	var bins binFlag = map[string]string{}
	fs.Var(&bins, "bin", "path of a tool, as name=path; may be repeated (sublist3r=/path/sublist3r.py works; subzada-LABEL=path adds another build)")
	_ = fs.Parse(args)
	if *again != "" {
		return judgeAgain(*again, *out)
	}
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
	all := slices.Clone(tools)
	for _, name := range slices.Sorted(maps.Keys(bins)) {
		if strings.HasPrefix(name, "subzada-") && name != "subzada-fast" {
			all = append(all, tool{name: name, argv: tools[0].argv})
		}
	}
	selected := all
	if *only != "" {
		selected = nil
		for name := range strings.SplitSeq(*only, ",") {
			i := slices.IndexFunc(all, func(t tool) bool { return t.name == name })
			if i < 0 {
				return fmt.Errorf("no such tool: %q; another build of Subzada is -bin subzada-LABEL=path", name)
			}
			selected = append(selected, all[i])
		}
	}
	res := RealResult{When: time.Now().UTC(), Machine: fmt.Sprintf("%s/%s, %d threads", runtime.GOOS, runtime.GOARCH, runtime.NumCPU()),
		Resolvers: strings.Split(*resolvers, ","), Limit: limit.String(), OwnConfig: *ownConfig, Existing: map[string][]string{}, Verdicts: map[string]string{}}
	vers := map[string][]string{}
	for _, t := range selected {
		bin := bins.path(t.name)
		switch {
		case strings.HasPrefix(t.name, "subzada"):
			vers[t.name] = []string{bin, "version"}
		case t.name == "bbot", t.name == "findomain":
			vers[t.name] = []string{bin, "--version"}
		case strings.HasPrefix(t.name, "subfinder"), t.name == "amass":
			vers[strings.TrimSuffix(t.name, "-nW")] = []string{bin, "-version"}
		}
	}
	res.Versions = versions(vers)
	ctx := context.Background()
	var list []string
	for d := range strings.SplitSeq(*domains, ",") {
		list = append(list, strings.ToLower(strings.TrimSpace(d)))
	}
	for round := range *rounds {
		for i, d := range list {
			for k := range selected {
				t := selected[(k+round+i)%len(selected)] // nobody is always first
				fmt.Fprintf(os.Stderr, "round %d: %s on %s...\n", round+1, t.name, d)
				s := RealScore{Round: round + 1, Began: time.Now().UTC().Format(time.RFC3339)}
				s.Run, s.Names = runTool(ctx, t, bins.path(t.name), d, filepath.Join(work, fmt.Sprint(round), t.name), *limit, *ownConfig)
				res.Rows = append(res.Rows, s)
				time.Sleep(*pause)
			}
		}
	}
	judge(ctx, &res, newVerifier(res.Resolvers), list)
	return write(*out, "real", res, realMarkdown(res))
}

// judgeAgain checks the names of an earlier run once more.
func judgeAgain(file, out string) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var res RealResult
	if err := json.Unmarshal(b, &res); err != nil {
		return err
	}
	var domains []string
	for i := range res.Rows {
		s := &res.Rows[i]
		s.Existing, s.Alias, s.Dead, s.Wildcard, s.Unverified, s.Unique = 0, 0, 0, 0, 0, 0
		if !slices.Contains(domains, s.Target) {
			domains = append(domains, s.Target)
		}
	}
	res.Existing, res.Verdicts = map[string][]string{}, map[string]string{}
	judge(context.Background(), &res, newVerifier(res.Resolvers), domains)
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	return write(out, "real", res, realMarkdown(res))
}

// bbotNames reads BBOT's list. BBOT writes that only when a scan ends by
// itself; after the time limit, what it found is in its log of events.
func bbotNames(dir string) string {
	if b, err := os.ReadFile(filepath.Join(dir, "subdomains.txt")); err == nil {
		return string(b)
	}
	var out strings.Builder
	b, _ := os.ReadFile(filepath.Join(dir, "output.json"))
	for line := range strings.Lines(string(b)) {
		var e struct{ Type, Data any }
		if json.Unmarshal([]byte(line), &e) == nil && e.Type == "DNS_NAME" {
			fmt.Fprintln(&out, e.Data)
		}
	}
	return out.String()
}

// runTool runs t once, with a home directory of its own unless ownConfig is set.
func runTool(ctx context.Context, t tool, bin, domain, dir string, limit time.Duration, ownConfig bool) (Run, []string) {
	dir = filepath.Join(dir, domain)
	_ = os.MkdirAll(dir, 0o755)
	f := filepath.Join(dir, "names")
	argv := t.argv(bin, domain, f)
	if strings.HasSuffix(argv[0], ".py") {
		argv = append([]string{python()}, argv...)
	}
	env := []string{"SUBZADA_HOME=" + filepath.Join(dir, "subzada")}
	if !ownConfig {
		for _, k := range []string{"HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"} {
			env = append(env, k+"="+filepath.Join(dir, "home"))
		}
		_ = os.MkdirAll(filepath.Join(dir, "home"), 0o755)
	}
	r := execute(ctx, t.name, domain, limit, env, argv...)
	text := string(r.Stdout)
	if t.then != nil && r.Skipped == "" {
		r2 := execute(ctx, t.name, domain, time.Minute, env, t.then(bin, domain)...)
		text += "\n" + string(r2.Stdout)
		r.Seconds += r2.Seconds
		r.CPU += r2.CPU
		r.MaxRSSMB = max(r.MaxRSSMB, r2.MaxRSSMB)
		r.Command = append(append(slices.Clone(r.Command), "&&"), r2.Command...)
	}
	if t.file {
		if t.result != nil {
			text = t.result(f)
		} else {
			b, _ := os.ReadFile(f)
			text = string(b)
		}
	}
	return r, slices.Sorted(maps.Keys(extract(text, domain)))
}

// judge checks every reported name once, after all tools are done.
func judge(ctx context.Context, res *RealResult, v *verifier, domains []string) {
	for _, d := range domains {
		var all []string
		for _, s := range res.Rows {
			if s.Target == d {
				all = append(all, s.Names...)
			}
		}
		slices.Sort(all)
		all = slices.Compact(all)
		fmt.Fprintf(os.Stderr, "checking %d names of %s with %d resolvers...\n", len(all), d, len(res.Resolvers))
		verdict := v.check(ctx, d, all)
		for _, n := range all {
			if verdict[n] == "exists" {
				res.Existing[d] = append(res.Existing[d], n)
			} else {
				res.Verdicts[n] = verdict[n]
			}
		}
		by := map[string]int{} // round and name -> tools that found it
		for _, s := range res.Rows {
			for _, n := range s.Names {
				by[fmt.Sprint(s.Round, n)]++
			}
		}
		for i := range res.Rows {
			s := &res.Rows[i]
			if s.Target != d {
				continue
			}
			s.Reported = len(s.Names)
			for _, n := range s.Names {
				switch verdict[n] {
				case "exists":
					s.Existing++
					if by[fmt.Sprint(s.Round, n)] == 1 {
						s.Unique++
					}
				case "alias":
					s.Alias++
				case "dead":
					s.Dead++
				case "wildcard":
					s.Wildcard++
				default:
					s.Unverified++
				}
			}
			if n := len(res.Existing[d]); n > 0 {
				s.Coverage = float64(s.Existing) / float64(n)
			}
		}
	}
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
	if p := b[name]; p != "" {
		return p
	}
	for _, variant := range []string{"-nW", "-fast", "-resolved"} { // the same program with other options
		if base, ok := strings.CutSuffix(name, variant); ok {
			return b.path(base)
		}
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
	wild    map[string]*wild // by zone
}

func newVerifier(servers []string) *verifier {
	for i, s := range servers {
		if _, _, err := net.SplitHostPort(s); err != nil {
			servers[i] = net.JoinHostPort(s, "53")
		}
	}
	return &verifier{servers: servers, client: &dns.Client{Timeout: 3 * time.Second}, wild: map[string]*wild{}}
}

// lookup asks one server. alias says that the name has a CNAME record.
func (v *verifier) lookup(name, server string) (addrs []string, alias, ok bool) {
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
		// The code belongs to the end of a chain of aliases, so a name with an
		// alias exists even when the answer is NXDOMAIN or, for a broken target, SERVFAIL.
		for _, rr := range m.Answer {
			switch r := rr.(type) {
			case *dns.CNAME:
				alias = alias || strings.EqualFold(r.Hdr.Name, dns.Fqdn(name))
			case *dns.A:
				addrs = append(addrs, r.A.String())
			case *dns.AAAA:
				addrs = append(addrs, r.AAAA.String())
			}
		}
		if m.Rcode == dns.RcodeNameError {
			return addrs, alias, true
		}
		if m.Rcode != dns.RcodeSuccess {
			return nil, alias, false
		}
	}
	slices.Sort(addrs)
	return addrs, alias, true
}

// probes is how many invented names per resolver show a zone's wildcard. More
// are asked while new addresses keep appearing.
const probes = 4

// wild is what the wildcard of a zone answers. open means that new addresses
// kept coming, so that an unknown one proves nothing.
type wild struct {
	addrs   []string
	open    bool
	failed  bool
	learned sync.Once
}

func (v *verifier) wildcard(zone string) *wild {
	v.mu.Lock()
	w := v.wild[zone]
	if w == nil {
		w = &wild{}
		v.wild[zone] = w
	}
	v.mu.Unlock()
	w.learned.Do(func() {
		quiet, answers := 0, 0
		for i := 0; i < 15*len(v.servers) && (i < probes*len(v.servers) || len(w.addrs) > 0 && quiet < 4*len(w.addrs)); i++ {
			a, _, ok := v.lookup(fmt.Sprintf("zz%08x.%s", rand.Uint32(), zone), v.servers[i%len(v.servers)])
			if !ok {
				continue
			}
			answers++
			quiet++
			for _, x := range a {
				if !slices.Contains(w.addrs, x) {
					w.addrs, quiet = append(w.addrs, x), 0
				}
			}
		}
		w.failed = answers < probes
		w.open = len(w.addrs) > 0 && quiet < 4*len(w.addrs)
	})
	return w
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

// one judges a name. A name that seems dead is asked again later, since one
// failure proves nothing.
func (v *verifier) one(domain, name string) string {
	first := v.once(domain, name)
	if first == "exists" || first == "wildcard" {
		return first
	}
	time.Sleep(2 * time.Second)
	if second := v.once(domain, name); second != first {
		if second == "exists" || second == "wildcard" {
			return second
		}
		return "unverified"
	}
	return first
}

func (v *verifier) once(domain, name string) string {
	yes, dead, aliased := 0, 0, 0
	var addrs []string
	same := true
	for _, s := range v.servers {
		a, alias, ok := v.lookup(name, s)
		if alias && len(a) == 0 {
			aliased++
		}
		switch {
		case !ok:
		case len(a) == 0:
			dead++
		default:
			if yes++; yes > 1 && !slices.Equal(a, addrs) {
				same = false
			}
			addrs = a
		}
	}
	need := min(2, len(v.servers))
	switch {
	case yes >= need:
		if name == domain {
			return "exists"
		}
		w := v.wildcard(name[strings.IndexByte(name, '.')+1:])
		switch {
		case w.failed:
			return "unverified"
		case len(w.addrs) == 0:
			return "exists"
		case subset(addrs, w.addrs):
			return "wildcard"
		case w.open && !same:
			return "unverified"
		}
		return "exists"
	case aliased >= need:
		// In a zone with a wildcard alias this proves nothing.
		if _, wild, ok := v.lookup(fmt.Sprintf("zz%08x.%s", rand.Uint32(), name[strings.IndexByte(name, '.')+1:]), v.servers[0]); wild || !ok {
			return "unverified"
		}
		return "alias"
	case dead >= need:
		return "dead"
	}
	return "unverified"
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
	fmt.Fprintf(&b, "%s. Limit per run: %s. Every name was checked afterwards with a separate DNS client against %s. A name exists when two resolvers give it an address that is not its zone's wildcard answer, an alias when it has a CNAME record whose target has no address, and dead when two say twice that it has neither. Precision counts existing hosts and aliases, and leaves out unverified names.\n\n", r.Machine, r.Limit, strings.Join(r.Resolvers, ", "))
	if r.OwnConfig {
		b.WriteString("The tools used the settings and keys of this account.\n\n")
	} else {
		b.WriteString("Every run started without settings, keys or earlier results.\n\n")
	}
	for _, v := range r.Versions {
		fmt.Fprintf(&b, "- %s\n", v)
	}
	// Sums over all domains, per round.
	type sum struct{ existing, alias, dead, wildcard, unverified, seconds, cpu, rss float64 }
	sums, trouble := map[string]map[int]*sum{}, map[string]int{}
	var order []string
	for _, s := range r.Rows {
		if sums[s.Tool] == nil {
			sums[s.Tool] = map[int]*sum{}
			order = append(order, s.Tool)
		}
		x := sums[s.Tool][s.Round]
		if x == nil {
			x = &sum{}
			sums[s.Tool][s.Round] = x
		}
		x.existing += float64(s.Existing)
		x.alias += float64(s.Alias)
		x.dead += float64(s.Dead)
		x.wildcard += float64(s.Wildcard)
		x.unverified += float64(s.Unverified)
		x.seconds += s.Seconds
		x.cpu += s.CPU
		x.rss = max(x.rss, s.MaxRSSMB)
		if s.status() != "ok" {
			trouble[s.Tool]++
		}
	}
	slices.Sort(order)
	known := 0
	for _, l := range r.Existing {
		known += len(l)
	}
	fmt.Fprintf(&b, "\n## All domains together\n\nMean ± standard deviation over the rounds. The tools together know %d existing hosts.\n\n", known)
	b.WriteString("| Tool | Existing, each round | Existing | Aliases | Dead | Wildcard | Unverified | Precision % | Seconds | CPU s | Peak MB | Runs with errors or time limit |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, t := range order {
		var each []string
		col := func(digits int, f func(*sum) float64) string {
			var v []float64
			for _, n := range slices.Sorted(maps.Keys(sums[t])) {
				v = append(v, f(sums[t][n]))
			}
			return meanSD(v, digits)
		}
		for _, n := range slices.Sorted(maps.Keys(sums[t])) {
			each = append(each, fmt.Sprintf("%.0f", sums[t][n].existing))
		}
		rss := col(0, func(s *sum) float64 { return s.rss })
		if strings.HasPrefix(rss, "0") {
			rss = "not measured"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %d |\n", t, strings.Join(each, " / "),
			col(1, func(s *sum) float64 { return s.existing }), col(0, func(s *sum) float64 { return s.alias }), col(0, func(s *sum) float64 { return s.dead }), col(0, func(s *sum) float64 { return s.wildcard }),
			col(0, func(s *sum) float64 { return s.unverified }),
			col(1, func(s *sum) float64 {
				right := s.existing + s.alias
				return 100 * right / max(right+s.dead+s.wildcard, 1)
			}), col(0, func(s *sum) float64 { return s.seconds }), col(1, func(s *sum) float64 { return s.cpu }), rss, trouble[t])
	}
	b.WriteString("\n## Every run\n\n| Round | Domain | Tool | Status | Reported | Existing | Aliases | Dead | Wildcard | Unverified | Unique | Coverage | Seconds | CPU s | Peak MB |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range r.Rows {
		fmt.Fprintf(&b, "| %d | %s | %s | %s | %d | %d | %d | %d | %d | %d | %d | %.0f%% of %d | %.1f | %.1f | %s |\n", s.Round, s.Target, s.Tool, s.status(),
			s.Reported, s.Existing, s.Alias, s.Dead, s.Wildcard, s.Unverified, s.Unique, 100*s.Coverage, len(r.Existing[s.Target]), s.Seconds, s.CPU, s.memory())
	}
	b.WriteString("\nCoverage compares with all existing hosts that any of the tools found, which is not every host there is.\n")
	return b.String()
}
