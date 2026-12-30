package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"math"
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
	{name: "subzada-raw", argv: func(b, d, _ string) []string {
		return []string{b, "-d", d, "--silent", "--no-history", "--profile", "passive"}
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
	Sample    int                 `json:"sample,omitempty"`
	Known     map[string]int      `json:"known"`             // existing hosts per domain, estimated where names were sampled
	Sampled   map[string][2]int   `json:"sampled,omitempty"` // per domain: names checked and names there were, outside of those always checked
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
	Unique     int      `json:"unique"`     // existing hosts that no other program found in this round; two builds of one are not others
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
	sample := fs.Int("sample", 0, "check only this many random names per domain of those that come only from tools with longer lists that do not check names (default all)")
	ownConfig := fs.Bool("own-config", false, "let the tools use your own settings and API keys instead of none")
	out := fs.String("out", "bench-results", "directory for results")
	again := fs.String("judge", "", "run no tools; check the names in this earlier real.json again")
	later := fs.Bool("later", false, "only run the tools; check the names afterwards with -judge OUT/real-unjudged.json")
	unclear := fs.Bool("unclear", false, "with -judge and a real.json that is already judged: keep its verdicts and check only the unverified names again")
	var bins binFlag = map[string]string{}
	fs.Var(&bins, "bin", "path of a tool, as name=path; may be repeated (sublist3r=/path/sublist3r.py works; subzada-LABEL=path adds another build)")
	_ = fs.Parse(args)
	if *again != "" {
		return judgeAgain(*again, *out, *sample, *unclear)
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
		if strings.HasPrefix(name, "subzada-") && !slices.ContainsFunc(tools, func(t tool) bool { return t.name == name }) {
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
		Resolvers: strings.Split(*resolvers, ","), Limit: limit.String(), OwnConfig: *ownConfig, Sample: *sample, Existing: map[string][]string{}, Verdicts: map[string]string{}}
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
				if err := save(*out, "real-unjudged", res); err != nil { // hours of work, if something stops this program
					return err
				}
				time.Sleep(*pause)
			}
		}
	}
	if *later {
		return nil
	}
	judge(ctx, &res, newVerifier(res.Resolvers), list)
	return write(*out, "real", res, realMarkdown(res))
}

// judgeAgain checks the names of an earlier run once more.
func judgeAgain(file, out string, sample int, unclear bool) error {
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
	if unclear {
		settle(context.Background(), &res, newVerifier(res.Resolvers), domains)
		if err := os.MkdirAll(out, 0o755); err != nil {
			return err
		}
		return write(out, "real", res, realMarkdown(res))
	}
	res.Existing, res.Verdicts, res.Sample = map[string][]string{}, map[string]string{}, sample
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

// checks says whether a tool looks names up before it prints them.
func checks(tool string) bool {
	return strings.HasPrefix(tool, "subzada") && tool != "subzada-raw" || strings.HasSuffix(tool, "-nW") || strings.HasSuffix(tool, "-resolved")
}

// program is the tool without its options or build: another version of a
// program is not another tool that found a host.
func program(tool string) string {
	p, _, _ := strings.Cut(tool, "-")
	return p
}

// pick chooses the names to check. Without a sample that is all. With one, it
// is all names of the tools that check names and of lists no longer than the
// sample, and a random sample of the others, each of which counts for weight names.
func pick(rows []RealScore, domain string, sample int) (sure, drawn []string, weight float64) {
	always, others := map[string]bool{}, map[string]bool{}
	for _, s := range rows {
		if s.Target != domain {
			continue
		}
		to := others
		if sample <= 0 || checks(s.Tool) || len(s.Names) <= sample {
			to = always
		}
		for _, n := range s.Names {
			to[n] = true
		}
	}
	for n := range others {
		if always[n] {
			delete(others, n)
		}
	}
	sure, drawn = slices.Sorted(maps.Keys(always)), slices.Sorted(maps.Keys(others))
	all := len(drawn)
	if all <= sample {
		return sure, drawn, 1
	}
	rand.Shuffle(all, func(i, j int) { drawn[i], drawn[j] = drawn[j], drawn[i] })
	return sure, drawn[:sample], float64(all) / float64(sample)
}

// judge checks the reported names once, after all tools are done.
func judge(ctx context.Context, res *RealResult, v *verifier, domains []string) {
	res.Known, res.Sampled = map[string]int{}, map[string][2]int{}
	for _, d := range domains {
		sure, drawn, weight := pick(res.Rows, d, res.Sample)
		fmt.Fprintf(os.Stderr, "checking %d names of %s with %d resolvers...\n", len(sure)+len(drawn), d, len(res.Resolvers))
		if weight > 1 {
			res.Sampled[d] = [2]int{len(drawn), int(math.Round(weight * float64(len(drawn))))}
		}
		score(res, d, v.check(ctx, d, slices.Concat(sure, drawn)), drawn, weight)
	}
}

// settle checks only the names again that an earlier check left unverified.
func settle(ctx context.Context, res *RealResult, v *verifier, domains []string) {
	existing, verdicts := res.Existing, res.Verdicts
	res.Existing, res.Verdicts = map[string][]string{}, map[string]string{}
	for _, d := range domains {
		verdict := map[string]string{}
		for _, n := range existing[d] {
			verdict[n] = "exists"
		}
		for n, x := range verdicts {
			if n == d || strings.HasSuffix(n, "."+d) {
				verdict[n] = x
			}
		}
		sure, _, _ := pick(res.Rows, d, res.Sample)
		weight, drawn := 1.0, []string(nil)
		if s := res.Sampled[d]; s[0] > 0 { // the same sample as before
			weight = float64(s[1]) / float64(s[0])
			for n := range verdict {
				if _, always := slices.BinarySearch(sure, n); !always {
					drawn = append(drawn, n)
				}
			}
		}
		v.settle(ctx, d, verdict)
		score(res, d, verdict, drawn, weight)
	}
}

// score fills in the rows of a domain from the verdicts. Names without a
// verdict were not drawn, and those that were stand for them.
func score(res *RealResult, d string, verdict map[string]string, drawn []string, weight float64) {
	worth := map[string]float64{}
	for n := range verdict {
		worth[n] = 1
	}
	for _, n := range drawn {
		worth[n] = weight
	}
	known := 0.0
	for _, n := range slices.Sorted(maps.Keys(verdict)) {
		if verdict[n] == "exists" {
			res.Existing[d] = append(res.Existing[d], n)
			known += worth[n]
		} else {
			res.Verdicts[n] = verdict[n]
		}
	}
	res.Known[d] = int(math.Round(known))
	type find struct {
		round int
		name  string
	}
	by := map[find]map[string]bool{} // the programs that found a name
	for _, s := range res.Rows {
		if s.Target != d {
			continue
		}
		for _, n := range s.Names {
			if verdict[n] != "exists" {
				continue
			}
			k := find{s.Round, n}
			if by[k] == nil {
				by[k] = map[string]bool{}
			}
			by[k][program(s.Tool)] = true
		}
	}
	for i := range res.Rows {
		s := &res.Rows[i]
		if s.Target != d {
			continue
		}
		s.Reported = len(s.Names)
		sum, unique := map[string]float64{}, 0.0
		for _, n := range s.Names {
			sum[verdict[n]] += worth[n]
			if len(by[find{s.Round, n}]) == 1 {
				unique += worth[n]
			}
		}
		n := func(k string) int { return int(math.Round(sum[k])) }
		s.Existing, s.Alias, s.Dead, s.Wildcard, s.Unverified = n("exists"), n("alias"), n("dead"), n("wildcard"), n("unverified")
		s.Unique = int(math.Round(unique))
		if known > 0 {
			s.Coverage = sum["exists"] / known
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
	for _, variant := range []string{"-nW", "-fast", "-raw", "-resolved"} { // the same program with other options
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
		for i := 0; i < 15 && (i < probes || len(w.addrs) > 0 && quiet < 4*len(w.addrs)); i++ {
			found, ok := make([][]string, len(v.servers)), make([]bool, len(v.servers))
			var wg sync.WaitGroup
			for k, s := range v.servers {
				wg.Go(func() { found[k], _, ok[k] = v.lookup(fmt.Sprintf("zz%08x.%s", rand.Uint32(), zone), s) })
			}
			wg.Wait()
			for k, a := range found {
				if !ok[k] {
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
		}
		w.failed = answers < probes
		w.open = len(w.addrs) > 0 && quiet < 4*len(w.addrs)
	})
	return w
}

// check judges the names, and those that stay unclear once more and slowly:
// a resolver that is asked too much stops answering, which says nothing about a name.
func (v *verifier) check(ctx context.Context, domain string, list []string) map[string]string {
	out := v.pass(ctx, domain, list, 30)
	v.settle(ctx, domain, out)
	return out
}

func (v *verifier) settle(ctx context.Context, domain string, verdict map[string]string) {
	var unclear []string
	for n, x := range verdict {
		if x == "unverified" {
			unclear = append(unclear, n)
		}
	}
	v.mu.Lock()
	maps.DeleteFunc(v.wild, func(_ string, w *wild) bool { return w.failed })
	v.mu.Unlock()
	fmt.Fprintf(os.Stderr, "checking %d unclear names of %s again, slowly...\n", len(unclear), domain)
	maps.Copy(verdict, v.pass(ctx, domain, unclear, 15))
}

// pass judges the names, as many at once as workers says. Each has about seven
// queries per second and resolver under way.
func (v *verifier) pass(ctx context.Context, domain string, list []string, workers int) map[string]string {
	out := map[string]string{}
	var mu sync.Mutex
	sem := make(chan struct{}, workers)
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
	type answer struct {
		addrs     []string
		alias, ok bool
	}
	answers := make([]answer, len(v.servers))
	var wg sync.WaitGroup
	for i, s := range v.servers {
		wg.Go(func() { answers[i].addrs, answers[i].alias, answers[i].ok = v.lookup(name, s) })
	}
	wg.Wait()
	for _, got := range answers {
		a := got.addrs
		if got.alias && len(a) == 0 {
			aliased++
		}
		switch {
		case !got.ok:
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
	which := "Every name was"
	if len(r.Sampled) > 0 {
		var l []string
		for _, d := range slices.Sorted(maps.Keys(r.Sampled)) {
			l = append(l, fmt.Sprintf("%s: %d of %d", d, r.Sampled[d][0], r.Sampled[d][1]))
		}
		which = fmt.Sprintf("All names from tools that check names themselves, all lists of up to %d names and a random sample of the other names (%s) were", r.Sample, strings.Join(l, ", "))
	}
	fmt.Fprintf(&b, "%s. Limit per run: %s. %s checked afterwards with a separate DNS client against %s. A name exists when two resolvers give it an address that is not its zone's wildcard answer, an alias when it has a CNAME record whose target has no address, and dead when two say twice that it has neither. Precision counts existing hosts and aliases, and leaves out unverified names.\n\n", r.Machine, r.Limit, which, strings.Join(r.Resolvers, ", "))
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
	for _, n := range r.Known {
		known += n
	}
	if len(r.Sampled) > 0 {
		b.WriteString("\n**Numbers of existing, dead and other names are estimates** where names were sampled: each name of the sample counts for those that were not drawn.\n")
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
			s.Reported, s.Existing, s.Alias, s.Dead, s.Wildcard, s.Unverified, s.Unique, 100*s.Coverage, r.Known[s.Target], s.Seconds, s.CPU, s.memory())
	}
	b.WriteString("\nCoverage compares with all existing hosts that any of the tools found, which is not every host there is.\n")
	return b.String()
}
