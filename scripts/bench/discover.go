package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"hash/fnv"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// company is an invented organization whose every host is known. A tool gets
// some of the names, mixed with wrong ones, as public sources would give
// them, and has to find the rest.
type company struct {
	records map[string]string // name -> "A 192.0.2.1" or "CNAME target"
	nodes   map[string]bool   // names that exist only as parents of others
	given   []string          // what the tool is told, right and wrong
	known   map[string]bool   // the hosts among them
}

const companyDomain = "corp-lab.example"

// wildZones maps zones to the kind of their wildcard.
var wildZones = map[string]string{
	"pages." + companyDomain:  "one address",
	"edge." + companyDomain:   "64 addresses of one network",
	"global." + companyDomain: "250 networks",
	"cust." + companyDomain:   "alias to a load balancer",
}

func buildCompany(n int, seed uint64) *company {
	r := rand.New(rand.NewPCG(seed, seed^0xc0))
	c := &company{records: map[string]string{}, nodes: map[string]bool{}, known: map[string]bool{}}
	services := strings.Fields("api web auth app admin portal billing orders search cache queue mail files media reports login gateway catalog pricing inventory")
	envs := strings.Fields("prod staging dev qa uat")
	regions := strings.Fields("eu us ap")
	teams := strings.Fields("ops data ci sales hr legal lab")
	stock := strings.Fields("grafana jenkins gitlab vault wiki jira nexus kibana prometheus argocd sonar vpn sso ldap ns1 ns2 mx1 mx2 smtp imap webmail autodiscover ftp sftp cdn static img docs status blog shop store careers support help")
	pick := func(l []string) string { return l[r.IntN(len(l))] }
	for len(c.records) < n {
		var host string
		switch k := r.IntN(100); {
		case k < 35:
			host = pick(services) + "-" + pick(envs) + "." + pick(regions)
		case k < 60:
			host = fmt.Sprintf("%s%02d", pick(services), 1+r.IntN(40))
			if r.IntN(2) == 0 {
				host += "." + pick(teams)
			}
		case k < 75:
			host = pick(stock)
			if r.IntN(3) > 0 {
				host += "." + pick(teams)
			}
		case k < 85:
			host = pick(services) + "." + pick(teams)
		default: // a code name that nobody can guess
			host = fmt.Sprintf("%s%s%d", codeSyllable(r), codeSyllable(r), r.IntN(90))
		}
		c.records[host+"."+companyDomain] = fmt.Sprintf("A 192.0.2.%d", 1+r.IntN(250))
	}
	hosts := make([]string, 0, len(c.records))
	for h := range c.records {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	r.Shuffle(len(hosts), func(i, j int) { hosts[i], hosts[j] = hosts[j], hosts[i] })
	for _, h := range hosts[:n*35/100] {
		c.known[h] = true
	}
	// Real hosts below wildcards, all given, together with names that only the
	// wildcard answers.
	for zone := range wildZones {
		for i := range 12 {
			h := fmt.Sprintf("%s%s.%s", codeSyllable(r), codeSyllable(r), zone)
			c.records[h] = fmt.Sprintf("A 203.0.113.%d", 1+i)
			if i%3 == 0 {
				c.records[h] = "CNAME origin." + companyDomain
			}
			c.known[h] = true
		}
		for range 60 {
			c.given = append(c.given, fmt.Sprintf("%s%s%s.%s", codeSyllable(r), codeSyllable(r), codeSyllable(r), zone))
		}
	}
	c.records["origin."+companyDomain] = "A 203.0.113.99"
	for i := range n / 2 {
		c.given = append(c.given, fmt.Sprintf("old-%s%d.%s", codeSyllable(r), i, companyDomain))
	}
	c.given = slices.DeleteFunc(c.given, func(h string) bool { return c.records[h] != "" })
	for h := range c.known {
		c.given = append(c.given, h)
	}
	slices.Sort(c.given)
	c.given = slices.Compact(c.given)
	for h := range c.records {
		for _, rest, ok := strings.Cut(h, "."); ok && rest != companyDomain; _, rest, ok = strings.Cut(rest, ".") {
			c.nodes[rest] = true
		}
	}
	return c
}

func codeSyllable(r *rand.Rand) string {
	const cons, vow = "bdfgklmnprstvz", "aeiou"
	return string([]byte{cons[r.IntN(len(cons))], vow[r.IntN(len(vow))], cons[r.IntN(len(cons))]})
}

// fault is how the lab's resolvers misbehave.
type fault struct {
	name string
	lose float64 // share of queries without an answer
	fail float64 // share answered with SERVFAIL
	liar bool    // one of four says that nothing below the domain exists
}

var faults = []fault{{name: "clean"}, {name: "lossy", lose: 0.02, fail: 0.02}, {name: "one liar", liar: true}}

// companyDNS is one resolver of the lab.
type companyDNS struct {
	c       *company
	id      int
	f       *atomic.Pointer[fault]
	queries *atomic.Int64
	liar    int // the resolver that lies with fault.liar
}

// draw is a fixed random number for a name at this resolver: like a cache, it
// repeats its answer, while other resolvers have drawn another one.
func (d companyDNS) draw(name string, n int) int {
	h := fnv.New64a()
	fmt.Fprint(h, d.id, "/", name)
	x := h.Sum64()
	return int((x ^ x>>29) % uint64(n))
}

func (d companyDNS) record(name string) string {
	if rec := d.c.records[name]; rec != "" {
		return rec
	}
	for zone, kind := range wildZones {
		if strings.HasSuffix(name, "."+zone) {
			switch kind {
			case "one address":
				return "A 198.51.100.1"
			case "64 addresses of one network":
				return fmt.Sprintf("A 198.18.7.%d", d.draw(name, 64))
			case "250 networks":
				return fmt.Sprintf("A 198.19.%d.9", d.draw(name, 250))
			}
			return "CNAME balancer.cdn-lab.example"
		}
	}
	return ""
}

func (d companyDNS) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	d.queries.Add(1)
	f := d.f.Load()
	if rand.Float64() < f.lose {
		return
	}
	m := new(dns.Msg).SetReply(q)
	if len(q.Question) != 1 || rand.Float64() < f.fail {
		m.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(m)
		return
	}
	qs := q.Question[0]
	name := strings.ToLower(strings.TrimSuffix(qs.Name, "."))
	soa := &dns.SOA{Hdr: dns.RR_Header{Name: companyDomain + ".", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns: "ns1." + companyDomain + ".", Mbox: "admin." + companyDomain + ".", Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 60}
	switch rec := d.record(name); {
	case f.liar && d.id == d.liar && name != companyDomain:
		m.Rcode = dns.RcodeNameError
	case name == companyDomain:
		if qs.Qtype == dns.TypeSOA {
			m.Answer = append(m.Answer, soa)
		} else if qs.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, mustRR(qs.Name+" 60 A 192.0.2.254"))
		}
	case rec != "":
		target, alias := strings.CutPrefix(rec, "CNAME ")
		if alias {
			m.Answer = append(m.Answer, mustRR(qs.Name+" 60 CNAME "+target+"."))
			rec = "A 203.0.113.99"
			if strings.HasPrefix(target, "balancer.") {
				rec = fmt.Sprintf("A 198.18.9.%d", rand.IntN(200))
			}
		}
		if qs.Qtype == dns.TypeA {
			owner := qs.Name
			if alias {
				owner = target + "."
			}
			m.Answer = append(m.Answer, mustRR(owner+" 60 "+rec))
		}
	case d.c.nodes[name] || wildZones[name] != "":
		// an empty non-terminal: exists, no records
	default:
		m.Rcode = dns.RcodeNameError
	}
	if len(m.Answer) == 0 {
		m.Ns = append(m.Ns, soa)
	}
	_ = w.WriteMsg(m)
}

func mustRR(s string) dns.RR {
	rr, err := dns.NewRR(s)
	if err != nil {
		panic(err)
	}
	return rr
}

// DiscoverScore is one run in the discovery lab.
type DiscoverScore struct {
	Run
	Task      string  `json:"task"`
	Fault     string  `json:"resolvers"`
	Round     int     `json:"round"`
	Reported  int     `json:"reported"`
	KnownKept int     `json:"known_kept"`   // given hosts that were reported
	Found     int     `json:"hidden_found"` // hosts that were not given
	False     int     `json:"false"`        // reported names that do not exist
	Precision float64 `json:"precision"`
	Recall    float64 `json:"recall"`
	Queries   int64   `json:"dns_queries"`
	// The names behind the numbers, at most maxNamed of each.
	FalseNames []string `json:"false_names,omitempty"`
	LostNames  []string `json:"lost_given_hosts,omitempty"`
}

// DiscoverResult is the outcome of the discovery lab.
type DiscoverResult struct {
	When     time.Time       `json:"when"`
	Hosts    int             `json:"hosts"`
	Known    int             `json:"given_hosts"`
	Junk     int             `json:"given_wrong_names"`
	Versions []string        `json:"versions"`
	Runs     []DiscoverScore `json:"runs"`
}

var tasks = []struct {
	name string
	args []string
}{
	{"check", nil},
	{"active", []string{"--active", "--recursive", "--zone-checks=false"}},
	{"active+learn", []string{"--active", "--recursive", "--zone-checks=false", "--learn"}},
}

func discover(args []string) error {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	n := fs.Int("hosts", 2000, "hosts of the invented organization")
	rounds := fs.Int("rounds", 3, "runs of each task")
	out := fs.String("out", "bench-results", "directory for results")
	limit := fs.Duration("timeout", 5*time.Minute, "time limit for each run")
	seed := fs.Uint64("seed", 1, "seed for the organization")
	only := fs.String("tasks", "", "comma-separated tasks (default all): check, active, active+learn")
	onlyFault := fs.String("resolvers", "", "comma-separated kinds of resolvers (default all): clean, lossy, one liar")
	var bins binFlag = map[string]string{}
	fs.Var(&bins, "bin", "a build of subzada to test, as label=path; may be repeated")
	_ = fs.Parse(args)
	if len(bins) == 0 {
		bins["subzada"] = "subzada"
	}
	c := buildCompany(*n, *seed)
	var state atomic.Pointer[fault]
	state.Store(&faults[0])
	var queries atomic.Int64
	var addrs []string
	for id := range 4 {
		addr, stop, err := serveDNS(companyDNS{c, id, &state, &queries, 3})
		if err != nil {
			return err
		}
		defer stop()
		addrs = append(addrs, addr)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "subzada-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	list := filepath.Join(work, "names.txt")
	if err := os.WriteFile(list, []byte(strings.Join(c.given, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	home, err := emptyHome(work)
	if err != nil {
		return err
	}
	labels := make([]string, 0, len(bins))
	vers := map[string][]string{}
	for l, p := range bins {
		labels = append(labels, l)
		vers[l] = []string{p, "version"}
	}
	slices.Sort(labels)
	res := DiscoverResult{When: time.Now().UTC(), Hosts: len(c.records), Known: len(c.known), Junk: len(c.given) - len(c.known), Versions: versions(vers)}
	ctx := context.Background()
	for round := range *rounds {
		for _, f := range faults {
			if *onlyFault != "" && !slices.Contains(strings.Split(*onlyFault, ","), f.name) {
				continue
			}
			for _, task := range tasks {
				if *only != "" && !slices.Contains(strings.Split(*only, ","), task.name) {
					continue
				}
				for i := range labels {
					l := labels[(i+round)%len(labels)] // the order changes with the round
					state.Store(&f)
					before := queries.Load()
					argv := append([]string{bins[l], "--known", list, "-s", "lab-none", "-r", strings.Join(addrs, ","),
						"--no-resolver-check", "--no-history", "--json", "-d", companyDomain, "--dns-rate", "0"}, task.args...)
					r := execute(ctx, l, "lab", *limit, []string{"SUBZADA_HOME=" + home}, argv...)
					s := scoreDiscover(r, c)
					s.Task, s.Fault, s.Round, s.Queries = task.name, f.name, round+1, queries.Load()-before
					res.Runs = append(res.Runs, s)
				}
			}
		}
	}
	return write(*out, "discover", res, discoverMarkdown(res))
}

// emptyHome makes a settings directory with a single source that knows
// nothing, so that only the given names count.
func emptyHome(work string) (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	home := filepath.Join(work, "home")
	if err := os.MkdirAll(filepath.Join(home, "plugins"), 0o755); err != nil {
		return "", err
	}
	return home, os.WriteFile(filepath.Join(home, "plugins", "none.yaml"), []byte(fmt.Sprintf("name: lab-none\ncommand: [%q, noop]\ntimeout: 10s\n", self)), 0o644)
}

const maxNamed = 50

func scoreDiscover(r Run, c *company) DiscoverScore {
	s := DiscoverScore{Run: r}
	var doc subzadaJSON
	_ = json.Unmarshal(r.Stdout, &doc) // without a result, everything was missed
	kept := map[string]bool{}
	if len(doc.Scans) > 0 {
		for _, h := range doc.Scans[0].Hosts {
			if h.Host == companyDomain || h.Status != "live" || h.Confidence == "unverified" {
				continue
			}
			s.Reported++
			switch {
			case c.known[h.Host]:
				s.KnownKept++
				kept[h.Host] = true
			case c.records[h.Host] != "":
				s.Found++
			default:
				s.False++
				s.FalseNames = append(s.FalseNames, h.Host)
			}
		}
	}
	for h := range c.known {
		if !kept[h] {
			s.LostNames = append(s.LostNames, h)
		}
	}
	slices.Sort(s.FalseNames)
	slices.Sort(s.LostNames)
	s.FalseNames = s.FalseNames[:min(maxNamed, len(s.FalseNames))]
	s.LostNames = s.LostNames[:min(maxNamed, len(s.LostNames))]
	if s.Reported > 0 {
		s.Precision = float64(s.Reported-s.False) / float64(s.Reported)
	}
	s.Recall = float64(s.KnownKept+s.Found) / float64(len(c.records))
	return s
}

// f1 is the harmonic mean of precision and recall.
func (s DiscoverScore) f1() float64 {
	if s.Precision+s.Recall == 0 {
		return 0
	}
	return 2 * s.Precision * s.Recall / (s.Precision + s.Recall)
}

// spread is the mean and the sample standard deviation.
func spread(v []float64) (mean, sd float64) {
	for _, x := range v {
		mean += x / float64(len(v))
	}
	if len(v) > 1 {
		for _, x := range v {
			sd += (x - mean) * (x - mean) / float64(len(v)-1)
		}
	}
	return mean, math.Sqrt(sd)
}

func meanSD(v []float64, digits int) string {
	m, sd := spread(v)
	if len(v) < 2 || sd == 0 {
		return fmt.Sprintf("%.*f", digits, m)
	}
	return fmt.Sprintf("%.*f ± %.*f", digits, m, digits, sd)
}

func discoverMarkdown(r DiscoverResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Discovery lab, %s\n\n", r.When.Format(time.DateTime))
	fmt.Fprintf(&b, "An invented organization with %d hosts. The tool is given %d of them and %d names that do not exist or that only a wildcard answers. Four resolvers. Mean ± standard deviation.\n\n", r.Hosts, r.Known, r.Junk)
	for _, v := range r.Versions {
		fmt.Fprintf(&b, "- %s\n", v)
	}
	b.WriteString("\n| Resolvers | Task | Tool | Runs | Given hosts kept | Hidden found | False | Precision | Recall | F1 | DNS queries | Seconds | CPU s | Max RSS MB |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	type key struct{ fault, task, tool string }
	groups := map[key][]DiscoverScore{}
	var order []key
	for _, s := range r.Runs {
		k := key{s.Fault, s.Task, s.Tool}
		if groups[k] == nil {
			order = append(order, k)
		}
		groups[k] = append(groups[k], s)
	}
	for _, k := range order {
		g := groups[k]
		col := func(digits int, f func(DiscoverScore) float64) string {
			var v []float64
			for _, s := range g {
				v = append(v, f(s))
			}
			return meanSD(v, digits)
		}
		name := k.tool
		for _, s := range g {
			if s.status() != "ok" {
				name += " (" + s.status() + ")"
				break
			}
		}
		rss := "not measured"
		if g[0].MaxRSSMB > 0 {
			rss = col(0, func(s DiscoverScore) float64 { return s.MaxRSSMB })
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", k.fault, k.task, name, len(g),
			col(0, func(s DiscoverScore) float64 { return float64(s.KnownKept) }), col(0, func(s DiscoverScore) float64 { return float64(s.Found) }),
			col(0, func(s DiscoverScore) float64 { return float64(s.False) }), col(4, func(s DiscoverScore) float64 { return s.Precision }),
			col(3, func(s DiscoverScore) float64 { return s.Recall }), col(3, DiscoverScore.f1), col(0, func(s DiscoverScore) float64 { return float64(s.Queries) }),
			col(1, func(s DiscoverScore) float64 { return s.Seconds }), col(1, func(s DiscoverScore) float64 { return s.CPU }), rss)
	}
	b.WriteString("\nPart of the hosts have code names that nobody can guess, so a recall of 1 is out of reach for the active tasks.\n")
	return b.String()
}

// serveDNS answers on a free loopback port over UDP and TCP.
func serveDNS(h dns.Handler) (addr string, stop func(), err error) {
	// Windows reserves blocks of ports for UDP or TCP, and hands out free ports
	// in order, so random ones succeed sooner.
	var pc net.PacketConn
	var ln net.Listener
	for range 100 {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(20000+rand.IntN(40000)))
		if ln, err = net.Listen("tcp", addr); err != nil {
			continue
		}
		if pc, err = net.ListenPacket("udp", addr); err == nil {
			break
		}
		ln.Close()
	}
	if err != nil {
		return "", nil, err
	}
	return answer(h, pc, ln)
}

// serveDNSAt answers on a fixed address.
func serveDNSAt(h dns.Handler, addr string) (string, func(), error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", nil, err
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		ln.Close()
		return "", nil, err
	}
	return answer(h, pc, ln)
}

func answer(h dns.Handler, pc net.PacketConn, ln net.Listener) (string, func(), error) {
	u, tc := &dns.Server{PacketConn: pc, Handler: h}, &dns.Server{Listener: ln, Handler: h}
	go func() { _ = u.ActivateAndServe() }()
	go func() { _ = tc.ActivateAndServe() }()
	return pc.LocalAddr().String(), func() { _ = u.Shutdown(); _ = tc.Shutdown() }, nil
}
