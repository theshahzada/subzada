package main

// The "techniques" lab measures how many hidden hosts each discovery technique
// finds, against a zone whose every name is known. Unlike "lab", which hands
// Subzada every candidate, here Subzada starts from a small seed that a fake
// source reports and has to find the rest itself.

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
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

const techniqueDomain = "example.net"

// Groups of hidden hosts, each reachable by one technique.
const (
	gSeed      = "seed"      // reported by the fake source
	gBrute     = "brute"     // a label of the built-in wordlist
	gPermute   = "permute"   // a variation of a seed name
	gLearn     = "learn"     // fits the naming pattern of seed names
	gRecursion = "recursion" // wordlist label in a busy sub-zone
	gCNAME     = "cname"     // target of an alias of a seed host
	gSRV       = "srv"       // target of a common SRV record
	gAXFRSub   = "axfr-sub"  // only in a transfer of a delegated sub-zone
	gNSECSub   = "nsec-sub"  // only in the NSEC chain of a signed sub-zone
	gENT       = "ent"       // wordlist label below an empty name level
	gSPF       = "spf"       // only named in a nested SPF include
	gDMARC     = "dmarc"     // only named in the DMARC record
	gWildReal  = "wild-real" // a real host inside a wildcard zone
)

var groupOrder = []string{gSeed, gBrute, gPermute, gLearn, gRecursion, gCNAME, gSRV, gAXFRSub, gNSECSub, gENT, gSPF, gDMARC, gWildReal}

// Traps: names that must not be reported as real.
const (
	tWildA     = "wildcard-a"
	tWildCNAME = "wildcard-cname"
	tWildEmpty = "wildcard-empty" // wildcard with only a TXT record: NOERROR, no address
	tDead      = "dead"           // stale names that a source still reports
	tHijack    = "hijack"         // invented by a lying resolver
)

// techniqueZone is the lab: zone records and the truth about each name.
type techniqueZone struct {
	Hosts     map[string]string // host -> group
	Traps     map[string]string // seed names that are wildcard or dead -> trap kind
	Neutral   map[string]bool   // names that exist but are not hosts: zone cuts, empty levels
	Seed      []string          // what the fake source reports
	Records   string            // zone file text
	Transfers map[string]bool   // zones that allow AXFR
}

// labels of the built-in wordlist, in order.
func builtinLabels(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, strings.Fields(line)...)
	}
	return out, sc.Err()
}

func randLabel(r *rand.Rand, prefix string) string {
	const chars = "abcdefghijkmnpqrstuvwxyz23456789"
	b := []byte(prefix + "-")
	for range 5 {
		b = append(b, chars[r.IntN(len(chars))])
	}
	return string(b)
}

func buildTechniques(labels []string, seed uint64) *techniqueZone {
	r := rand.New(rand.NewPCG(seed, seed^0xd15c))
	d := techniqueZone{Hosts: map[string]string{}, Traps: map[string]string{}, Neutral: map[string]bool{}, Transfers: map[string]bool{}}
	var zone strings.Builder
	rec := func(format string, a ...any) { fmt.Fprintf(&zone, format+"\n", a...) }
	ip := 0
	addr := func() string { ip++; return fmt.Sprintf("10.%d.%d.%d", ip/65536%256, ip/256%256, ip%256) }
	used := map[string]bool{}
	host := func(name, group string) {
		fq := name + "." + techniqueDomain
		if used[fq] {
			return
		}
		used[fq] = true
		d.Hosts[fq] = group
		rec("%s. A %s", fq, addr())
	}
	seed1 := func(name string) { d.Seed = append(d.Seed, name+"."+techniqueDomain) }

	D := techniqueDomain
	rec("%s. SOA ns1.%s. admin.%s. 1 60 60 60 60", D, D, D)
	rec("%s. NS ns1.%s.", D, D)
	rec("ns1.%s. A 127.0.0.1", D)
	rec("%s. A 10.255.0.1", D)
	used["ns1."+D] = true
	d.Neutral["ns1."+D] = true
	d.Neutral[D] = true

	// Pick wordlist labels that no other group uses. Brute force gets labels
	// from the whole list; recursion and empty levels use the first 300,
	// which is what Subzada tries below sub-zones.
	reserved := map[string]bool{"www": true, "ns1": true, "int": true, "corp": true, "wild": true, "app": true, "empty": true, "legacy": true, "sec": true, "shop": true, "edge": true, "mta-sts": true}
	pick := func(from, to, n int) []string {
		var l []string
		pool := slices.Clone(labels[from:min(to, len(labels))])
		r.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
		for _, w := range pool {
			if len(l) == n {
				break
			}
			if !reserved[w] && !strings.ContainsAny(w, "_.") {
				reserved[w] = true
				l = append(l, w)
			}
		}
		return l
	}

	// Seed: hosts the fake source reports.
	for _, w := range []string{"www", "portal-eu", "vpn-gw1", "vpn-gw2", "vpn-gw3"} {
		host(w, gSeed)
		seed1(w)
	}
	// Naming pattern: service-environment. The seed shows part of the grid.
	services := []string{"billing", "search", "ledger", "quote", "claims"}
	envs := []string{"dev", "staging", "prod", "uat"}
	for i, s := range services {
		for j, e := range envs {
			name := s + "-" + e
			if (i+j)%2 == 0 {
				host(name, gSeed)
				seed1(name)
			} else {
				host(name, gLearn)
			}
		}
	}
	// Variations: other regions and the next number.
	host("portal-us", gPermute)
	host("portal-asia", gPermute)
	host("vpn-gw4", gPermute)

	for _, w := range pick(0, len(labels), 25) {
		host(w, gBrute)
	}
	// A busy sub-zone: six known hosts, ten more with common labels.
	for i := range 6 {
		name := fmt.Sprintf("app%d.corp", i+1)
		host(name, gSeed)
		seed1(name)
	}
	for _, w := range pick(0, 300, 10) {
		host(w+".corp", gRecursion)
	}
	d.Neutral["corp."+D] = true

	// An alias that leads to a host nobody names.
	used["shop."+D] = true
	d.Hosts["shop."+D] = gSeed
	seed1("shop")
	origin := randLabel(r, "shop-origin")
	rec("shop.%s. CNAME %s.%s.", D, origin, D)
	host(origin, gCNAME)

	// A common SRV record.
	srv := randLabel(r, "dir")
	rec("_ldap._tcp.%s. SRV 0 0 389 %s.%s.", D, srv, D)
	host(srv, gSRV)

	// A delegated sub-zone that allows transfers. One host in it is known.
	rec("legacy.%s. SOA ns.legacy.%s. admin.%s. 1 60 60 60 60", D, D, D)
	rec("legacy.%s. NS ns.legacy.%s.", D, D)
	rec("ns.legacy.%s. A 127.0.0.1", D)
	used["ns.legacy."+D] = true
	d.Neutral["ns.legacy."+D] = true
	d.Neutral["legacy."+D] = true
	d.Transfers["legacy."+D] = true
	host("www.legacy", gSeed)
	seed1("www.legacy")
	for range 8 {
		host(randLabel(r, "lg")+".legacy", gAXFRSub)
	}

	// A signed sub-zone with an NSEC chain. One host in it is known.
	rec("sec.%s. SOA ns1.%s. admin.%s. 1 60 60 60 60", D, D, D)
	rec("sec.%s. NS ns1.%s.", D, D)
	d.Neutral["sec."+D] = true
	host("www.sec", gSeed)
	seed1("www.sec")
	var chain []string
	for range 6 {
		n := randLabel(r, "sc") + ".sec"
		host(n, gNSECSub)
		chain = append(chain, n+"."+D)
	}
	chain = append(chain, "www.sec."+D)
	slices.SortFunc(chain, func(a, b string) int { return compareCanonical(a, b) })
	all := append([]string{"sec." + D}, chain...)
	for i, n := range all {
		next := all[(i+1)%len(all)]
		rec("%s. NSEC %s. A RRSIG NSEC", n, next)
	}

	// An empty level: int exists only because names below it exist.
	d.Neutral["int."+D] = true
	for _, w := range pick(0, 300, 5) {
		host(w+".int", gENT)
	}

	// Mail policy records.
	spf1, spf2, dmarc := randLabel(r, "smtp-out"), randLabel(r, "bulk"), randLabel(r, "dmarc-reports")
	rec(`%s. TXT "v=spf1 include:_spf.%s -all"`, D, D)
	rec(`_spf.%s. TXT "v=spf1 a:%s.%s include:_spf2.%s ~all"`, D, spf1, D, D)
	rec(`_spf2.%s. TXT "v=spf1 a:%s.%s ~all"`, D, spf2, D)
	rec(`_dmarc.%s. TXT "v=DMARC1; p=none; rua=mailto:reports@%s.%s"`, D, dmarc, D)
	host(spf1, gSPF)
	host(spf2, gSPF)
	host(dmarc, gDMARC)
	for _, n := range []string{"_spf.", "_spf2.", "_dmarc.", "_ldap._tcp.", "_tcp."} {
		d.Neutral[n+D] = true
	}

	// Wildcard zones, each with a real host inside and seed names that only the
	// wildcard answers.
	rec("*.wild.%s. A 10.254.0.7", D)
	host("real.wild", gWildReal)
	seed1("real.wild")
	rec("edge.%s. A 10.254.0.9", D)
	used["edge."+D] = true
	d.Neutral["edge."+D] = true
	rec("*.app.%s. CNAME edge.%s.", D, D)
	rec(`*.empty.%s. TXT "site-verification=lab"`, D)
	for _, t := range []struct{ zone, kind string }{{"wild", tWildA}, {"app", tWildCNAME}, {"empty", tWildEmpty}} {
		d.Neutral[t.zone+"."+D] = true
		for _, l := range []string{"login", "staging-api"} {
			n := l + "." + t.zone + "." + D
			d.Traps[n] = t.kind
			d.Seed = append(d.Seed, n)
		}
	}
	// Stale names that no longer exist.
	for range 5 {
		n := randLabel(r, "old") + "." + D
		d.Traps[n] = tDead
		d.Seed = append(d.Seed, n)
	}
	d.Records = zone.String()
	slices.Sort(d.Seed)
	return &d
}

// compareCanonical orders names as DNSSEC does: by labels from the right.
func compareCanonical(a, b string) int {
	la, lb := dns.SplitDomainName(strings.ToLower(a)), dns.SplitDomainName(strings.ToLower(b))
	for i, j := len(la)-1, len(lb)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c := strings.Compare(la[i], lb[j]); c != 0 {
			return c
		}
	}
	return len(la) - len(lb)
}

// techniqueDNS is an authoritative server for the lab zone. It can start lying
// after a number of queries, as some resolvers do for names that do not exist.
type techniqueDNS struct {
	byName    map[string][]dns.RR
	nodes     map[string]bool
	zones     map[string][]dns.RR // records of each zone that allows AXFR
	lieAfter  int64
	queries   atomic.Int64
	lieAddr   net.IP
	transfers atomic.Int64
}

func newTechniqueDNS(z *techniqueZone) (*techniqueDNS, error) {
	s := &techniqueDNS{byName: map[string][]dns.RR{}, nodes: map[string]bool{}, zones: map[string][]dns.RR{}, lieAddr: net.ParseIP("10.66.66.66")}
	p := dns.NewZoneParser(strings.NewReader("$TTL 60\n"+z.Records), ".", "")
	var all []dns.RR
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		n := strings.ToLower(rr.Header().Name)
		all = append(all, rr)
		s.byName[n] = append(s.byName[n], rr)
		for i, end := 0, false; !end; i, end = dns.NextLabel(n, i) {
			s.nodes[n[i:]] = true
		}
	}
	if err := p.Err(); err != nil {
		return nil, err
	}
	for zn := range z.Transfers {
		fq := dns.Fqdn(zn)
		var soa dns.RR
		var rrs []dns.RR
		for _, rr := range all {
			n := strings.ToLower(rr.Header().Name)
			if n != fq && !strings.HasSuffix(n, "."+fq) {
				continue
			}
			if rr.Header().Rrtype == dns.TypeSOA && n == fq {
				soa = rr
				continue
			}
			rrs = append(rrs, rr)
		}
		if soa != nil {
			s.zones[fq] = append(append([]dns.RR{soa}, rrs...), soa)
		}
	}
	return s, nil
}

func (s *techniqueDNS) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	n := s.queries.Add(1)
	m := new(dns.Msg).SetReply(r)
	m.Authoritative = true
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}
	q := r.Question[0]
	if q.Qtype == dns.TypeAXFR {
		rrs, ok := s.zones[strings.ToLower(q.Name)]
		if !ok {
			m.Rcode = dns.RcodeRefused
			_ = w.WriteMsg(m)
			return
		}
		s.transfers.Add(1)
		ch := make(chan *dns.Envelope, 1)
		ch <- &dns.Envelope{RR: rrs}
		close(ch)
		_ = new(dns.Transfer).Out(w, r, ch)
		return
	}
	name := strings.ToLower(q.Name)
	for range 10 {
		rrs, exists := s.find(name)
		if !exists {
			if s.lieAfter > 0 && n > s.lieAfter && q.Qtype == dns.TypeA && strings.HasSuffix(name, "."+techniqueDomain+".") {
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: s.lieAddr})
				break
			}
			if len(m.Answer) == 0 {
				m.Rcode = dns.RcodeNameError
			}
			break
		}
		alias := ""
		for _, rr := range rrs {
			c, isAlias := rr.(*dns.CNAME)
			if rr.Header().Rrtype != q.Qtype && !isAlias {
				continue
			}
			rr = dns.Copy(rr)
			rr.Header().Name = name
			if name == strings.ToLower(q.Name) {
				rr.Header().Name = q.Name
			}
			m.Answer = append(m.Answer, rr)
			if isAlias && q.Qtype != dns.TypeCNAME {
				alias = strings.ToLower(c.Target)
			}
		}
		if alias == "" {
			break
		}
		name = alias
	}
	_ = w.WriteMsg(m)
}

// find returns the records of name, or those of the closest wildcard.
func (s *techniqueDNS) find(name string) (rrs []dns.RR, exists bool) {
	if rrs, ok := s.byName[name]; ok {
		return rrs, true
	}
	if s.nodes[name] {
		return nil, true
	}
	for i, end := dns.NextLabel(name, 0); !end; i, end = dns.NextLabel(name, i) {
		if rrs, ok := s.byName["*."+name[i:]]; ok {
			return rrs, true
		}
		if s.nodes[name[i:]] {
			return nil, false // a closer name exists, so no wildcard above applies
		}
	}
	return nil, false
}

// TechniqueScore is one run of one configuration.
type TechniqueScore struct {
	Run
	Config         string         `json:"config"`
	Found          map[string]int `json:"found_by_group"`
	Total          map[string]int `json:"total_by_group"`
	Hidden         int            `json:"hidden_hosts"`
	HiddenFound    int            `json:"hidden_found"`
	TruePositives  int            `json:"true_positives"`
	FalsePositives int            `json:"false_positives"`
	FPByKind       map[string]int `json:"false_positives_by_kind"`
	FPNames        []string       `json:"false_positive_names,omitempty"`
	Queries        int64          `json:"dns_queries"`
	Transfers      int64          `json:"zone_transfers"`
}

func (s TechniqueScore) recall() float64 {
	if s.Hidden == 0 {
		return 0
	}
	return float64(s.HiddenFound) / float64(s.Hidden)
}

func (s TechniqueScore) precision() float64 {
	if s.TruePositives+s.FalsePositives == 0 {
		return 0
	}
	return float64(s.TruePositives) / float64(s.TruePositives+s.FalsePositives)
}

// TechniqueResult is the outcome of the discovery lab.
type TechniqueResult struct {
	When     time.Time        `json:"when"`
	Seed     int              `json:"seed_names"`
	Hosts    int              `json:"hosts"`
	Groups   map[string]int   `json:"groups"`
	Runs     []TechniqueScore `json:"runs"`
	Versions []string         `json:"versions"`
}

type techniqueConfig struct {
	name     string
	args     []string
	lieAfter int64
}

var techniqueConfigs = []techniqueConfig{
	{name: "default", args: nil},
	{name: "active", args: []string{"--active"}},
	{name: "active+recursive+learn", args: []string{"--active", "--recursive", "--learn"}},
	{name: "lying resolver, active", args: []string{"--active"}, lieAfter: 400},
}

func techniques(args []string) error {
	fs := flag.NewFlagSet("techniques", flag.ExitOnError)
	out := fs.String("out", "bench-results", "directory for results")
	subzada := fs.String("subzada", "subzada", "path of subzada")
	wordlist := fs.String("labels", "internal/wordlist/labels.txt", "Subzada's built-in labels, to build names that brute force can find")
	runs := fs.Int("runs", 3, "runs of each configuration")
	limit := fs.Duration("timeout", 5*time.Minute, "time limit for each run")
	seed := fs.Uint64("seed", 1, "seed for the lab zone")
	only := fs.String("config", "", "run only this configuration")
	_ = fs.Parse(args)

	labels, err := builtinLabels(*wordlist)
	if err != nil {
		return fmt.Errorf("built-in labels: %w (run from the repository root, or pass -labels)", err)
	}
	z := buildTechniques(labels, *seed)
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "subzada-techniques-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	seedFile := filepath.Join(work, "seed.txt")
	if err := os.WriteFile(seedFile, []byte(strings.Join(z.Seed, "\n")+"\n"), 0o644); err != nil {
		return err
	}
	self, _ := os.Executable()
	plugins := filepath.Join(work, "home", "plugins")
	_ = os.MkdirAll(plugins, 0o755)
	_ = os.WriteFile(filepath.Join(plugins, "seed.yaml"), []byte(fmt.Sprintf("name: lab-seed\ncommand: [%q, emit, %q]\ntimeout: 10s\n", self, seedFile)), 0o644)

	res := TechniqueResult{When: time.Now().UTC(), Seed: len(z.Seed), Hosts: len(z.Hosts), Groups: map[string]int{}}
	for _, g := range z.Hosts {
		res.Groups[g]++
	}
	res.Versions = versions(map[string][]string{"subzada": {*subzada, "version"}})
	fmt.Fprintf(os.Stderr, "techniques: %d hosts in %d groups, %d seed names (%d traps)\n", len(z.Hosts), len(res.Groups), len(z.Seed), len(z.Traps))

	ctx := context.Background()
	for _, c := range techniqueConfigs {
		if *only != "" && c.name != *only {
			continue
		}
		for i := range *runs {
			srv, err := newTechniqueDNS(z)
			if err != nil {
				return err
			}
			srv.lieAfter = c.lieAfter
			addr, stop, err := serveDNS(srv)
			if err != nil {
				return err
			}
			_, port, _ := net.SplitHostPort(addr)
			home := filepath.Join(work, "home")
			env := []string{"SUBZADA_HOME=" + home, "SUBZADA_LAB_AXFR_PORT=" + port}
			argv := append([]string{*subzada, "-d", techniqueDomain, "-s", "lab-seed", "-r", addr, "--no-resolver-check",
				"--no-history", "--json", "--dns-rate", "0"}, c.args...)
			r := execute(ctx, "subzada", techniqueDomain, *limit, env, argv...)
			stop()
			sc := scoreTechniques(r, z)
			sc.Config = c.name
			sc.Queries = srv.queries.Load()
			sc.Transfers = srv.transfers.Load()
			fmt.Fprintf(os.Stderr, "  %-26s run %d: recall %.0f%% (%d/%d hidden), %d false, %.2fs\n", c.name, i+1, 100*sc.recall(), sc.HiddenFound, sc.Hidden, sc.FalsePositives, r.Seconds)
			res.Runs = append(res.Runs, sc)
		}
	}
	return write(*out, "techniques", res, techniquesMarkdown(res))
}

func scoreTechniques(r Run, z *techniqueZone) TechniqueScore {
	s := TechniqueScore{Run: r, Found: map[string]int{}, Total: map[string]int{}, FPByKind: map[string]int{}}
	for _, g := range z.Hosts {
		s.Total[g]++
		if g != gSeed {
			s.Hidden++
		}
	}
	var doc subzadaJSON
	if json.Unmarshal(r.Stdout, &doc) != nil || len(doc.Scans) == 0 {
		return s
	}
	for _, h := range doc.Scans[0].Hosts {
		name := strings.ToLower(h.Host)
		if !slices.Contains([]string{"live", "noaddress", "dangling"}, h.Status) {
			continue
		}
		if g, ok := z.Hosts[name]; ok {
			s.Found[g]++
			s.TruePositives++
			if g != gSeed {
				s.HiddenFound++
			}
			continue
		}
		if z.Neutral[name] || strings.Contains(name, "_") {
			continue
		}
		kind := z.Traps[name]
		if kind == "" {
			kind = "other"
			if h.Status == "live" {
				kind = tHijack // nothing else in the lab invents addresses
			}
		}
		s.FalsePositives++
		s.FPByKind[kind]++
		if len(s.FPNames) < 20 {
			s.FPNames = append(s.FPNames, name+" ("+kind+")")
		}
	}
	return s
}

func techniquesMarkdown(res TechniqueResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Techniques lab\n\n%d hosts, %d of them named by the seed source; %d seed names in all, including wildcard and dead traps.\n\n", res.Hosts, res.Groups[gSeed], res.Seed)
	type agg struct{ runs []TechniqueScore }
	byConfig := map[string]*agg{}
	var order []string
	for _, r := range res.Runs {
		if byConfig[r.Config] == nil {
			byConfig[r.Config] = &agg{}
			order = append(order, r.Config)
		}
		byConfig[r.Config].runs = append(byConfig[r.Config].runs, r)
	}
	span := func(vals []float64, f string) string {
		lo, hi := slices.Min(vals), slices.Max(vals)
		if fmt.Sprintf(f, lo) == fmt.Sprintf(f, hi) {
			return fmt.Sprintf(f, lo)
		}
		return fmt.Sprintf(f+" to "+f, lo, hi)
	}
	b.WriteString("| Configuration | Runs | Recall (hidden hosts) | Precision | False positives | Seconds | CPU s | Max RSS MB | DNS queries |\n|---|---|---|---|---|---|---|---|---|\n")
	for _, c := range order {
		rs := byConfig[c].runs
		var rec, prec, fp, sec, cpu, mem, q []float64
		for _, r := range rs {
			rec = append(rec, 100*r.recall())
			prec = append(prec, 100*r.precision())
			fp = append(fp, float64(r.FalsePositives))
			sec = append(sec, r.Seconds)
			cpu = append(cpu, r.CPU)
			mem = append(mem, r.MaxRSSMB)
			q = append(q, float64(r.Queries))
		}
		fmt.Fprintf(&b, "| %s | %d | %s%% | %s%% | %s | %s | %s | %s | %s |\n", c, len(rs), span(rec, "%.0f"), span(prec, "%.0f"), span(fp, "%.0f"), span(sec, "%.2f"), span(cpu, "%.2f"), span(mem, "%.0f"), span(q, "%.0f"))
	}
	b.WriteString("\nFound per group (first run of each configuration):\n\n| Group | Hosts |")
	for _, c := range order {
		b.WriteString(" " + c + " |")
	}
	b.WriteString("\n|---|---|" + strings.Repeat("---|", len(order)) + "\n")
	for _, g := range groupOrder {
		fmt.Fprintf(&b, "| %s | %d |", g, res.Groups[g])
		for _, c := range order {
			fmt.Fprintf(&b, " %d |", byConfig[c].runs[0].Found[g])
		}
		b.WriteString("\n")
	}
	b.WriteString("\nFalse positives by kind (first run):\n\n")
	for _, c := range order {
		r := byConfig[c].runs[0]
		kinds := make([]string, 0, len(r.FPByKind))
		for k, n := range r.FPByKind {
			kinds = append(kinds, k+" "+strconv.Itoa(n))
		}
		slices.Sort(kinds)
		if len(kinds) == 0 {
			kinds = []string{"none"}
		}
		fmt.Fprintf(&b, "- %s: %s\n", c, strings.Join(kinds, ", "))
	}
	return b.String()
}

// emit prints a file, as the lab's seed source.
func emit(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(data)
	return err
}
