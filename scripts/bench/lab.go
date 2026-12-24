package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const labDomain = "example.com"

// site is what the lab's web server answers for one host.
type site struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
}

// truth is the lab zone: every name and what it really is.
type truth struct {
	Live     map[string]string // name -> address
	Dead     []string          // names that do not exist
	Wildcard []string          // names that only a wildcard answers
	Dangling string            // alias to a missing host
	Sites    map[string]site   // live hosts with a web service on the lab port
}

func (t *truth) candidates() []string {
	var l []string
	for n := range t.Live {
		l = append(l, n)
	}
	l = append(append(append(l, t.Dead...), t.Wildcard...), t.Dangling)
	slices.Sort(l)
	return l
}

var titles = []string{"Login", "Dashboard", "Welcome to nginx!", "Index of /", "Grafana", "API docs", "Tom & Jerry's shop", "Ünïcødé portal", ""}

func buildTruth(n int, seed uint64) *truth {
	r := rand.New(rand.NewPCG(seed, seed^0x5eed))
	t := &truth{Live: map[string]string{}, Sites: map[string]site{}, Dangling: "old-shop." + labDomain}
	words := []string{"api", "www", "mail", "vpn", "dev", "staging", "admin", "portal", "cdn", "git", "jenkins", "shop", "app", "auth"}
	for i := 0; len(t.Live) < n; i++ {
		name := fmt.Sprintf("%s%d.%s", words[i%len(words)], i/len(words), labDomain)
		if i%5 == 4 {
			name = fmt.Sprintf("%s-%d.corp.%s", words[i%len(words)], i, labDomain)
		}
		// Three in four hosts run a web service on 127.0.0.1; the rest point
		// to 127.0.0.9, where nothing listens.
		if r.IntN(4) > 0 {
			t.Live[name] = "127.0.0.1"
			t.Sites[name] = site{Status: []int{200, 200, 200, 403, 404, 500}[r.IntN(6)], Title: titles[r.IntN(len(titles))]}
		} else {
			t.Live[name] = "127.0.0.9"
		}
	}
	for i := range n / 4 {
		t.Dead = append(t.Dead, fmt.Sprintf("gone%d.%s", i, labDomain))
	}
	for i := range n / 10 {
		t.Wildcard = append(t.Wildcard, fmt.Sprintf("x%d.wild.%s", i, labDomain))
	}
	return t
}

// labDNS answers for the lab zone.
type labDNS struct{ t *truth }

func (d labDNS) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Authoritative = true
	if len(q.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(m)
		return
	}
	qs := q.Question[0]
	name := strings.ToLower(strings.TrimSuffix(qs.Name, "."))
	a := func(ip string) {
		if qs.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: qs.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(ip)})
		}
	}
	soa := &dns.SOA{Hdr: dns.RR_Header{Name: labDomain + ".", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns: "ns1." + labDomain + ".", Mbox: "admin." + labDomain + ".", Serial: 1, Refresh: 60, Retry: 60, Expire: 60, Minttl: 60}
	switch {
	case name == labDomain:
		a("127.0.0.9")
		if qs.Qtype == dns.TypeSOA {
			m.Answer = append(m.Answer, soa)
		}
	case d.t.Live[name] != "":
		a(d.t.Live[name])
	case name == d.t.Dangling:
		// What a recursive resolver returns for an alias whose target is gone.
		m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: qs.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: "missing-app.unclaimed.invalid."})
		m.Rcode = dns.RcodeNameError
	case strings.HasSuffix(name, ".wild."+labDomain):
		a("127.0.0.7")
	case strings.HasSuffix(name, "."+labDomain) && hasChildren(d.t, name):
		// an empty non-terminal: exists, no records
	default:
		m.Rcode = dns.RcodeNameError
	}
	if len(m.Answer) == 0 {
		m.Ns = append(m.Ns, soa)
	}
	_ = w.WriteMsg(m)
}

func hasChildren(t *truth, name string) bool {
	for n := range t.Live {
		if strings.HasSuffix(n, "."+name) {
			return true
		}
	}
	return name == "wild."+labDomain
}

func startDNS(t *truth) (addr string, stop func(), err error) {
	// A port that is free for UDP can be taken or, on Windows, reserved for TCP.
	var pc net.PacketConn
	var ln net.Listener
	for range 50 {
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			return "", nil, err
		}
		if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
			break
		}
		pc.Close()
	}
	if err != nil {
		return "", nil, err
	}
	u := &dns.Server{PacketConn: pc, Handler: labDNS{t}}
	tc := &dns.Server{Listener: ln, Handler: labDNS{t}}
	go func() { _ = u.ActivateAndServe() }()
	go func() { _ = tc.ActivateAndServe() }()
	return pc.LocalAddr().String(), func() { _ = u.Shutdown(); _ = tc.Shutdown() }, nil
}

func startHTTP(t *truth) (port int, stop func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		if host == "" {
			host = r.Host
		}
		s, ok := t.Sites[strings.ToLower(host)]
		if !ok {
			http.Error(w, "unknown site", http.StatusMisdirectedRequest)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(s.Status)
		fmt.Fprintf(w, "<!doctype html><html><head><title>%s</title></head><body>%s</body></html>", html.EscapeString(s.Title), strings.Repeat("x", 200))
	})}
	go func() { _ = srv.Serve(ln) }()
	return ln.Addr().(*net.TCPAddr).Port, func() { _ = srv.Close() }, nil
}

// LabResult is the outcome of the lab.
type LabResult struct {
	When     time.Time  `json:"when"`
	Hosts    int        `json:"live_hosts"`
	Sites    int        `json:"web_services"`
	Names    int        `json:"candidates"`
	DNS      []DNSScore `json:"dns"`
	HTTP     []WebScore `json:"http"`
	Versions []string   `json:"versions"`
}

// DNSScore says how well a tool told real names from the rest.
type DNSScore struct {
	Run
	Reported        int  `json:"reported"`
	TruePositives   int  `json:"true_positives"`
	FalsePositives  int  `json:"false_positives"` // dead or wildcard names reported as real
	Missed          int  `json:"missed"`
	WildcardFP      int  `json:"wildcard_false_positives"`
	DanglingFlagged bool `json:"dangling_flagged"`
}

// WebScore says how well a tool described the web services.
type WebScore struct {
	Run
	Found       int `json:"found"`        // services reported that exist
	Missed      int `json:"missed"`       // services that exist and were not reported
	Phantom     int `json:"phantom"`      // services reported that do not exist
	StatusRight int `json:"status_right"` // of those found
	TitleRight  int `json:"title_right"`  // of those found
}

func lab(args []string) error {
	fs := flag.NewFlagSet("lab", flag.ExitOnError)
	n := fs.Int("hosts", 300, "live hosts in the lab zone")
	out := fs.String("out", "bench-results", "directory for results")
	subzada := fs.String("subzada", "subzada", "path of subzada")
	httpx := fs.String("httpx", "httpx", "path of httpx")
	limit := fs.Duration("timeout", 10*time.Minute, "time limit for each tool")
	seed := fs.Uint64("seed", 1, "seed for the lab zone")
	_ = fs.Parse(args)

	t := buildTruth(*n, *seed)
	dnsAddr, stopDNS, err := startDNS(t)
	if err != nil {
		return err
	}
	defer stopDNS()
	port, stopHTTP, err := startHTTP(t)
	if err != nil {
		return err
	}
	defer stopHTTP()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	work, err := os.MkdirTemp("", "subzada-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	list := filepath.Join(work, "names.txt")
	if err := os.WriteFile(list, []byte(strings.Join(t.candidates(), "\n")+"\n"), 0o644); err != nil {
		return err
	}
	// Subzada needs a source; this one is empty, so only the given names count.
	self, _ := os.Executable()
	plugins := filepath.Join(work, "home", "plugins")
	_ = os.MkdirAll(plugins, 0o755)
	_ = os.WriteFile(filepath.Join(plugins, "none.yaml"), []byte(fmt.Sprintf("name: lab-none\ncommand: [%q, noop]\ntimeout: 10s\n", self)), 0o644)
	env := []string{"SUBZADA_HOME=" + filepath.Join(work, "home")}

	res := LabResult{When: time.Now().UTC(), Hosts: len(t.Live), Sites: len(t.Sites), Names: len(t.candidates())}
	res.Versions = versions(map[string][]string{"subzada": {*subzada, "version"}, "httpx": {*httpx, "-version"}})
	ctx := context.Background()
	fmt.Fprintf(os.Stderr, "lab: %d live hosts, %d web services, %d names to check, DNS %s, web port %d\n", res.Hosts, res.Sites, res.Names, dnsAddr, port)

	// DNS: which names are real?
	dnsRun := execute(ctx, "subzada", "lab", *limit, env, *subzada, "--known", list, "-s", "lab-none", "-r", dnsAddr,
		"--no-resolver-check", "--no-history", "--json", "-d", labDomain, "--dns-rate", "0")
	res.DNS = append(res.DNS, scoreDNS(dnsRun, t))

	// HTTP: what runs on them?
	ports := strconv.Itoa(port)
	webRun := execute(ctx, "subzada", "lab", *limit, env, *subzada, "--known", list, "-s", "lab-none", "-r", dnsAddr,
		"--no-resolver-check", "--no-history", "--json", "-d", labDomain, "--probe", "--probe-private", "--ports", ports,
		"--no-favicon", "--dns-rate", "0", "--probe-rate", "0")
	res.HTTP = append(res.HTTP, scoreWeb(webRun, t, subzadaServices))
	httpxRun := execute(ctx, "httpx", "lab", *limit, nil, *httpx, "-l", list, "-r", dnsAddr, "-p", "http:"+ports,
		"-json", "-title", "-sc", "-silent", "-nc", "-rl", "100000", "-t", "50")
	res.HTTP = append(res.HTTP, scoreWeb(httpxRun, t, httpxServices))

	return write(*out, "lab", res, labMarkdown(res))
}

func versions(cmds map[string][]string) []string {
	var out []string
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range cmds {
			if !yield(k) {
				return
			}
		}
	}) {
		r := execute(context.Background(), name, "", 20*time.Second, nil, cmds[name]...)
		v := firstVersionLine(string(r.Stdout) + "\n" + r.Stderr)
		if r.Skipped != "" {
			v = r.Skipped
		}
		out = append(out, name+": "+tail(v, 120))
	}
	return out
}

var ansi = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// firstVersionLine returns the first line that mentions a version, or the
// first line, without colour codes.
func firstVersionLine(s string) string {
	lines := strings.Split(ansi.ReplaceAllString(s, ""), "\n")
	for _, l := range lines {
		if strings.Contains(strings.ToLower(l), "version") || strings.HasPrefix(strings.TrimSpace(l), "v") {
			return strings.TrimSpace(l)
		}
	}
	return strings.TrimSpace(lines[0])
}

type subzadaJSON struct {
	Scans []struct {
		Hosts []struct {
			Host   string   `json:"host"`
			Status string   `json:"status"`
			CNAME  []string `json:"cname"`
			HTTP   []struct {
				URL        string `json:"url"`
				StatusCode int    `json:"status_code"`
				Title      string `json:"title"`
			} `json:"http"`
		} `json:"hosts"`
	} `json:"scans"`
}

func scoreDNS(r Run, t *truth) DNSScore {
	s := DNSScore{Run: r}
	var doc subzadaJSON
	if json.Unmarshal(r.Stdout, &doc) != nil || len(doc.Scans) == 0 {
		return s
	}
	reported := map[string]bool{}
	for _, h := range doc.Scans[0].Hosts {
		if h.Host == labDomain {
			continue
		}
		if h.Host == t.Dangling {
			s.DanglingFlagged = h.Status == "dangling"
			continue
		}
		if h.Status != "live" && h.Status != "noaddress" {
			continue
		}
		reported[h.Host] = true
	}
	s.Reported = len(reported)
	for n := range reported {
		switch {
		case t.Live[n] != "":
			s.TruePositives++
		case strings.HasSuffix(n, ".wild."+labDomain):
			s.FalsePositives++
			s.WildcardFP++
		default:
			s.FalsePositives++
		}
	}
	s.Missed = len(t.Live) - s.TruePositives
	return s
}

// service is one web service as a tool reported it.
type service struct {
	host   string
	status int
	title  string
}

func subzadaServices(out []byte) []service {
	var doc subzadaJSON
	if json.Unmarshal(out, &doc) != nil || len(doc.Scans) == 0 {
		return nil
	}
	var l []service
	for _, h := range doc.Scans[0].Hosts {
		for _, p := range h.HTTP {
			if strings.HasPrefix(p.URL, "http://") { // the lab serves plain HTTP
				l = append(l, service{h.Host, p.StatusCode, p.Title})
			}
		}
	}
	return l
}

func httpxServices(out []byte) []service {
	var l []service
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var m struct {
			Input      string `json:"input"`
			Host       string `json:"host"`
			StatusCode int    `json:"status_code"`
			Title      string `json:"title"`
		}
		if json.Unmarshal(sc.Bytes(), &m) == nil && m.Input != "" {
			l = append(l, service{strings.ToLower(m.Input), m.StatusCode, m.Title})
		}
	}
	return l
}

func scoreWeb(r Run, t *truth, parse func([]byte) []service) WebScore {
	s := WebScore{Run: r}
	if r.Skipped != "" {
		return s
	}
	seen := map[string]bool{}
	for _, svc := range parse(r.Stdout) {
		if seen[svc.host] {
			continue
		}
		seen[svc.host] = true
		want, ok := t.Sites[svc.host]
		if !ok {
			s.Phantom++
			continue
		}
		s.Found++
		if svc.status == want.Status {
			s.StatusRight++
		}
		if strings.TrimSpace(svc.title) == want.Title {
			s.TitleRight++
		}
	}
	s.Missed = len(t.Sites) - s.Found
	return s
}

func labMarkdown(r LabResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Lab benchmark, %s\n\n", r.When.Format(time.DateTime))
	fmt.Fprintf(&b, "Zone with %d live hosts (%d with a web service), %d names to check in all: the live ones, names that do not exist, names that only a wildcard answers, and one alias to a missing host.\n\n", r.Hosts, r.Sites, r.Names)
	for _, v := range r.Versions {
		fmt.Fprintf(&b, "- %s\n", v)
	}
	b.WriteString("\n## Telling real names from the rest\n\n| Tool | Status | Reported | Right | Wrong | Wildcard wrong | Missed | Dangling alias found | Seconds | CPU s | Max RSS MB |\n|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, d := range r.DNS {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %v | %.2f | %.2f | %s |\n", d.Tool, d.status(), d.Reported, d.TruePositives, d.FalsePositives, d.WildcardFP, d.Missed, d.DanglingFlagged, d.Seconds, d.CPU, d.memory())
	}
	b.WriteString("\n## Describing web services\n\n| Tool | Status | Found | Missed | Phantom | Status code right | Title right | Seconds | CPU s | Max RSS MB |\n|---|---|---|---|---|---|---|---|---|---|\n")
	for _, w := range r.HTTP {
		fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %d | %d | %.2f | %.2f | %s |\n", w.Tool, w.status(), w.Found, w.Missed, w.Phantom, w.StatusRight, w.TitleRight, w.Seconds, w.CPU, w.memory())
	}
	b.WriteString("\nThe Subzada web run includes its DNS checks; httpx resolves names itself.\n")
	return b.String()
}

func write(dir, name string, v any, md string) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), b, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".md"), []byte(md), 0o644); err != nil {
		return err
	}
	fmt.Print(md)
	return nil
}
