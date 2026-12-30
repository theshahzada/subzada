package engine

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/probe"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/store"
	"github.com/theshahzada/subzada/internal/testdns"
)

const zoneText = `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
example.com. A 127.0.0.1
example.com. NS ns1.example.com.
example.com. MX 10 mx7.example.com.
ns1.example.com. A 127.0.0.1
mx7.example.com. A 127.0.0.1
www.example.com. A 127.0.0.1
api-dev.example.com. A 127.0.0.1
api-staging.example.com. A 127.0.0.1
vpn.example.com. A 127.0.0.1
secret-xfr.example.com. A 192.0.2.30
shop.example.com. CNAME gone.example.net.
excluded.example.com. A 192.0.2.31
cert-only.example.com. A 127.0.0.1
a.corp.example.com. A 192.0.2.41
b.corp.example.com. A 192.0.2.42
c.corp.example.com. A 192.0.2.43
d.corp.example.com. A 192.0.2.44
e.corp.example.com. A 192.0.2.45
only-in-zone.corp.example.com. A 192.0.2.46
mail.corp.example.com. A 192.0.2.47
*.wild.example.com. A 198.51.100.1
`

type recorder struct {
	mu       sync.Mutex
	hosts    []string
	warnings []string
	phases   []string
}

func (r *recorder) SourceStarted(string)          {}
func (r *recorder) SourceDone(model.SourceReport) {}
func (r *recorder) Tick(string, int)              {}
func (r *recorder) Host(_ string, h model.Host) {
	r.mu.Lock()
	r.hosts = append(r.hosts, h.Name)
	r.mu.Unlock()
}
func (r *recorder) Warn(_, m string) { r.mu.Lock(); r.warnings = append(r.warnings, m); r.mu.Unlock() }
func (r *recorder) Phase(_, name string, _ int) {
	r.mu.Lock()
	r.phases = append(r.phases, name)
	r.mu.Unlock()
}

func src(name string, cat source.Category, list ...string) source.Source {
	return source.New(source.Info{Name: name, Category: cat, Rate: 10000}, func(_ context.Context, q *source.Query) error {
		for _, n := range list {
			q.Emit(n)
		}
		return nil
	})
}

type setup struct {
	*Engine
	rec *recorder
	dns []*testdns.Server
}

func newEngine(t *testing.T, change func(*config.Options), sources ...source.Source) *setup {
	t.Helper()
	return newEngineZone(t, "", change, sources...)
}

// newEngineZone adds extra to the usual zone.
func newEngineZone(t *testing.T, extra string, change func(*config.Options), sources ...source.Source) *setup {
	t.Helper()
	o := config.Default()
	o.DNSRate, o.DNSWorkers, o.DNSTimeout = 0, 20, 300*time.Millisecond
	if change != nil {
		change(&o)
	}
	r, err := source.NewRunner(source.RunnerConfig{Sources: sources, Only: o.Sources, All: true})
	if err != nil {
		t.Fatal(err)
	}
	s := &setup{rec: &recorder{}, dns: []*testdns.Server{testdns.Start(t, zoneText+extra), testdns.Start(t, zoneText+extra)}}
	s.Engine = &Engine{Version: "test", Options: o, Runner: r, Observer: s.rec, AXFRPort: s.dns[0].Port,
		CT: map[string]bool{"ct": true}, Words: []string{"www", "vpn", "nothing", "mail"}}
	if o.Resolve {
		if s.Pool, err = resolve.NewPool(resolve.Config{Servers: []string{s.dns[0].Addr, s.dns[1].Addr}, Timeout: o.DNSTimeout, Retries: 1}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Pool.Close)
	}
	return s
}

func (s *setup) scan(t *testing.T) *model.Result {
	t.Helper()
	r, err := s.Scan(t.Context(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(r *model.Result, name string) *model.Host {
	for _, h := range r.Hosts {
		if h.Name == name {
			return h
		}
	}
	return nil
}

func hostNames(r *model.Result) []string {
	var l []string
	for _, h := range r.Hosts {
		l = append(l, h.Name)
	}
	slices.Sort(l)
	return l
}

func TestStandardScan(t *testing.T) {
	e := newEngine(t, nil,
		src("ct", source.CT, "*.example.com", "WWW.example.com", "certified.wild.example.com"),
		src("one", source.PDNS, "www.example.com", "dead.example.com", "shop.example.com", "junk.wild.example.com", "agreed.wild.example.com", "evil-example.com", "excluded.example.com"),
		src("two", source.PDNS, "agreed.wild.example.com"), src("three", source.Archive, "agreed.wild.example.com"))
	e.Exclude = []string{"excluded.example.com"}
	r := e.scan(t)
	want := []string{"agreed.wild.example.com", "certified.wild.example.com", "example.com", "mx7.example.com", "ns1.example.com", "shop.example.com", "www.example.com"}
	if got := hostNames(r); !slices.Equal(got, want) {
		t.Errorf("hosts\n got %v\nwant %v", got, want)
	}
	if h := find(r, "shop.example.com"); h == nil || h.Status != model.Dangling || h.Priority != "high" {
		t.Errorf("shop: %+v", h)
	}
	if h := find(r, "www.example.com"); h == nil || !slices.Equal(h.Sources, []string{"ct", "one"}) || h.New {
		t.Errorf("www: %+v", h)
	}
	if h := find(r, "mx7.example.com"); h == nil || !slices.Equal(h.Sources, []string{"dns-records"}) {
		t.Errorf("mx7: %+v", h)
	}
	if h := find(r, "certified.wild.example.com"); h == nil || !h.WildcardMatch {
		t.Errorf("certified: %+v", h)
	}
	if s := r.Stats; s.Live != 6 || s.Dangling != 1 || s.Dead != 1 || s.Wildcard != 1 || s.Reported != 7 || s.DNSQueries == 0 {
		t.Errorf("stats %+v", s)
	}
	if !slices.Equal(r.WildcardZones, []string{"wild.example.com"}) || r.Partial || !slices.Equal(r.Modes, []string{"passive", "resolve"}) {
		t.Errorf("%v %v %v", r.WildcardZones, r.Partial, r.Modes)
	}
	for _, s := range r.Sources {
		if s.Name == "one" && (s.Names != 5 || s.Unique != 3 || s.Live != 3) {
			t.Errorf("attribution %+v", s)
		}
	}
	slices.Sort(e.rec.hosts)
	if !slices.Equal(e.rec.hosts, want) {
		t.Errorf("announced %v", e.rec.hosts)
	}
	for _, d := range e.dns {
		if d.Queries.Load() == 0 {
			t.Error("one of the resolvers was not used")
		}
	}
}

func TestWildcardModes(t *testing.T) {
	sources := []source.Source{src("ct", source.CT, "certified.wild.example.com"), src("one", source.PDNS, "junk.wild.example.com")}
	for mode, want := range map[string][2]bool{"smart": {true, false}, "strict": {false, false}, "off": {true, true}} {
		r := newEngine(t, func(o *config.Options) { o.WildcardMode = mode }, sources...).scan(t)
		if got := [2]bool{find(r, "certified.wild.example.com") != nil, find(r, "junk.wild.example.com") != nil}; got != want {
			t.Errorf("%s: certified and junk reported %v, want %v", mode, got, want)
		}
	}
}

func TestPassiveModeSendsNoDNS(t *testing.T) {
	e := newEngine(t, func(o *config.Options) { o.Resolve = false }, src("one", source.PDNS, "www.example.com", "dead.example.com"))
	r := e.scan(t)
	if got := hostNames(r); !slices.Equal(got, []string{"dead.example.com", "example.com", "www.example.com"}) {
		t.Errorf("%v", got)
	}
	if h := find(r, "www.example.com"); h.Status != model.Unchecked {
		t.Errorf("status %s", h.Status)
	}
	if n := e.dns[0].Queries.Load() + e.dns[1].Queries.Load(); n != 0 {
		t.Errorf("%d DNS queries in passive mode", n)
	}
}

func TestActiveScan(t *testing.T) {
	e := newEngine(t, func(o *config.Options) { o.Brute, o.Permute, o.ZoneChecks, o.Records = true, true, true, true }, src("one", source.PDNS, "api-dev.example.com"))
	e.dns[0].Transfer.Store(true)
	r := e.scan(t)
	for name, by := range map[string]string{"vpn.example.com": "bruteforce", "api-staging.example.com": "permutation", "secret-xfr.example.com": "zone-transfer"} {
		h := find(r, name)
		// The transfer knows every name, so it comes first in the pipeline.
		if h == nil || !slices.Contains(h.Sources, by) && !slices.Contains(h.Sources, "zone-transfer") {
			t.Errorf("%s: %+v", name, h)
		}
	}
	if find(r, "nothing.example.com") != nil {
		t.Error("a guess that does not exist was reported")
	}
	if !slices.ContainsFunc(r.Warnings, func(w string) bool { return strings.Contains(w, "zone transfers") }) {
		t.Errorf("warnings %v", r.Warnings)
	}

	e = newEngine(t, func(o *config.Options) { o.Brute, o.Permute = true, true }, src("one", source.PDNS, "api-dev.example.com"))
	r = e.scan(t)
	for name, by := range map[string]string{"vpn.example.com": "bruteforce", "api-staging.example.com": "permutation"} {
		if h := find(r, name); h == nil || !slices.Equal(h.Sources, []string{by}) || !slices.Contains(h.Reasons, "absent from public datasets") {
			t.Errorf("%s: %+v", name, h)
		}
	}
	for n := range r.Hosts {
		if strings.Contains(r.Hosts[n].Name, ".wild.") {
			t.Errorf("a wildcard answer was taken for a find: %s", r.Hosts[n].Name)
		}
	}
}

func TestRecursion(t *testing.T) {
	deep := source.New(source.Info{Name: "deep", Category: source.PDNS, Subzones: true, Rate: 10000}, func(_ context.Context, q *source.Query) error {
		if q.Domain == "corp.example.com" {
			q.Emit("only-in-zone.corp.example.com")
			return nil
		}
		for _, l := range []string{"a", "b", "c", "d", "e"} {
			q.Emit(l + ".corp.example.com")
		}
		return nil
	})
	r := newEngine(t, func(o *config.Options) { o.Recursive, o.Brute = true, true }, deep).scan(t)
	for _, n := range []string{"only-in-zone.corp.example.com", "mail.corp.example.com"} {
		if find(r, n) == nil {
			t.Errorf("%s was not found", n)
		}
	}
	if r = newEngine(t, nil, deep).scan(t); find(r, "only-in-zone.corp.example.com") != nil {
		t.Error("recursion ran although it is off")
	}
}

func TestProbingFindsMoreHosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "www.") {
			w.Header().Set("Content-Security-Policy", "connect-src https://cert-only.example.com https://elsewhere.test")
		}
		fmt.Fprintf(w, "<title>%s</title>", strings.Split(r.Host, ":")[0])
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	e := newEngine(t, func(o *config.Options) { o.Probe = true }, src("one", source.PDNS, "www.example.com", "a.corp.example.com"))
	// The addresses in 192.0.2.0/24 are reserved and never answer.
	e.Prober = probe.New(probe.Config{Private: true, Ports: []int{port}, Timeout: 700 * time.Millisecond})
	r := e.scan(t)
	h := find(r, "cert-only.example.com")
	if h == nil || !slices.Equal(h.Sources, []string{"http-response"}) || len(h.HTTP) != 1 || h.HTTP[0].Title != "cert-only.example.com" {
		t.Errorf("%+v", h)
	}
	if h := find(r, "a.corp.example.com"); h == nil || len(h.HTTP) != 0 {
		t.Errorf("%+v", h)
	}
	if r.Stats.HTTPLive != 5 { // the root, www, ns1, mx7 and cert-only
		t.Errorf("%d web services", r.Stats.HTTPLive)
	}
}

func TestHistory(t *testing.T) {
	dir := t.TempDir()
	run := func(zoneChange func(*setup), sources ...source.Source) *model.Result {
		e := newEngine(t, nil, sources...)
		e.Store = store.Open(dir, 10)
		if zoneChange != nil {
			zoneChange(e)
		}
		r := e.scan(t)
		time.Sleep(1100 * time.Millisecond) // scan ids have a resolution of one second
		return r
	}
	first := run(nil, src("one", source.PDNS, "www.example.com", "a.corp.example.com", "b.corp.example.com"))
	if first.Baseline != nil || len(first.Changes) != 0 || find(first, "www.example.com").New {
		t.Errorf("the first scan has nothing to compare with: %+v", first.Changes)
	}
	// The source forgets everything, one host is gone, one gets no answer, and
	// one is new.
	answer := func(rcode int, name string) func(w dns.ResponseWriter, r *dns.Msg) bool {
		return func(w dns.ResponseWriter, r *dns.Msg) bool {
			switch r.Question[0].Name {
			case "a.corp.example.com.":
				_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeNameError))
			case name:
				_ = w.WriteMsg(new(dns.Msg).SetRcode(r, rcode))
			default:
				return false
			}
			return true
		}
	}
	second := run(func(s *setup) {
		for _, d := range s.dns {
			d.SetHook(answer(dns.RcodeServerFailure, "b.corp.example.com."))
		}
	}, src("one", source.PDNS, "vpn.example.com"))
	var got []string
	for _, c := range second.Changes {
		got = append(got, c.Kind+" "+c.Host)
	}
	if !slices.Equal(got, []string{"new vpn.example.com", "removed a.corp.example.com"}) {
		t.Errorf("changes %v", got)
	}
	if h := find(second, "www.example.com"); h == nil || h.New || !h.FirstSeen.Equal(first.Started) || !slices.Equal(h.Sources, []string{"history"}) {
		t.Errorf("www: %+v", h)
	}
	if len(second.Unconfirmed) != 1 || second.Unconfirmed[0].Name != "b.corp.example.com" {
		t.Errorf("unconfirmed %+v", second.Unconfirmed)
	}
	// When the unanswered host answers again, it is not news.
	third := run(func(s *setup) {
		for _, d := range s.dns {
			d.SetHook(answer(0, ""))
		}
	}, src("one", source.PDNS))
	if len(third.Changes) != 0 || find(third, "b.corp.example.com") == nil {
		t.Errorf("changes %+v", third.Changes)
	}
}

func TestInterruptedScanKeepsResults(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	hangs := source.New(source.Info{Name: "hangs", Category: source.CT, Rate: 10000}, func(ctx context.Context, q *source.Query) error {
		q.Emit("www.example.com")
		time.AfterFunc(300*time.Millisecond, cancel)
		<-ctx.Done()
		return errors.New("stopped")
	})
	e := newEngine(t, func(o *config.Options) { o.Brute, o.Probe = true, false }, hangs)
	begin := time.Now()
	r, err := e.Scan(ctx, "example.com")
	if err != nil || !r.Partial || find(r, "www.example.com") == nil {
		t.Errorf("%+v, %v", r, err)
	}
	if d := time.Since(begin); d > 3*time.Second {
		t.Errorf("stopping took %v", d)
	}
}

func TestGuessers(t *testing.T) {
	s := newEngine(t, func(o *config.Options) { o.Permute, o.Permutations = true, 1 },
		src("web", source.PDNS, "www.example.com", "api-dev.example.com"))
	var gotKnown []string
	calls := 0
	s.Guessers = []Guesser{
		{Name: "learned-patterns", Limit: 3, Generate: func(_ context.Context, known []string, root string, limit int, skip func(string) bool) ([]string, error) {
			calls++
			gotKnown = known
			if root != "example.com" || limit != 3 || !skip("www.example.com") {
				t.Errorf("root %s limit %d", root, limit)
			}
			// More than the limit, one that exists, one that does not, one outside the scope.
			return []string{"api-staging.example.com", "api-nothing.example.com", "vpn.example.org", "secret-xfr.example.com"}, nil
		}},
		{Name: "ai-model", Limit: 5, Generate: func(context.Context, []string, string, int, func(string) bool) ([]string, error) {
			return []string{"vpn.example.com"}, errors.New("model offline")
		}},
	}
	r := s.scan(t)
	if calls != 1 || !slices.Contains(gotKnown, "api-dev.example.com") {
		t.Fatalf("calls %d known %v", calls, gotKnown)
	}
	srcs := map[string][]string{}
	for _, h := range r.Hosts {
		srcs[h.Name] = h.Sources
	}
	if got := srcs["api-staging.example.com"]; !slices.Contains(got, "learned-patterns") {
		t.Errorf("api-staging sources %v", got)
	}
	if _, ok := srcs["secret-xfr.example.com"]; ok {
		t.Error("a name beyond the guesser's limit was tried")
	}
	if _, ok := srcs["api-nothing.example.com"]; ok {
		t.Error("a name that does not exist was reported")
	}
	if got := srcs["vpn.example.com"]; !slices.Contains(got, "ai-model") {
		t.Errorf("names returned with an error must still be checked: %v", got)
	}
	if !slices.ContainsFunc(s.rec.warnings, func(w string) bool { return strings.Contains(w, "ai-model: model offline") }) {
		t.Errorf("warnings %v", s.rec.warnings)
	}
}

func TestGuessersNeedActiveMode(t *testing.T) {
	s := newEngine(t, nil, src("web", source.PDNS, "www.example.com"))
	s.Guessers = []Guesser{{Name: "x", Limit: 5, Generate: func(context.Context, []string, string, int, func(string) bool) ([]string, error) {
		t.Error("a guesser ran without --active")
		return nil, nil
	}}}
	s.scan(t)
}
