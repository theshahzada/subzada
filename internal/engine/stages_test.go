package engine

import (
	"context"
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

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/probe"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/testdns"
)

const routedZone = `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
www.example.com. A 8.8.8.8
api.example.com. AAAA 2001:4860:4860::8888
office.example.com. A 10.1.2.3
hidden.example.com. A 8.8.4.4
8.8.8.8.in-addr.arpa. PTR hidden.example.com.
8.8.8.8.in-addr.arpa. PTR dns.example.net.
8.8.8.8.origin.asn.cymru.com. TXT "15169 | 8.0.0.0/8 | US | arin | 1992-12-01"
8.8.8.8.origin.asn.cymru.com. TXT "15169 64500 | 8.8.8.0/24 | US | arin | 2023-12-28"
4.4.8.8.origin.asn.cymru.com. TXT "15169 | 8.8.4.0/24 | US | arin | 2023-12-28"
8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.origin6.asn.cymru.com. TXT "15169 | 2001:4860::/32 | US | arin | 2005-03-14"
AS15169.asn.cymru.com. TXT "15169 | US | arin | 2000-03-30 | GOOGLE, US"
`

// use replaces the zone that a test engine asks.
func (s *setup) use(t *testing.T, zone string) *testdns.Server {
	t.Helper()
	d := testdns.Start(t, zone)
	p, err := resolve.NewPool(resolve.Config{Servers: []string{d.Addr}, Timeout: 500 * time.Millisecond, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	s.Pool, s.Networks = p, resolve.NewNetworks(p)
	return d
}

func TestNetworks(t *testing.T) {
	e := newEngine(t, func(o *config.Options) { o.Network = true }, src("one", source.PDNS, "www.example.com", "api.example.com", "office.example.com"))
	e.use(t, routedZone)
	r := e.scan(t)
	want := model.Network{ASN: 15169, Name: "GOOGLE", Prefix: "8.8.8.0/24", Country: "US"}
	h := find(r, "www.example.com")
	if h == nil || len(h.Networks) != 1 || h.Networks[0] != want || h.Hosting != "Google" {
		t.Errorf("www: %+v", h)
	}
	if h := find(r, "api.example.com"); h == nil || len(h.Networks) != 1 || h.Networks[0].Prefix != "2001:4860::/32" {
		t.Errorf("api: %+v", h)
	}
	if h := find(r, "hidden.example.com"); h == nil || !slices.Equal(h.Sources, []string{"reverse-dns"}) || len(h.Networks) != 1 {
		t.Errorf("hidden: %+v", h)
	}
	if h := find(r, "office.example.com"); h == nil || h.Networks != nil {
		t.Errorf("office: %+v", h)
	}
}

func words(n int) []string {
	l := make([]string, n)
	for i := range l {
		l[i] = "w" + strconv.Itoa(i)
	}
	return l
}

func TestAutomaticMode(t *testing.T) {
	auto := func(o *config.Options) { o.Auto = true }
	e := newEngine(t, auto, src("one", source.PDNS, "www.example.com", "dead.example.com"))
	d := e.use(t, "example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60\nwww.example.com. A 192.0.2.1\n")
	e.Prober = probe.New(probe.Config{})
	e.Words = words(6000)
	r := e.scan(t)
	plan := strings.Join(r.Strategy, "\n")
	if !strings.Contains(plan, "stopped brute force") || !strings.Contains(plan, "virtual hosts") || strings.Contains(plan, "variations") {
		t.Errorf("strategy:\n%s", plan)
	}
	if n := d.Queries.Load(); n > 2400 {
		t.Errorf("%d queries for a wordlist that finds nothing", n)
	}
	if e.Options.Brute || e.Options.Probe {
		t.Error("the plan for one domain changed the options for all")
	}
	if !r.HasMode("auto") || !r.HasMode("brute") {
		t.Errorf("modes %v", r.Modes)
	}

	e = newEngine(t, auto, src("one", source.PDNS, "www.example.com", "db-1.example.com"))
	e.use(t, "example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60\nwww.example.com. A 192.0.2.1\ndb-1.example.com. A 192.0.2.2\ndb-2.example.com. A 192.0.2.2\nw7.example.com. A 192.0.2.3\nw5999.example.com. A 192.0.2.3\n")
	e.Prober = probe.New(probe.Config{})
	e.Words = words(6000)
	r = e.scan(t)
	for _, n := range []string{"db-2.example.com", "w7.example.com", "w5999.example.com"} {
		if find(r, n) == nil {
			t.Errorf("%s is missing: %v\n%v", n, hostNames(r), r.Strategy)
		}
	}

	e = newEngine(t, auto, src("one", source.PDNS, "www.example.com"))
	e.use(t, "example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60\n*.example.com. A 192.0.2.1\n")
	e.Prober = probe.New(probe.Config{})
	if r = e.scan(t); r.HasMode("brute") || !strings.Contains(strings.Join(r.Strategy, ""), "answers for every name") {
		t.Errorf("wildcard: %v, %v", r.Modes, r.Strategy)
	}
}

func TestVirtualHosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "dead.") {
			fmt.Fprint(w, "<title>Old intranet</title>")
			return
		}
		fmt.Fprint(w, "<title>Welcome</title>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	e := newEngine(t, func(o *config.Options) { o.Probe, o.VHosts = true, true }, src("one", source.PDNS, "www.example.com", "dead.example.com", "gone.example.com"))
	e.Prober = probe.New(probe.Config{Ports: []int{port}, Private: true, Timeout: time.Second})
	r := e.scan(t)
	if len(r.VHosts) != 1 || r.VHosts[0].Name != "dead.example.com" || r.VHosts[0].IP != "127.0.0.1" {
		t.Errorf("%+v", r.VHosts)
	}
	if !slices.ContainsFunc(r.Insights, func(x model.Insight) bool { return x.Kind == "hidden-site" }) {
		t.Errorf("insights: %+v", r.Insights)
	}
}

func TestScriptsAndStorage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app.js" {
			w.Header().Set("Content-Type", "text/javascript")
			fmt.Fprint(w, `fetch("https://vpn.example.com/");fetch("https://nothing.example.com");img="//acme-img.s3.amazonaws.com/x"`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<script src="/app.js"></script><a href="//api-dev.example.com">x</a>`)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	e := newEngine(t, func(o *config.Options) { o.Probe, o.Scripts = true, true }, src("one", source.PDNS, "www.example.com"))
	e.Prober = probe.New(probe.Config{Ports: []int{port}, Private: true, Scripts: true, Timeout: 2 * time.Second,
		InScope: func(h string) bool { return strings.HasSuffix(h, ".example.com") }})
	r := e.scan(t)
	for name, from := range map[string]string{"vpn.example.com": "javascript", "api-dev.example.com": "http-response"} {
		if h := find(r, name); h == nil || !slices.Contains(h.Sources, from) {
			t.Errorf("%s: %+v", name, h)
		}
	}
	if find(r, "nothing.example.com") != nil {
		t.Error("a name in a script was believed without DNS")
	}
	if len(r.Storage) != 1 || r.Storage[0].Name != "acme-img" || r.Storage[0].Access != "" || !slices.Contains(r.Storage[0].Hosts, "www.example.com") {
		t.Errorf("storage: %+v", r.Storage)
	}
}

func TestAutomaticModeRespectsWhatIsOff(t *testing.T) {
	e := newEngine(t, func(o *config.Options) {
		o.Auto = true
		o.Off = map[string]bool{"brute": true, "permute": true, "zone-checks": true, "probe": true, "recursive": true, "vhosts": true, "network": true, "scripts": true, "cloud": true}
	}, src("one", source.PDNS, "www.example.com", "db-1.example.com", "dead.example.com"))
	r := e.scan(t)
	if !slices.Equal(r.Modes, []string{"passive", "resolve", "auto"}) {
		t.Errorf("modes %v", r.Modes)
	}
}

func TestNamesSeenOnAddresses(t *testing.T) {
	zone := routedZone + "shared-only.example.com. A 8.8.4.4\n"
	e := newEngine(t, func(o *config.Options) { o.Network = true }, src("one", source.PDNS, "www.example.com", "office.example.com"))
	e.use(t, zone)
	var asked sync.Map
	e.IPNames = func(_ context.Context, ip string) ([]string, error) {
		asked.Store(ip, true)
		if ip == "8.8.8.8" {
			return []string{"shared-only.example.com", "unrelated.example.org"}, nil
		}
		return nil, nil
	}
	r := e.scan(t)
	if h := find(r, "shared-only.example.com"); h == nil || !slices.Contains(h.Sources, "internetdb") {
		t.Errorf("name from the address service: %+v", h)
	}
	if find(r, "unrelated.example.org") != nil {
		t.Error("a name outside the domain was kept")
	}
	if _, ok := asked.Load("10.1.2.3"); ok {
		t.Error("an internal address was sent to the service")
	}
}
