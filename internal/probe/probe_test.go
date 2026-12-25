package probe

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func portOf(t *testing.T, raw string) int {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := strconv.Atoi(u.Port())
	return p
}

var loopback = []string{"127.0.0.1"}

func TestHostDescribesAService(t *testing.T) {
	var agent, custom atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/icon.png" {
			fmt.Fprint(w, "\x89PNG fake icon")
			return
		}
		agent.Store(r.UserAgent())
		custom.Store(r.Header.Get("X-Program") + " " + r.Host)
		w.Header().Set("Server", "nginx/1.25.3")
		w.Header().Set("X-Powered-By", "PHP/8.2.1")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'self' https://cdn.example.com *.assets.example.com")
		http.SetCookie(w, &http.Cookie{Name: "wordpress_test", Value: "secret-session"})
		fmt.Fprint(w, `<html><head><svg><title>icon</title></svg><title> Hello
			&amp; welcome </title><meta name="generator" content="WordPress 6.4"><link rel="shortcut icon" href="/icon.png"></head></html>`)
	}))
	defer srv.Close()
	p := New(Config{Private: true, Ports: []int{portOf(t, srv.URL)}, Agent: "subzada/test", Headers: map[string]string{"X-Program": "bounty"}, Favicon: true})
	defer p.Close()
	got := p.Host(t.Context(), "www.example.com", loopback, []string{"d1.cloudfront.net"})
	if len(got) != 1 {
		t.Fatalf("%d services", len(got))
	}
	r := got[0]
	if r.StatusCode != 200 || r.Title != "Hello & welcome" || r.Server != "nginx/1.25.3" || r.IP != "127.0.0.1" || r.CDN != "CloudFront" {
		t.Errorf("%+v", r)
	}
	for _, tech := range []string{"nginx 1.25.3", "PHP 8.2.1", "WordPress"} {
		if !slices.ContainsFunc(r.Tech, func(s string) bool { return strings.HasPrefix(s, strings.Fields(tech)[0]) }) {
			t.Errorf("%s not detected in %v", tech, r.Tech)
		}
	}
	if r.TLS == nil || !r.TLS.Mismatch && !slices.Contains(r.TLS.SANs, "example.com") {
		t.Errorf("TLS %+v", r.TLS)
	}
	if want := faviconHash([]byte("\x89PNG fake icon")); r.FaviconHash == nil || *r.FaviconHash != want {
		t.Errorf("favicon hash %v, want %d", r.FaviconHash, want)
	}
	if _, stored := r.Headers["Set-Cookie"]; stored {
		t.Error("cookies must not be stored")
	}
	if agent.Load() != "subzada/test" || !strings.HasPrefix(custom.Load().(string), "bounty www.example.com:") {
		t.Errorf("sent %v, %v", agent.Load(), custom.Load())
	}
	names := Names(r)
	for _, n := range []string{"https://cdn.example.com", "*.assets.example.com"} {
		if !slices.Contains(names, n) {
			t.Errorf("%s is missing from %v", n, names)
		}
	}
}

func TestSchemeFallbackAndClosedPort(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "hi") }))
	defer plain.Close()
	closed := httptest.NewServer(nil)
	closed.Close()
	p := New(Config{Private: true, Ports: []int{portOf(t, closed.URL), portOf(t, plain.URL)}, Timeout: 3 * time.Second})
	got := p.Host(t.Context(), "a.example.com", loopback, nil)
	if len(got) != 1 || !strings.HasPrefix(got[0].URL, "http://a.example.com:") || got[0].TLS != nil {
		t.Errorf("%+v", got)
	}
}

func TestRedirects(t *testing.T) {
	var outside atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { outside.Store(true) }))
	defer evil.Close()
	var port int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, fmt.Sprintf("http://b.example.com:%d/two", port), http.StatusMovedPermanently)
		case "/two":
			http.Redirect(w, r, "/three", http.StatusFound)
		case "/three":
			http.Redirect(w, r, strings.Replace(evil.URL, "127.0.0.1", "evil.test", 1)+"/x", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		}
	}))
	defer srv.Close()
	port = portOf(t, srv.URL)
	cfg := Config{Private: true, Ports: []int{port}, Redirects: 5, InScope: func(h string) bool { return strings.HasSuffix(h, ".example.com") },
		Resolve: func(context.Context, string) []string { return loopback }}
	p := New(cfg)
	got := p.Host(t.Context(), "a.example.com", loopback, nil)
	if len(got) != 1 || len(got[0].Redirects) != 2 || !strings.Contains(got[0].Location, "evil.test") || got[0].StatusCode != 302 {
		t.Fatalf("%+v", got)
	}
	if outside.Load() {
		t.Error("a redirect out of scope was followed")
	}
	if n := Names(got[0]); !slices.Contains(n, "b.example.com") || !slices.Contains(n, "evil.test") {
		t.Errorf("names %v", n)
	}
	cfg.Redirects = 0
	if got := New(cfg).Host(t.Context(), "a.example.com", loopback, nil); got[0].StatusCode != 301 || len(got[0].Redirects) != 0 {
		t.Errorf("redirects are off, but got %+v", got[0])
	}
	r, err := New(Config{Private: true, Redirects: 3}).probe(context.WithValue(t.Context(), pinKey{}, pin{"a.example.com", loopback}), fmt.Sprintf("http://a.example.com:%d/loop", port), nil)
	if err != nil || len(r.Redirects) != 3 {
		t.Errorf("a loop gave %+v, %v", r, err)
	}
}

func TestBodyLimitTimeoutAndRate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "slow.") {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		for range 200 {
			fmt.Fprint(w, strings.Repeat("x", 10_000))
		}
	}))
	defer srv.Close()
	p := New(Config{Private: true, Ports: []int{portOf(t, srv.URL)}, BodyLimit: 1000, Timeout: 300 * time.Millisecond, RPS: 20})
	begin := time.Now()
	if got := p.Host(t.Context(), "slow.example.com", loopback, nil); len(got) != 0 {
		t.Errorf("a silent host gave %+v", got)
	}
	if d := time.Since(begin); d > 3*time.Second {
		t.Errorf("the timeout took %v", d)
	}
	got := p.Host(t.Context(), "big.example.com", loopback, nil)
	if len(got) != 1 || got[0].ContentLength != 1000 {
		t.Errorf("%+v", got)
	}
}

func TestFilteredPortsCostOneConnectionAttempt(t *testing.T) {
	p := New(Config{Private: true, Ports: []int{443, 80, 8443}, Timeout: 500 * time.Millisecond, Retries: 3})
	begin := time.Now()
	// 192.0.2.0/24 is reserved for documentation, so nothing answers there.
	if got := p.Host(t.Context(), "a.example.com", []string{"192.0.2.1"}, nil); len(got) != 0 {
		t.Errorf("%+v", got)
	}
	if d := time.Since(begin); d > 1200*time.Millisecond {
		t.Errorf("three filtered ports took %v", d)
	}
}

func TestPrivateAddressesAreNotContacted(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	p := New(Config{Ports: []int{portOf(t, srv.URL)}})
	if got := p.Host(t.Context(), "a.example.com", loopback, nil); len(got) != 0 || hits.Load() != 0 {
		t.Errorf("%+v after %d requests", got, hits.Load())
	}
	for in, want := range map[string]bool{"8.8.8.8": true, "2606:4700::1111": true, "10.1.2.3": false, "172.16.0.1": false, "192.168.1.1": false,
		"127.0.0.1": false, "169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "::1": false, "fd00::1": false, "fe80::1": false, "::ffff:10.0.0.1": false} {
		if got := Public(netip.MustParseAddr(in)); got != want {
			t.Errorf("Public(%s) = %v", in, got)
		}
	}
}

func TestTitleEncodings(t *testing.T) {
	for _, c := range []struct{ body, contentType, want string }{
		{"<title>caf\xe9</title>", "text/html; charset=iso-8859-1", "café"},
		{"<title>plain", "text/html", "plain"},
		{"<title></title>", "text/html", ""},
		{`{"title":"<title>no</title>"}`, "application/json", ""},
		{"<TITLE>" + strings.Repeat("é", 300) + "</TITLE>", "text/html; charset=utf-8", strings.Repeat("é", 200) + "..."},
	} {
		if got := parseHTML([]byte(c.body), c.contentType).title; got != c.want {
			t.Errorf("%.30q: got %q, want %q", c.body, got, c.want)
		}
	}
}

func TestMurmur3(t *testing.T) {
	// Reference values of MurmurHash3_x86_32 with seed 0.
	for in, want := range map[string]uint32{"": 0, "hello": 0x248bfa47, "hello, world": 0x149bbb7f, "The quick brown fox jumps over the lazy dog": 0x2e4ff723} {
		if got := murmur3([]byte(in)); got != want {
			t.Errorf("murmur3(%q) = %#x, want %#x", in, got, want)
		}
	}
}

func TestScreenshot(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	dir := t.TempDir()
	b, err := FindBrowser("", dir, "subzada/test", true, nil, nil)
	if err != nil {
		t.Skip(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<h1>It works</h1>")
	}))
	defer srv.Close()
	path, err := b.Capture(t.Context(), srv.URL, 40*time.Second)
	if err != nil {
		t.Skipf("the installed browser cannot run here: %v", err)
	}
	if !strings.HasPrefix(path, dir) || !strings.HasSuffix(path, ".png") {
		t.Errorf("stored at %s", path)
	}
}

func TestFingerprintOfRealHeaders(t *testing.T) {
	for _, c := range []struct {
		header http.Header
		want   []string
	}{
		{http.Header{"Server": {"Microsoft-IIS/8.5"}, "X-Powered-By": {"ASP.NET"}, "X-Aspnet-Version": {"2.0.50727"}}, []string{"ASP.NET 2.0.50727", "Microsoft IIS 8.5", "Windows Server"}},
		{http.Header{"Server": {"Microsoft-IIS/8.5"}, "X-Powered-By": {"ASP.NET"}}, []string{"ASP.NET", "Microsoft IIS 8.5", "Windows Server"}},
		{http.Header{"Server": {"Apache/2.4.25 (Debian)"}, "X-Powered-By": {"PHP/7.1.26"}}, []string{"Apache 2.4.25", "Debian", "PHP 7.1.26"}},
		{http.Header{"Server": {"Apache-Coyote/1.1"}}, []string{"Apache Tomcat"}},
	} {
		if got := fingerprint(c.header, nil, nil, document{}); !slices.Equal(got, c.want) {
			t.Errorf("%v: %q, want %q", c.header, got, c.want)
		}
	}
}
