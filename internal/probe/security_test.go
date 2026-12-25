package probe

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestHiddenPrivateAddresses(t *testing.T) {
	for in, want := range map[string]bool{
		"64:ff9b::7f00:1": false, "64:ff9b::c0a8:101": false, "64:ff9b::808:808": true, // NAT64
		"2002:a00:1::1": false, "2002:808:808::1": true, // 6to4
		"::ffff:192.168.1.1": false, "::7f00:1": false, "fec0::1": false, "192.0.0.8": false, "198.18.0.1": false,
		"169.254.169.254": false, "fd00:ec2::254": false, "2606:4700::1111": true,
	} {
		if got := Public(netip.MustParseAddr(in)); got != want {
			t.Errorf("Public(%s) = %v", in, got)
		}
	}
}

// internal is a service on the computer of the user that nobody may reach.
func internal(t *testing.T) (string, *atomic.Int32) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, "internal")
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

func TestGuardStopsPrivateAddresses(t *testing.T) {
	target, hits := internal(t)
	g, err := startGuard(false, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close()
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: g.addr})}}
	defer c.CloseIdleConnections()
	port := target[strings.LastIndexByte(target, ':'):]
	// A second name for the loopback address stands for hostile DNS answers.
	for _, u := range []string{"http://127.0.0.1" + port, "http://localhost" + port, "http://[::ffff:127.0.0.1]" + port, "https://127.0.0.1" + port} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		c.Transport.(*http.Transport).Proxy = func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "http", Host: g.addr}, nil }
		if resp, err := c.Do(req); err == nil {
			if resp.StatusCode != http.StatusBadGateway {
				t.Errorf("%s: status %d", u, resp.StatusCode)
			}
			_ = resp.Body.Close()
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests reached the internal service", hits.Load())
	}
}

func TestBrowserCannotReachThisComputer(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	target, hits := internal(t)
	b, err := FindBrowser("", t.TempDir(), "subzada/test", false, nil, nil)
	if err != nil {
		t.Skip(err)
	}
	_, _ = b.Capture(t.Context(), target, 40*time.Second)
	if hits.Load() != 0 {
		t.Error("the browser reached an internal service")
	}
}

func TestBrowserGetsNoSecrets(t *testing.T) {
	got := browserEnv([]string{"PATH=/bin", "SUBZADA_WEBHOOK=x", "ANTHROPIC_API_KEY=x", "github_token=x", "HOME=/h"})
	if !slices.Equal(got, []string{"PATH=/bin", "HOME=/h"}) {
		t.Errorf("%v", got)
	}
	if _, err := FindBrowser("", t.TempDir(), "", false, &url.URL{Scheme: "http", Host: "p", User: url.UserPassword("a", "b")}, nil); err == nil {
		t.Error("a proxy password would end up on the command line")
	}
}

// Behind a proxy the prober does not connect itself, so it has to look first.
func TestProxyDoesNotLeadToPrivateAddresses(t *testing.T) {
	var asked atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if r.URL.Hostname() == "www.example.com" {
			http.Redirect(w, r, "http://intranet.example.com/", http.StatusFound)
		} else {
			t.Errorf("the proxy was sent to %s", r.URL)
		}
	}))
	defer proxy.Close()
	pu, _ := url.Parse(proxy.URL)
	p := New(Config{Ports: []int{80}, Redirects: 3, Proxy: pu, InScope: func(h string) bool { return strings.HasSuffix(h, ".example.com") },
		Resolve: func(_ context.Context, h string) []string {
			if h == "intranet.example.com" {
				return []string{"8.8.8.8", "192.168.1.1"} // one private address is enough to refuse
			}
			return nil
		}})
	defer p.Close()
	if got := p.Host(t.Context(), "www.example.com", []string{"8.8.8.8"}, nil); len(got) != 1 || asked.Load() == 0 {
		t.Errorf("%d services, %d requests", len(got), asked.Load())
	}
}

func TestScreenshotUsesTheProxy(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a browser")
	}
	var asked atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Hostname() == "www.example.com" {
			asked.Add(1)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<h1>from the proxy</h1>")
	}))
	defer proxy.Close()
	pu, _ := url.Parse(proxy.URL)
	b, err := FindBrowser("", t.TempDir(), "subzada/test", false, pu, nil)
	if err != nil {
		t.Skip(err)
	}
	if _, err := b.Capture(t.Context(), "http://www.example.com/", 40*time.Second); err != nil {
		t.Skipf("the installed browser cannot run here: %v", err)
	}
	if asked.Load() == 0 {
		t.Error("the browser went past the proxy")
	}
}

func TestGuardKeepsToTheScope(t *testing.T) {
	target, hits := internal(t)
	port := target[strings.LastIndexByte(target, ':'):]
	inScope := func(h string) bool { return h == "localhost" }
	// The second round goes through another proxy, which is a guard as well.
	up, err := startGuard(true, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	for _, via := range []*url.URL{nil, {Scheme: "http", Host: up.addr}} {
		g, err := startGuard(true, via, inScope)
		if err != nil {
			t.Fatal(err)
		}
		defer g.Close()
		for host, want := range map[string]int{"localhost": 1, "127.0.0.1": 0, "www.example.org": 0} {
			hits.Store(0)
			// Both kinds of requests that a browser sends to a proxy.
			for _, first := range []string{"GET http://" + host + port + "/ HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n",
				"CONNECT " + host + port + " HTTP/1.1\r\nHost: " + host + port + "\r\n\r\n"} {
				c, err := net.Dial("tcp", g.addr)
				if err != nil {
					t.Fatal(err)
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.WriteString(c, first)
				b := make([]byte, 200)
				n, _ := c.Read(b)
				if strings.HasPrefix(first, "CONNECT") && strings.Contains(string(b[:n]), " 200 ") {
					_, _ = io.WriteString(c, "GET / HTTP/1.0\r\n\r\n")
					_, _ = io.ReadAll(c)
				}
				_ = c.Close()
			}
			if got := int(hits.Load()); got != 2*want {
				t.Errorf("%s through %v: %d requests arrived, want %d", host, via, got, 2*want)
			}
		}
	}
}

func TestNoFreePortsIsNoClosedPort(t *testing.T) {
	defer func(a, b time.Duration) { portPause, portPatience = a, b }(portPause, portPatience)
	portPause, portPatience = time.Millisecond, 20*time.Millisecond
	target, _ := internal(t)
	port, _ := strconv.Atoi(target[strings.LastIndexByte(target, ':')+1:])
	p := New(Config{Ports: []int{port}, Private: true})
	defer p.Close()
	real, busy := p.dial, 3
	p.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if busy--; busy >= 0 {
			return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.EADDRNOTAVAIL)}
		}
		return real(ctx, network, addr)
	}
	if got := p.Host(t.Context(), "www.example.com", []string{"127.0.0.1"}, nil); len(got) != 1 {
		t.Errorf("the service was lost: %v", got)
	}
	if waits, lost := p.Starved(); waits != 3 || lost != 0 {
		t.Errorf("waited %d times, lost %d", waits, lost)
	}
	busy = 1 << 30
	if got := p.Host(t.Context(), "www.example.com", []string{"127.0.0.1"}, nil); len(got) != 0 {
		t.Error("a service without a connection")
	}
	if _, lost := p.Starved(); lost == 0 {
		t.Error("the loss is not counted")
	}
}
