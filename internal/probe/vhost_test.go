package probe

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVHosts(t *testing.T) {
	mode := "stable"
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := strings.Cut(r.Host, ":")
		n.Add(1)
		switch {
		case mode == "random":
			fmt.Fprintf(w, "<title>%d</title>", n.Load())
		case host == "intranet.example.com":
			fmt.Fprint(w, "<title>Intranet</title>welcome")
		case host == "admin.example.com":
			w.WriteHeader(http.StatusUnauthorized)
		case host == "broken.example.com":
			w.WriteHeader(http.StatusBadGateway)
		case host == "same.example.com", host == "www.example.com":
			fmt.Fprint(w, "<title>Public site</title>")
		default:
			fmt.Fprintf(w, "<title>Default</title>no site called %s", host)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	names := []string{"intranet.example.com", "admin.example.com", "broken.example.com", "same.example.com", "nothing.example.com"}
	p := New(Config{Private: true, Timeout: 2 * time.Second})
	defer p.Close()
	got := p.VHosts(t.Context(), "http", "127.0.0.1", port, "example.com", "www.example.com", names)
	if len(got) != 2 || got[0].StatusCode != 401 || got[1].Name != "intranet.example.com" || got[1].Title != "intranet" {
		t.Errorf("%+v", got)
	}
	mode = "random"
	if got := p.VHosts(t.Context(), "http", "127.0.0.1", port, "example.com", "www.example.com", names); got != nil {
		t.Errorf("a server without stable answers gave %+v", got)
	}
	private := New(Config{Timeout: time.Second})
	before := n.Load()
	if got := private.VHosts(t.Context(), "http", "127.0.0.1", port, "example.com", "www.example.com", names); got != nil || n.Load() != before {
		t.Error("a private address was contacted")
	}
}

// Two servers are asked for the same names at once. Each must answer for itself.
func TestVHostsKeepsServersApart(t *testing.T) {
	first, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := first.Addr().(*net.TCPAddr).Port
	second, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(port)))
	if err != nil {
		t.Skip("this system has only one local address")
	}
	for title, l := range map[string]net.Listener{"One": first, "Two": second} {
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, "<title>%s</title>", title) })}
		go func() { _ = srv.Serve(l) }()
		defer srv.Close()
	}
	names := make([]string, 40)
	for i := range names {
		names[i] = fmt.Sprintf("h%d.example.com", i)
	}
	p := New(Config{Private: true, Timeout: 2 * time.Second})
	defer p.Close()
	var wg sync.WaitGroup
	for _, ip := range []string{"127.0.0.1", "127.0.0.2"} {
		wg.Go(func() {
			if got := p.VHosts(t.Context(), "http", ip, port, "example.com", "www.example.com", names); got != nil {
				t.Errorf("%s: %+v", ip, got)
			}
		})
	}
	wg.Wait()
}

// Sites looks at all ports at once, wastes no time on closed ones, and finds a
// site that exists on one port only.
func TestSites(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "shop.") {
			fmt.Fprint(w, "<title>Shop</title>")
			return
		}
		fmt.Fprint(w, "<title>Parked</title>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	p := New(Config{Private: true, Timeout: 5 * time.Second, Ports: []int{closed, port}})
	defer p.Close()
	begin := time.Now()
	if got := p.Sites(t.Context(), "127.0.0.1", "example.com", []string{"shop.example.com", "junk.example.com"}); len(got) != 1 || got[0] != "shop.example.com" {
		t.Errorf("%v", got)
	}
	if took := time.Since(begin); took > 5*time.Second {
		t.Errorf("it took %v", took)
	}
}
