package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	socks "golang.org/x/net/proxy"
)

// A page can make a browser send requests anywhere, also to the router or to
// programs on the computer of the user. The browser for screenshots therefore
// reaches the network only through guard, which connects to public addresses.
// It checks the address of each connection and not the name, so a name that
// changes its address in between gains nothing.
//
// It also keeps the browser inside the scope: a page of the target may load
// content from, or send the browser on to, hosts that nobody agreed to test.
type guard struct {
	srv  *http.Server
	addr string
}

var errPrivate = errors.New("not a public address")

func publicOnly(_, address string, _ syscall.RawConn) error {
	if a, err := netip.ParseAddrPort(address); err != nil || !Public(a.Addr()) {
		return errPrivate
	}
	return nil
}

// startGuard starts a guard. With private, it also connects to private
// addresses. With proxy, all connections go through that, and it decides about
// addresses. A nil inScope allows every host.
func startGuard(private bool, proxy *url.URL, inScope func(host string) bool) (*guard, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	if !private && proxy == nil {
		d.Control = publicOnly
	}
	dial := d.DialContext
	plain := &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true}
	if proxy != nil {
		plain.Proxy = http.ProxyURL(proxy)
		dial = func(ctx context.Context, _, addr string) (net.Conn, error) { return dialThrough(ctx, d, proxy, addr) }
	}
	quiet := log.New(io.Discard, "", 0)
	forward := &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.Out.Host = r.In.Host },
		Transport: plain,
		ErrorLog:  quiet,
	}
	g := &guard{addr: l.Addr().String()}
	g.srv = &http.Server{ReadHeaderTimeout: 10 * time.Second, ErrorLog: quiet, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Hostname()
		if r.Method == http.MethodConnect {
			host, _, _ = net.SplitHostPort(r.Host)
		}
		switch {
		case inScope != nil && !inScope(strings.ToLower(host)):
			http.Error(w, "outside the scope", http.StatusForbidden)
		case r.Method == http.MethodConnect:
			tunnel(r.Context(), w, r.Host, dial)
		case r.URL.Scheme == "http" && r.URL.Host != "":
			forward.ServeHTTP(w, r)
		default:
			http.Error(w, "not a proxy request", http.StatusBadRequest)
		}
	})}
	go func() { _ = g.srv.Serve(l) }()
	return g, nil
}

func (g *guard) Close() { _ = g.srv.Close() }

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// dialThrough opens a tunnel to addr through an HTTP or SOCKS proxy.
func dialThrough(ctx context.Context, d *net.Dialer, via *url.URL, addr string) (net.Conn, error) {
	if strings.HasPrefix(via.Scheme, "socks") {
		s, err := socks.FromURL(via, d)
		if err != nil {
			return nil, err
		}
		if c, ok := s.(socks.ContextDialer); ok {
			return c.DialContext(ctx, "tcp", addr)
		}
		return s.Dial("tcp", addr)
	}
	host := via.Host
	if via.Port() == "" {
		host = net.JoinHostPort(via.Hostname(), map[string]string{"http": "80", "https": "443"}[via.Scheme])
	}
	c, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	if via.Scheme == "https" {
		c = tls.Client(c, &tls.Config{ServerName: via.Hostname(), MinVersion: tls.VersionTLS12})
	}
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr); err != nil {
		_ = c.Close()
		return nil, err
	}
	in := bufio.NewReader(c)
	resp, err := http.ReadResponse(in, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		_ = c.Close()
		return nil, errors.Join(errors.New("the proxy refused the connection"), err)
	}
	_ = c.SetDeadline(time.Time{})
	return &buffered{c, in}, nil
}

// buffered is a connection whose first bytes were read already.
type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

func tunnel(ctx context.Context, w http.ResponseWriter, addr string, dial dialFunc) {
	up, err := dial(ctx, "tcp", addr)
	if err != nil {
		http.Error(w, "no connection", http.StatusBadGateway)
		return
	}
	defer up.Close()
	h, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	down, buf, err := h.Hijack()
	if err != nil {
		return
	}
	defer down.Close()
	if _, err := io.WriteString(down, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, buf); done <- struct{}{} }()
	go func() { _, _ = io.Copy(down, up); done <- struct{}{} }()
	<-done // the deferred calls end the other direction
}
