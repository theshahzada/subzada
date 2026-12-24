package probe

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"syscall"
	"time"
)

// A page can make a browser send requests anywhere, also to the router or to
// programs on the computer of the user. The browser for screenshots therefore
// reaches the network only through guard, which connects to public addresses.
// It checks the address of each connection and not the name, so a name that
// changes its address in between gains nothing.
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

func startGuard() (*guard, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 10 * time.Second, Control: publicOnly}
	quiet := log.New(io.Discard, "", 0)
	forward := &httputil.ReverseProxy{
		Rewrite:   func(r *httputil.ProxyRequest) { r.Out.Host = r.In.Host },
		Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true},
		ErrorLog:  quiet,
	}
	g := &guard{addr: l.Addr().String()}
	g.srv = &http.Server{ReadHeaderTimeout: 10 * time.Second, ErrorLog: quiet, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodConnect:
			tunnel(r.Context(), w, r.Host, d)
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

func tunnel(ctx context.Context, w http.ResponseWriter, addr string, d *net.Dialer) {
	up, err := d.DialContext(ctx, "tcp", addr)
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
