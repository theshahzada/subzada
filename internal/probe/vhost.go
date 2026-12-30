package probe

import (
	"context"
	"crypto/sha256"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/theshahzada/subzada/internal/model"
)

// vhostWorkers is how many names one server is asked for at the same time.
const vhostWorkers = 4

// siteWorkers is the same, for each port, for names that DNS leads to that server anyway, so
// that ordinary probing would ask for them too.
const siteWorkers = 16

// page is what tells two web sites on the same server apart.
type page struct {
	status   int
	location string
	title    string
	size     int
	sum      [32]byte
}

// VHosts asks the web server at base, such as "https://192.0.2.1:443", for each
// of the names and returns those for which it delivers a site of its own. DNS is
// not involved. alias is a host that is known to live on the server; its page
// counts as nothing special.
//
// Servers answer for any name, so the answers for two invented names are the
// measure. A server whose answers to those differ cannot be judged and is skipped.
func (p *Prober) VHosts(ctx context.Context, scheme, ip string, port int, root, alias string, names []string) []model.VHost {
	out, _ := p.vhosts(ctx, scheme, ip, port, root, alias, names, vhostWorkers)
	return out
}

// Sites returns those of the names below zone for which the server at ip has a
// web site of its own, on any of the configured ports.
func (p *Prober) Sites(ctx context.Context, ip, zone string, names []string) []string {
	var mu sync.Mutex
	var wg sync.WaitGroup
	var out []string
	for _, port := range p.cfg.Ports {
		wg.Go(func() {
			for _, scheme := range schemes(port) {
				found, answered := p.vhosts(ctx, scheme, ip, port, zone, zone, names, siteWorkers)
				mu.Lock()
				for _, v := range found {
					if !slices.Contains(out, v.Name) {
						out = append(out, v.Name)
					}
				}
				mu.Unlock()
				if answered {
					break
				}
			}
		})
	}
	wg.Wait()
	slices.Sort(out)
	return out
}

func (p *Prober) vhosts(ctx context.Context, scheme, ip string, port int, root, alias string, names []string, workers int) (out []model.VHost, answered bool) {
	if len(p.reachable([]string{ip})) == 0 || p.cfg.Proxy != nil {
		return nil, false // a proxy chooses the server itself
	}
	// Connections are kept by host name. With shared ones, the answer of
	// another server that was asked for the same name could come back.
	own := New(p.cfg)
	own.limiter = p.limiter
	defer own.Close()
	var closed atomic.Bool // no connection to the port, whatever is asked for
	ask := func(name string) (page, bool) {
		c := context.WithValue(ctx, pinKey{}, pin{name, []string{ip}})
		var scratch model.HTTP
		resp, body, err := own.once(c, baseURL(scheme, name, port), &scratch)
		if err != nil {
			if op := (*net.OpError)(nil); errors.As(err, &op) && op.Op == "dial" {
				closed.Store(true)
			}
			return page{}, false
		}
		return look(resp, body, name), true
	}
	var first, second, usual page
	var ok1, ok2, hasUsual bool
	var start sync.WaitGroup
	start.Go(func() { first, ok1 = ask(invented() + "." + root) })
	start.Go(func() { second, ok2 = ask(invented() + "." + root) })
	start.Go(func() { usual, hasUsual = ask(alias) })
	start.Wait()
	if !ok1 || !ok2 || !first.like(second) {
		return nil, ok1 || ok2 || closed.Load() // the other scheme cannot connect either
	}
	check := func(n string) (*model.VHost, bool) {
		g, ok := ask(n)
		if !ok || !g.site() || g.like(first) || hasUsual && g.like(usual) {
			return nil, ok
		}
		// Once more, and with an invented name in between: a server that is
		// overloaded or blocks the scan changes its answers for everyone.
		again, ok := ask(n)
		ctrl, okCtrl := ask(invented() + "." + root)
		if ok && okCtrl && again.like(g) && ctrl.like(first) {
			return &model.VHost{Name: n, URL: baseURL(scheme, n, port), IP: ip, StatusCode: g.status, Title: g.title}, true
		}
		return nil, true
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	silent := 0
	next := make(chan string)
	for range workers {
		wg.Go(func() {
			for n := range next {
				v, ok := check(n)
				mu.Lock()
				if v != nil {
					out = append(out, *v)
				}
				if ok {
					silent = 0
				} else {
					silent++
				}
				mu.Unlock()
			}
		})
	}
	for _, n := range names {
		mu.Lock()
		stop := silent >= 2*workers
		mu.Unlock()
		if stop || ctx.Err() != nil {
			break // it has stopped answering, so further requests are no use
		}
		next <- n
	}
	close(next)
	wg.Wait()
	slices.SortFunc(out, func(a, b model.VHost) int { return strings.Compare(a.Name, b.Name) })
	return out, true
}

func invented() string {
	b := make([]byte, 14)
	for i := range b {
		b[i] = byte('a' + rand.IntN(26))
	}
	return string(b)
}

// look describes a response without the requested name, which many servers repeat.
func look(resp *http.Response, body []byte, name string) page {
	mask := func(s string) string { return strings.ReplaceAll(strings.ToLower(s), name, "{host}") }
	text := mask(string(body))
	return page{
		status: resp.StatusCode, location: mask(resp.Header.Get("Location")), title: mask(parseHTML(body, resp.Header.Get("Content-Type")).title),
		size: len(text), sum: sha256.Sum256([]byte(text)),
	}
}

// like allows small differences in size, because pages contain times and tokens.
func (g page) like(o page) bool {
	if g.status != o.status || g.location != o.location || g.title != o.title {
		return false
	}
	d := g.size - o.size
	return g.sum == o.sum || max(d, -d)*20 <= max(g.size, o.size)
}

// site reports whether the answer shows that something is there. Errors do not,
// except the ones that ask for a login or forbid access.
func (g page) site() bool {
	return g.status < 400 || g.status == http.StatusUnauthorized || g.status == http.StatusForbidden
}
