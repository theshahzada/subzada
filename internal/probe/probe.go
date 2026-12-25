// Package probe finds live web services on resolved hosts and describes them.
package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/rate"
)

// Config configures a Prober.
type Config struct {
	Ports     []int
	Timeout   time.Duration
	Retries   int
	RPS       int // requests per second over all hosts; 0 means unlimited
	Redirects int // maximum number of redirects to follow
	BodyLimit int64
	Agent     string
	Headers   map[string]string // sent to in-scope hosts only
	Favicon   bool
	Scripts   bool // read the scripts of pages for further names
	Proxy     *url.URL
	// Resolve returns addresses for a host the prober has no pinned address
	// for, such as an in-scope redirect target.
	Resolve func(ctx context.Context, host string) []string
	// Private permits connections to addresses that are not public. Without it
	// they are skipped, because 127.0.0.1 or 192.168.1.1 in somebody's DNS
	// leads to a machine of the user and not of the target.
	Private bool
	// InScope limits which redirects are followed. Nil means same host only.
	InScope func(host string) bool
}

// Prober sends HTTP requests. It is safe for concurrent use.
type Prober struct {
	starved, lost atomic.Int64
	dial          func(ctx context.Context, network, addr string) (net.Conn, error)
	cfg           Config
	limiter       *rate.Limiter
	client        *http.Client
	cloud         *http.Client // for storage providers
}

type pinKey struct{}
type pin struct {
	host  string
	addrs []string
}

// New returns a Prober.
func New(cfg Config) *Prober {
	if len(cfg.Ports) == 0 {
		cfg.Ports = []int{443, 80}
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.BodyLimit <= 0 {
		cfg.BodyLimit = 1 << 20
	}
	p := &Prober{cfg: cfg, limiter: rate.New(cfg.RPS, time.Second, max(cfg.RPS/20, 1)), cloud: newCloudClient(cfg)}
	// Five seconds cover two lost packets. A port that is still silent then is
	// filtered. The limit is below the one for the whole request, so that the
	// two cases can be told apart.
	dialer := &net.Dialer{Timeout: min(cfg.Timeout/2, 5*time.Second)}
	p.dial = dialer.DialContext
	t := &http.Transport{
		// Certificates are inspected and reported instead of enforced: hosts
		// with broken certificates are precisely the interesting ones, and no
		// secrets are sent.
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}, //nolint:gosec
		TLSHandshakeTimeout:   cfg.Timeout,
		ResponseHeaderTimeout: cfg.Timeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   1,
		IdleConnTimeout:       2 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if cfg.Proxy == nil && net.ParseIP(host) != nil && len(p.reachable([]string{host})) == 0 {
				return nil, &net.OpError{Op: "dial", Net: network, Err: errPrivate}
			}
			if cfg.Proxy != nil || net.ParseIP(host) != nil {
				return p.dial(ctx, network, addr)
			}
			var addrs []string
			if pn, ok := ctx.Value(pinKey{}).(pin); ok && pn.host == host {
				addrs = pn.addrs
			} else if cfg.Resolve != nil {
				addrs = p.reachable(cfg.Resolve(ctx, host))
			}
			if len(addrs) == 0 {
				return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("no usable address")}
			}
			// Two addresses are enough to survive one bad one.
			for _, a := range addrs[:min(2, len(addrs))] {
				var c net.Conn
				if c, err = p.dial(ctx, network, net.JoinHostPort(a, port)); err == nil {
					return c, nil
				}
			}
			return nil, err
		},
	}
	if cfg.Proxy != nil {
		t.Proxy = http.ProxyURL(cfg.Proxy)
	}
	p.client = &http.Client{
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return p
}

// reachable drops the addresses that must not be contacted.
func (p *Prober) reachable(addrs []string) []string {
	if p.cfg.Private {
		return addrs
	}
	var out []string
	for _, a := range addrs {
		if ip, err := netip.ParseAddr(a); err == nil && Public(ip) {
			out = append(out, a)
		}
	}
	return out
}

// allowed checks the target of a request that goes through a proxy. The proxy
// makes the connection, so the check while connecting does not see the target.
func (p *Prober) allowed(ctx context.Context, host string) bool {
	if p.cfg.Proxy == nil || p.cfg.Private || p.cfg.Resolve == nil {
		return true
	}
	if pn, ok := ctx.Value(pinKey{}).(pin); ok && pn.host == host {
		return true // checked by Host
	}
	if net.ParseIP(host) != nil {
		return len(p.reachable([]string{host})) > 0
	}
	all := p.cfg.Resolve(ctx, host)
	return len(all) > 0 && len(p.reachable(all)) == len(all)
}

var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("fec0::/10"), netip.MustParsePrefix("64:ff9b:1::/48"), netip.MustParsePrefix("::/96"),
}

var (
	nat64 = netip.MustParsePrefix("64:ff9b::/96")
	to4   = netip.MustParsePrefix("2002::/16")
)

// Public reports whether ip is an address on the internet.
func Public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	// These IPv6 addresses contain an IPv4 address, which is the real target.
	if b := ip.As16(); nat64.Contains(ip) {
		return Public(netip.AddrFrom4([4]byte(b[12:16])))
	} else if to4.Contains(ip) {
		return Public(netip.AddrFrom4([4]byte(b[2:6])))
	}
	return !slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// Close releases idle connections.
func (p *Prober) Close() {
	p.client.CloseIdleConnections()
	p.cloud.CloseIdleConnections()
}

// Host probes every configured port of host and returns the services found, in
// the order of the ports.
func (p *Prober) Host(ctx context.Context, host string, addrs, cname []string) []model.HTTP {
	if addrs = p.reachable(addrs); len(addrs) == 0 {
		return nil
	}
	ctx = context.WithValue(ctx, pinKey{}, pin{host, addrs})
	found := make([]*model.HTTP, len(p.cfg.Ports))
	var wg sync.WaitGroup
	for i, port := range p.cfg.Ports {
		wg.Go(func() {
			for _, scheme := range schemes(port) {
				r, err := p.probe(ctx, baseURL(scheme, host, port), cname)
				if err == nil {
					found[i] = r
				}
				if err == nil || ctx.Err() != nil || unreachable(err) {
					return
				}
			}
		})
	}
	wg.Wait()
	var out []model.HTTP
	for _, r := range found {
		if r != nil {
			out = append(out, *r)
		}
	}
	if p.cfg.Scripts {
		p.readScripts(ctx, out)
	}
	return out
}

// CertNames returns the names in the certificate that one of addrs shows for
// host. It sends no request. With a proxy it does nothing.
func (p *Prober) CertNames(ctx context.Context, host string, addrs []string) []string {
	if p.cfg.Proxy != nil {
		return nil
	}
	for _, a := range p.reachable(addrs) {
		if p.limiter.Wait(ctx) != nil {
			return nil
		}
		c, err := p.dial(ctx, "tcp", net.JoinHostPort(a, p.certPort()))
		if err != nil {
			continue
		}
		t := tls.Client(c, &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}) //nolint:gosec // read, not trusted
		hs, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
		err = t.HandshakeContext(hs)
		cancel()
		_ = c.Close()
		if err != nil {
			return nil
		}
		var out []string
		if certs := t.ConnectionState().PeerCertificates; len(certs) > 0 {
			for _, n := range certs[0].DNSNames {
				out = append(out, strings.ToLower(n))
			}
		}
		return out
	}
	return nil
}

// certPort is 443, or the first port if that is not to be probed.
func (p *Prober) certPort() string {
	if slices.Contains(p.cfg.Ports, 443) {
		return "443"
	}
	return strconv.Itoa(p.cfg.Ports[0])
}

func schemes(port int) []string {
	switch port {
	case 80, 8080, 8000, 8888, 3000:
		return []string{"http", "https"}
	}
	return []string{"https", "http"}
}

func baseURL(scheme, host string, port int) string {
	if scheme == "http" && port == 80 || scheme == "https" && port == 443 {
		return scheme + "://" + host + "/"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/"
}

// unreachable reports whether no connection was possible at all. Repeating the
// request or changing the scheme does not help then.
func unreachable(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// Windows keeps the port of a closed connection for up to two minutes.
var (
	portPause    = 5 * time.Second
	portPatience = 150 * time.Second
)

// noPorts reports whether this computer, and not the other side, prevented a
// connection: it has no free port, buffer or file handle.
func noPorts(err error) bool {
	for _, e := range []error{syscall.EADDRNOTAVAIL, syscall.EADDRINUSE, syscall.ENOBUFS, syscall.EMFILE, syscall.ENFILE} {
		if errors.Is(err, e) {
			return true
		}
	}
	var n syscall.Errno
	// WSAEMFILE, WSAEADDRINUSE and WSAENOBUFS
	return runtime.GOOS == "windows" && errors.As(err, &n) && (n == 10024 || n == 10048 || n == 10055)
}

// Starved returns how many connections had to wait because this computer had no
// free port, and how many requests were given up for this reason.
func (p *Prober) Starved() (waits, lost int64) { return p.starved.Load(), p.lost.Load() }

func temporary(err error) bool {
	var ne net.Error
	return !unreachable(err) && (errors.As(err, &ne) && ne.Timeout() || errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET))
}

func (p *Prober) probe(ctx context.Context, start string, cname []string) (*model.HTTP, error) {
	r := &model.HTTP{URL: start}
	cur := start
	for hop := 0; ; hop++ {
		resp, body, err := p.get(ctx, cur, r)
		if err != nil {
			if hop > 0 { // the first hop answered, so the service is live
				return r, nil
			}
			return nil, err
		}
		loc := resp.Header.Get("Location")
		if resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" {
			p.describe(ctx, r, resp, body, cur, cname)
			return r, nil
		}
		next, err := resp.Request.URL.Parse(loc)
		if err != nil || hop >= p.cfg.Redirects || !p.follow(resp.Request.URL, next) {
			p.describe(ctx, r, resp, body, cur, cname)
			if r.Location = loc; err == nil {
				r.Location = next.String()
			}
			return r, nil
		}
		// Keep what is known in case the next hop fails.
		p.describe(ctx, r, resp, body, cur, cname)
		r.Redirects = append(r.Redirects, model.Redirect{StatusCode: resp.StatusCode, URL: next.String()})
		cur = next.String()
	}
}

// follow keeps the prober on hosts the user is allowed to test. Redirects that
// leave the scope are reported and not followed.
func (p *Prober) follow(from, to *url.URL) bool {
	if to.Scheme != "http" && to.Scheme != "https" {
		return false
	}
	h := strings.ToLower(to.Hostname())
	return h == strings.ToLower(from.Hostname()) || p.cfg.InScope != nil && p.cfg.InScope(h)
}

func (p *Prober) get(ctx context.Context, u string, r *model.HTTP) (*http.Response, []byte, error) {
	for attempt := 0; ; attempt++ {
		resp, body, err := p.once(ctx, u, r)
		for waited := time.Duration(0); err != nil && noPorts(err) && ctx.Err() == nil; waited += portPause {
			// The system frees the ports of closed connections after a while.
			// Taking this for a closed port would lose real services.
			p.starved.Add(1)
			if waited >= portPatience {
				p.lost.Add(1)
				break
			}
			select {
			case <-ctx.Done():
			case <-time.After(portPause):
			}
			resp, body, err = p.once(ctx, u, r)
		}
		if err == nil || attempt >= p.cfg.Retries || ctx.Err() != nil || !temporary(err) {
			return resp, body, err
		}
	}
}

func (p *Prober) once(ctx context.Context, u string, r *model.HTTP) (*http.Response, []byte, error) {
	return p.fetch(ctx, u, r, p.cfg.BodyLimit)
}

func (p *Prober) fetch(ctx context.Context, u string, r *model.HTTP, limit int64) (*http.Response, []byte, error) {
	if err := p.limiter.Wait(ctx); err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	ip := ""
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		ip, _, _ = net.SplitHostPort(i.Conn.RemoteAddr().String())
	}})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", p.cfg.Agent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en")
	if !p.allowed(ctx, req.URL.Hostname()) {
		return nil, nil, &net.OpError{Op: "dial", Net: "tcp", Err: errPrivate}
	}
	for k, v := range p.cfg.Headers {
		req.Header.Set(k, v)
	}
	if h := req.Header.Get("Host"); h != "" {
		req.Host = h
		req.Header.Del("Host")
	}
	begin := time.Now()
	resp, err := p.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	ms := time.Since(begin).Milliseconds()
	// A body that breaks off still leaves a usable status and headers.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	if p.cfg.Proxy == nil {
		r.IP = ip
	}
	r.ResponseMS = ms
	return resp, body, nil
}

func (p *Prober) describe(ctx context.Context, r *model.HTTP, resp *http.Response, body []byte, final string, cname []string) {
	h := resp.Header
	r.FinalURL = ""
	if final != r.URL {
		r.FinalURL = final
	}
	r.StatusCode = resp.StatusCode
	r.Protocol = resp.Proto
	r.Server = h.Get("Server")
	r.ContentType = h.Get("Content-Type")
	r.ContentLength = resp.ContentLength
	if r.ContentLength < 0 {
		r.ContentLength = int64(len(body))
	}
	r.Headers = make(map[string]string, len(h))
	for k, v := range h {
		if k != "Set-Cookie" { // session values do not belong in reports
			r.Headers[k] = strings.Join(v, ", ")
		}
	}
	r.BodySHA256 = ""
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		r.BodySHA256 = hex.EncodeToString(sum[:])
	}
	doc := parseHTML(body, r.ContentType)
	r.Title = doc.title
	r.Page = p.page(resp.Request.URL, body, r.ContentType, doc)
	r.Tech = fingerprint(h, resp.Cookies(), body, doc)
	r.CDN = cdn(h, cname)
	r.Unclaimed = ""
	if u, err := url.Parse(r.URL); err == nil && u.Hostname() == resp.Request.URL.Hostname() {
		r.Unclaimed = unclaimed(resp.StatusCode, body, cname)
	}
	if t := tlsInfo(resp.TLS, resp.Request.URL.Hostname()); t != nil {
		r.TLS = t
	}
	if p.cfg.Favicon && resp.StatusCode < 500 && (resp.StatusCode < 300 || resp.StatusCode > 399) {
		r.FaviconHash = p.favicon(ctx, resp.Request.URL, doc.icon)
	}
}

func (p *Prober) favicon(ctx context.Context, page *url.URL, href string) *int32 {
	if href == "" {
		href = "/favicon.ico"
	}
	u, err := page.Parse(href)
	if err != nil || !p.follow(page, u) {
		return nil
	}
	var scratch model.HTTP
	resp, body, err := p.once(ctx, u.String(), &scratch)
	if err != nil || resp.StatusCode != http.StatusOK || len(body) == 0 ||
		strings.HasPrefix(http.DetectContentType(body), "text/html") {
		return nil
	}
	h := faviconHash(body)
	return &h
}

var tlsVersions = map[uint16]string{
	tls.VersionTLS10: "TLS 1.0", tls.VersionTLS11: "TLS 1.1", tls.VersionTLS12: "TLS 1.2", tls.VersionTLS13: "TLS 1.3",
}

func tlsInfo(cs *tls.ConnectionState, host string) *model.TLS {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return nil
	}
	c := cs.PeerCertificates[0]
	sum := sha256.Sum256(c.Raw)
	issuer := c.Issuer.CommonName
	if len(c.Issuer.Organization) > 0 {
		issuer = strings.TrimPrefix(issuer+", "+c.Issuer.Organization[0], ", ")
	}
	sans := slices.Clone(c.DNSNames)
	slices.Sort(sans)
	return &model.TLS{
		Version: tlsVersions[cs.Version], Cipher: tls.CipherSuiteName(cs.CipherSuite),
		SubjectCN: c.Subject.CommonName, Issuer: issuer, SANs: sans,
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, SHA256: hex.EncodeToString(sum[:]),
		Expired: time.Now().After(c.NotAfter), SelfSigned: selfSigned(c), Mismatch: c.VerifyHostname(host) != nil,
	}
}

func selfSigned(c *x509.Certificate) bool {
	return string(c.RawIssuer) == string(c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

// Names returns host names mentioned by a response: certificate names, content
// security policy hosts, redirect targets and names in the page. The caller
// applies the scope.
func Names(r model.HTTP) []string {
	out := slices.Clone(r.Page.Hosts)
	if r.TLS != nil {
		out = append(append(out, r.TLS.SANs...), r.TLS.SubjectCN)
	}
	for _, k := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only", "Access-Control-Allow-Origin"} {
		out = append(out, strings.FieldsFunc(r.Headers[k], func(c rune) bool { return c == ' ' || c == ';' || c == ',' })...)
	}
	for _, l := range append([]model.Redirect{{URL: r.Location}}, r.Redirects...) {
		if u, err := url.Parse(l.URL); err == nil {
			out = append(out, u.Hostname())
		}
	}
	return out
}
