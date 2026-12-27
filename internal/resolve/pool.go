// Package resolve is Subzada's DNS engine: a multiplexed UDP client over many
// resolvers, wildcard detection, and active zone checks.
package resolve

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/rate"
)

// DefaultServers are public resolvers that do not filter answers and that
// tolerate a few dozen queries per second. Filtering services are left out on
// purpose: they answer NXDOMAIN for names they block, which would hide live
// hosts.
var DefaultServers = []string{
	"1.1.1.1", "1.0.0.1", // Cloudflare
	"8.8.8.8", "8.8.4.4", // Google
	"94.140.14.140", "94.140.14.141", // AdGuard, non-filtering
	"185.222.222.222", "45.11.45.11", // DNS.SB
}

// Config configures a Pool.
type Config struct {
	Servers []string      // "ip" or "ip:port"
	QPS     int           // limit over all servers; 0 means unlimited
	Timeout time.Duration // per attempt
	Retries int           // extra attempts, each on another server
}

// Pool spreads queries over a set of resolvers.
type Pool struct {
	cfg     Config
	servers []*server
	limiter *rate.Limiter

	queries, timeouts atomic.Int64

	trust      sync.Mutex
	distrusted []string // servers that kept losing votes

	adapt struct {
		sync.Mutex
		sent, lost int
		qps        float64
	}
}

// ErrNoAnswer means that no server gave a usable answer.
var ErrNoAnswer = errors.New("no usable answer from any resolver")

// NewPool opens sockets to every server.
func NewPool(cfg Config) (*Pool, error) {
	if len(cfg.Servers) == 0 {
		cfg.Servers = DefaultServers
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Second
	}
	p := &Pool{cfg: cfg, limiter: rate.New(cfg.QPS, time.Second, max(cfg.QPS/50, 1))}
	p.adapt.qps = float64(cfg.QPS)
	seen := map[string]bool{}
	for _, a := range cfg.Servers {
		addr, err := ServerAddr(a)
		if err != nil {
			p.Close()
			return nil, err
		}
		if seen[addr] {
			continue
		}
		seen[addr] = true
		s, err := newServer(addr)
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("resolver %s: %w", addr, err)
		}
		p.servers = append(p.servers, s)
	}
	return p, nil
}

// ServerAddr validates a resolver address and adds the default port.
func ServerAddr(a string) (string, error) {
	a = strings.TrimSpace(a)
	host, port, err := net.SplitHostPort(a)
	if err != nil {
		host, port = strings.Trim(a, "[]"), "53"
	}
	if net.ParseIP(host) == nil {
		return "", fmt.Errorf("invalid resolver %q: want an IP address with an optional port", a)
	}
	return net.JoinHostPort(host, port), nil
}

// Close releases all sockets.
func (p *Pool) Close() {
	for _, s := range p.servers {
		s.close()
	}
}

// Counters returns the number of queries sent and timeouts seen.
func (p *Pool) Counters() (queries, timeouts int64) { return p.queries.Load(), p.timeouts.Load() }

// Servers returns the addresses in use.
func (p *Pool) Servers() []string {
	out := make([]string, len(p.servers))
	for i, s := range p.servers {
		out[i] = s.addr
	}
	return out
}

// Verify tests every server and drops those that are unreachable or that
// invent answers for names that do not exist. It returns the dropped servers
// and the reasons. If every server fails, it keeps them all and returns an
// error.
func (p *Pool) Verify(ctx context.Context) (dropped map[string]string, err error) {
	checks := p.Diagnose(ctx)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	dropped = map[string]string{}
	var good []*server
	for i, s := range p.servers {
		if checks[i].Problem == "" {
			good = append(good, s)
		} else {
			dropped[s.addr] = checks[i].Problem
		}
	}
	if len(good) == 0 {
		return dropped, errors.New("no resolver passed the check")
	}
	for i, s := range p.servers {
		if checks[i].Problem != "" {
			s.close()
		}
	}
	p.servers = good
	return dropped, nil
}

// ServerCheck is what Diagnose found out about one resolver.
type ServerCheck struct {
	Server  string        `json:"server"`
	Problem string        `json:"problem,omitempty"` // empty when it may be used
	Typical time.Duration `json:"-"`                 // middle answer time of the queries that were answered
	Lost    int           `json:"lost"`              // queries without an answer, of Asked
	Asked   int           `json:"asked"`
}

// Diagnose tests every server without changing the pool: whether it answers,
// whether it invents answers for names that do not exist, and how long its
// answers take. The result is in the order of Servers.
func (p *Pool) Diagnose(ctx context.Context) []ServerCheck {
	out := make([]ServerCheck, len(p.servers))
	var wg sync.WaitGroup
	for i, s := range p.servers {
		wg.Go(func() { out[i] = p.check(ctx, s) })
	}
	wg.Wait()
	return out
}

func (p *Pool) check(ctx context.Context, s *server) ServerCheck {
	c := ServerCheck{Server: s.addr}
	var times []time.Duration
	ask := func(name string) (m *dns.Msg, err error) {
		for range 2 {
			c.Asked++
			begin := time.Now()
			if m, err = s.exchange(ctx, name, dns.TypeA, false, false, min(p.cfg.Timeout, time.Second)); err == nil {
				times = append(times, time.Since(begin))
				return m, nil
			}
			c.Lost++
		}
		return nil, err
	}
	finish := func(problem string) ServerCheck {
		c.Problem = problem
		if len(times) > 0 {
			slices.Sort(times)
			c.Typical = times[len(times)/2]
		}
		return c
	}
	m, err := ask("example.com")
	switch {
	case err != nil:
		return finish("unreachable")
	case m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0:
		return finish("cannot resolve example.com")
	}
	// ".invalid" is reserved (RFC 6761), and a random name under .com
	// catches resolvers that redirect typos to an advertising page.
	problem := ""
	for _, n := range []string{randomLabel() + ".invalid", randomLabel() + randomLabel() + ".com"} {
		if m, err := ask(n); err == nil && m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0 {
			problem = "invents answers for names that do not exist"
		}
	}
	return finish(problem)
}

// Exchange asks for one record type. It retries on other servers after
// timeouts, SERVFAIL and REFUSED. avoid lists servers that must not be used
// first, for getting a second opinion.
func (p *Pool) Exchange(ctx context.Context, name string, qtype uint16, avoid ...*server) (*dns.Msg, *server, error) {
	return p.ask(ctx, name, qtype, false, avoid)
}

// ExchangeSigned is Exchange with the signatures of the answer, if there are any.
func (p *Pool) ExchangeSigned(ctx context.Context, name string, qtype uint16, avoid ...*server) (*dns.Msg, *server, error) {
	return p.ask(ctx, name, qtype, true, avoid)
}

func (p *Pool) ask(ctx context.Context, name string, qtype uint16, signed bool, avoid []*server) (*dns.Msg, *server, error) {
	tried := avoid
	var cut *dns.Msg // an answer that did not fit, as a last resort
	var cutFrom *server
	unchecked := false
	for range p.cfg.Retries + 1 {
		if err := p.limiter.Wait(ctx); err != nil {
			return nil, nil, err
		}
		s := p.pick(tried)
		p.queries.Add(1)
		m, err := s.exchange(ctx, name, qtype, signed, unchecked, p.cfg.Timeout)
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		p.feedback(err != nil)
		if err != nil {
			p.timeouts.Add(1)
		} else if m.Truncated && m.Rcode == dns.RcodeSuccess {
			// What is missing cannot be told from what does not exist.
			if len(m.Answer) > 0 {
				cut, cutFrom = m, s
			}
		} else if m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError {
			return m, s, nil
		} else if m.Rcode == dns.RcodeRefused {
			s.failed(time.Now())
		} else if m.Rcode == dns.RcodeServerFailure {
			// Resolvers also say this when the signatures of a zone are broken.
			// Its hosts exist nevertheless, so ask without that check.
			unchecked = true
		}
		tried = append(tried[:len(tried):len(tried)], s)
	}
	if cut != nil {
		return cut, cutFrom, nil
	}
	return nil, nil, ErrNoAnswer
}

// pick compares two random servers and takes the one with the lower expected
// delay. This balances load well without a shared queue. Servers that stopped
// answering are left alone, except for a single query from time to time that
// finds out whether they are back.
func (p *Pool) pick(avoid []*server) *server {
	n, now := len(p.servers), time.Now()
	var best *server
	const samples = 6
	for i, first := 0, rand.IntN(n); i < samples+n; i++ {
		s := p.servers[(first+i)%n]
		if i < samples { // random at first, then in order, so that none is missed
			s = p.servers[rand.IntN(n)]
		}
		if s == best || slices.Contains(avoid, s) {
			continue
		}
		ok, trial := s.available(now)
		switch {
		case trial:
			return s
		case !ok:
			continue
		case best == nil:
			best = s
			continue
		case s.cost() < best.cost():
			best = s
		}
		return best
	}
	if best == nil {
		best = p.lastResort(avoid)
	}
	return best
}

// lastResort chooses when all servers rest, for example after a short network
// outage: the one that answered most recently, preferably one not in avoid.
func (p *Pool) lastResort(avoid []*server) *server {
	var best *server
	var bestTime time.Time
	bestAvoided := true
	n := len(p.servers)
	for i, first := 0, rand.IntN(n); i < n; i++ {
		s := p.servers[(first+i)%n]
		avoided := slices.Contains(avoid, s)
		s.mu.Lock()
		t := s.answered
		if s.distrusted {
			avoided, t = true, time.Time{}
		}
		s.mu.Unlock()
		if best == nil || bestAvoided && !avoided || avoided == bestAvoided && t.After(bestTime) {
			best, bestTime, bestAvoided = s, t, avoided
		}
	}
	return best
}

// feedback lowers the query rate when answers go missing, which usually means
// that the network or the resolvers are overloaded, and raises it again
// afterwards. It never exceeds the configured rate.
func (p *Pool) feedback(lost bool) {
	if p.cfg.QPS <= 0 {
		return
	}
	a := &p.adapt
	a.Lock()
	defer a.Unlock()
	a.sent++
	if lost {
		a.lost++
	}
	if a.sent < 200 {
		return
	}
	switch loss := float64(a.lost) / float64(a.sent); {
	case loss > 0.10:
		a.qps = max(a.qps*0.7, float64(p.cfg.QPS)/10, 1)
	case loss < 0.03:
		a.qps = min(a.qps*1.15, float64(p.cfg.QPS))
	}
	a.sent, a.lost = 0, 0
	p.limiter.SetRate(a.qps)
}

// socketsPerServer spreads replies over several receive buffers and source
// ports.
const socketsPerServer = 2

type server struct {
	addr  string
	conns [socketsPerServer]*conn

	mu       sync.Mutex
	latency  float64 // smoothed, in milliseconds
	inflight int
	streak   int // failures in a row
	rest     time.Duration
	restEnd  time.Time
	answered time.Time // last usable answer

	won, lost  int // votes about whether a name exists
	hidden     int // hosts that it denied in audits
	distrusted bool
}

// Public resolvers limit clients by dropping their queries, often for a while
// after the limit was reached. Continuing to ask would waste a time limit per
// query and prolong the block.
const (
	restAfter = 5 // failures in a row
	maxRest   = time.Minute
)

// available reports whether s may be used now. After a rest it grants one
// trial at a time.
func (s *server) available(now time.Time) (ok, trial bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.distrusted {
		return false, false
	}
	if s.streak < restAfter {
		return true, false
	}
	if now.Before(s.restEnd) {
		return false, false
	}
	s.restEnd = now.Add(max(s.rest, time.Second)) // until the trial is decided
	return true, true
}

func (s *server) failed(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streak++; s.streak < restAfter {
		return
	}
	if s.streak == restAfter {
		s.rest = 0
	}
	// Queries that were under way when the rest began do not prolong it.
	if s.streak == restAfter || s.inflight == 0 {
		s.rest = min(max(2*s.rest, time.Second), maxRest)
		s.restEnd = now.Add(s.rest)
	}
}

func newServer(addr string) (*server, error) {
	s := &server{addr: addr, latency: 40}
	for i := range s.conns {
		c, err := dial(addr)
		if err != nil {
			s.close()
			return nil, err
		}
		s.conns[i] = c
	}
	return s, nil
}

func (s *server) close() {
	for _, c := range s.conns {
		if c != nil {
			_ = c.udp.Close()
		}
	}
}

func (s *server) cost() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.latency * float64(1+s.inflight/50) * float64(int(1)<<min(s.streak, restAfter))
}

// exchange sends one question. If the answer does not fit in a datagram and
// cannot be had over TCP either, the result is still marked as truncated.
func (s *server) exchange(ctx context.Context, name string, qtype uint16, signed, unchecked bool, timeout time.Duration) (*dns.Msg, error) {
	s.mu.Lock()
	s.inflight++
	s.mu.Unlock()
	begin := time.Now()
	m, err := s.conns[rand.IntN(socketsPerServer)].exchange(ctx, name, qtype, signed, unchecked, timeout)
	if err == nil && m.Truncated {
		c := dns.Client{Net: "tcp", Timeout: timeout}
		req := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
		req.CheckingDisabled = unchecked
		if signed {
			req.SetEdns0(1232, true)
		}
		if full, _, tcpErr := c.ExchangeContext(ctx, req, s.addr); tcpErr == nil {
			m = full
		}
	}
	s.mu.Lock()
	s.inflight--
	s.mu.Unlock()
	if err != nil {
		if ctx.Err() == nil {
			s.failed(time.Now())
		}
		return nil, err
	}
	if m.Rcode == dns.RcodeRefused {
		return m, nil // counts as a failure, see Exchange
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.streak = 0
	s.answered = time.Now()
	s.latency = s.latency*0.9 + float64(time.Since(begin).Microseconds())/1000*0.1
	return m, nil
}

// conn multiplexes many outstanding queries over one connected UDP socket.
// Opening a socket for each query, as most tools do, costs several system
// calls per lookup and uses up ephemeral ports.
type conn struct {
	udp *net.UDPConn

	mu      sync.Mutex
	pending map[uint16]*waiter
}

type waiter struct {
	name  string
	qtype uint16
	reply chan *dns.Msg
}

var errTimeout = errors.New("query timed out")

func dial(addr string) (*conn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	u, err := net.DialUDP("udp", nil, ua)
	if err != nil {
		return nil, err
	}
	_ = u.SetReadBuffer(1 << 20) // best effort
	c := &conn{udp: u, pending: map[uint16]*waiter{}}
	go c.read()
	return c, nil
}

func (c *conn) read() {
	buf := make([]byte, 65535)
	for {
		n, err := c.udp.Read(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			// An ICMP "port unreachable" shows up here. The socket still
			// works, and the affected queries time out.
			time.Sleep(time.Millisecond)
			continue
		}
		m := new(dns.Msg)
		if m.Unpack(buf[:n]) != nil || !m.Response || len(m.Question) != 1 {
			continue
		}
		c.mu.Lock()
		w := c.pending[m.Id]
		// The question must match, or a late reply to an earlier query with
		// the same ID would be taken for this one.
		if w != nil && w.qtype == m.Question[0].Qtype && strings.EqualFold(w.name, m.Question[0].Name) {
			delete(c.pending, m.Id)
			w.reply <- m
		}
		c.mu.Unlock()
	}
}

func (c *conn) exchange(ctx context.Context, name string, qtype uint16, signed, unchecked bool, timeout time.Duration) (*dns.Msg, error) {
	req := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
	req.SetEdns0(1232, signed)
	req.CheckingDisabled = unchecked
	w := &waiter{name: req.Question[0].Name, qtype: qtype, reply: make(chan *dns.Msg, 1)}
	c.mu.Lock()
	if len(c.pending) >= 60000 {
		c.mu.Unlock()
		return nil, errors.New("too many outstanding queries")
	}
	id := uint16(rand.Uint32())
	for c.pending[id] != nil {
		id++
	}
	c.pending[id] = w
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.pending[id] == w {
			delete(c.pending, id)
		}
		c.mu.Unlock()
	}()
	req.Id = id
	b, err := req.Pack()
	if err != nil {
		return nil, err
	}
	if _, err := c.udp.Write(b); err != nil {
		return nil, err
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case m := <-w.reply:
		return m, nil
	case <-t.C:
		return nil, errTimeout
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

const labelChars = "abcdefghijklmnopqrstuvwxyz0123456789"

// Invent returns a name in zone that will not exist by accident.
func Invent(zone string) string { return randomLabel() + "." + zone }

// randomLabel returns a label that will not exist by accident.
func randomLabel() string {
	b := make([]byte, 14)
	for i := range b {
		b[i] = labelChars[rand.IntN(len(labelChars))]
	}
	b[0] = labelChars[rand.IntN(26)]
	return string(b)
}
