package resolve

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/model"
)

// Answer is the outcome of resolving one host.
type Answer struct {
	Status model.Status
	A      []string
	AAAA   []string
	CNAME  []string // the alias chain, in order

	from     *server
	seconded bool
}

// Seconded reports whether a second resolver said, while it was asked for the
// IPv6 address, that the name exists.
func (a Answer) Seconded() bool { return a.seconded }

// Resolver returns the address of the resolver that gave the answer.
func (a Answer) Resolver() string {
	if a.from == nil {
		return ""
	}
	return a.from.addr
}

// Addrs returns all addresses, IPv4 first.
func (a Answer) Addrs() []string { return slices.Concat(a.A, a.AAAA) }

// Lookup resolves the addresses of host. The IPv6 address of a host that has
// an IPv4 address is only requested when full is set, so guessing names costs
// a single query each.
func (p *Pool) Lookup(ctx context.Context, host string, full bool) Answer {
	return p.lookup(ctx, host, full)
}

func (p *Pool) lookup(ctx context.Context, host string, full bool, avoid ...*server) Answer {
	m, s, err := p.Exchange(ctx, host, dns.TypeA, avoid...)
	if err != nil {
		return Answer{Status: model.Failed}
	}
	a := Answer{from: s}
	a.read(host, m)
	if m.Rcode == dns.RcodeNameError {
		a.Status = model.Dead
		if len(a.CNAME) > 0 {
			a.Status = model.Dangling
		}
		return a
	}
	if len(a.A) == 0 || full {
		// Another resolver gives a second opinion about the name for free: one
		// that does not exist has no record of any type.
		// If there is no address so far, the signed denial tells whether there is a name.
		if m6, s6, err := p.ask(ctx, host, dns.TypeAAAA, len(a.A) == 0, append(slices.Clone(avoid), s)); err == nil {
			a.read(host, m6)
			a.seconded = s6 != s && m6.Rcode == dns.RcodeSuccess
			if gone, _ := absent(host, m6); gone && m6.Rcode == dns.RcodeSuccess && len(a.A)+len(a.CNAME) == 0 {
				a.Status = model.Dead
				return a
			}
		} else if len(a.A) == 0 {
			a.Status = model.Failed
			return a
		}
	}
	a.Status = model.NoAddress
	if len(a.A)+len(a.AAAA) > 0 {
		a.Status = model.Live
	}
	return a
}

// denies reports whether a says that a name does not exist: the host itself, or
// what it is an alias of.
func (a Answer) denies() bool { return a.Status == model.Dead || a.Status == model.Dangling }

// Vote asks a second resolver whether host exists and, if the two disagree, a
// third one that decides. One lying, filtering or stale resolver would
// otherwise hide real hosts or invent some. disputed says that they disagreed.
// Resolvers that keep losing votes are not used any more.
func (p *Pool) Vote(ctx context.Context, host string, a Answer, full bool) (winner Answer, disputed bool) {
	winner, disputed, _ = p.vote(ctx, host, a, full)
	return winner, disputed
}

func (p *Pool) vote(ctx context.Context, host string, a Answer, full bool) (winner Answer, disputed, decided bool) {
	if len(p.servers) < 2 || a.from == nil {
		return a, false, true
	}
	b := p.lookup(ctx, host, full, a.from)
	if b.Status == model.Failed || b.from == a.from || a.denies() == b.denies() {
		return a, false, true
	}
	c := p.lookup(ctx, host, full, a.from, b.from)
	if c.Status == model.Failed || c.from == a.from || c.from == b.from {
		// Nobody can decide. An answer with records is harder to get by
		// accident than a denial.
		if a.denies() {
			return b, true, false
		}
		return a, true, false
	}
	if c.denies() == a.denies() {
		p.voted(b.from, a.from, c.from)
		return a, true, true
	}
	p.voted(a.from, b.from, c.from)
	return b, true, true
}

// Confirm reports whether other resolvers agree with a, which is stricter than
// Vote: if they disagree and nobody can decide, it is not confirmed. An
// unanswered confirmation keeps the first answer.
func (p *Pool) Confirm(ctx context.Context, host string, a Answer) bool {
	w, _, decided := p.vote(ctx, host, a, false)
	return decided && w.denies() == a.denies()
}

// enoughProofs is how many resolvers have to show the zone's own signed denial.
// One could claim falsely that it checked the signature.
const enoughProofs = 2

// Gone reports whether n different resolvers say that name does not exist, or
// two with a proof, and thus that nothing exists below it. Only a clear answer counts: a missing one,
// or an alias to something that is gone, proves nothing about name.
func (p *Pool) Gone(ctx context.Context, name string, n int) bool {
	if len(p.servers) < 2 {
		return false
	}
	var asked []*server
	proofs := 0
	for range min(n, len(p.servers)) {
		m, s, err := p.ExchangeSigned(ctx, name, dns.TypeA, asked...)
		if err != nil || slices.Contains(asked, s) {
			return false
		}
		gone, proven := absent(name, m)
		if !gone {
			return false
		}
		if proven {
			if proofs++; proofs == enoughProofs {
				return true
			}
		}
		asked = append(asked, s)
	}
	return true
}

// A resolver is dropped when it lost this many votes and many more than it won.
const (
	maxLost   = 5
	lostRatio = 3
)

func (p *Pool) voted(loser *server, winners ...*server) {
	for _, s := range winners {
		s.mu.Lock()
		s.won++
		s.mu.Unlock()
	}
	loser.mu.Lock()
	loser.lost++
	drop := loser.lost >= maxLost && loser.lost > lostRatio*loser.won
	loser.mu.Unlock()
	if drop {
		p.drop(loser)
	}
}

func (p *Pool) drop(s *server) {
	p.trust.Lock()
	defer p.trust.Unlock()
	if len(p.servers)-len(p.distrusted) <= 2 || slices.Contains(p.distrusted, s.addr) {
		return // two are needed to notice the next liar
	}
	s.mu.Lock()
	s.distrusted = true
	s.mu.Unlock()
	p.distrusted = append(p.distrusted, s.addr)
}

// maxDenied is how many hosts a resolver may deny in all audits. A single one
// can be too new for its cache.
const maxDenied = 1

// Audit asks every resolver about hosts that are known to exist, and stops
// using those that deny several which others confirm. Guesses need this: most
// of them do not exist, so that a wrong denial would go unnoticed.
func (p *Pool) Audit(ctx context.Context, hosts []string) {
	if len(p.servers) < 3 || len(hosts) == 0 {
		return
	}
	denied := make([][]bool, len(p.servers))
	confirmed := make([]atomic.Int64, len(hosts))
	var wg sync.WaitGroup
	for i, s := range p.servers {
		denied[i] = make([]bool, len(hosts))
		s.mu.Lock()
		skip := s.distrusted || s.streak >= restAfter
		s.mu.Unlock()
		if skip {
			continue
		}
		wg.Go(func() {
			for j, h := range hosts {
				if p.limiter.Wait(ctx) != nil {
					return
				}
				p.queries.Add(1)
				m, err := s.exchange(ctx, h, dns.TypeA, false, false, p.cfg.Timeout)
				if err != nil {
					p.timeouts.Add(1)
					continue
				}
				denied[i][j] = m.Rcode == dns.RcodeNameError
				if m.Rcode == dns.RcodeSuccess {
					confirmed[j].Add(1)
				}
			}
		})
	}
	wg.Wait()
	for i, s := range p.servers {
		n := 0
		for j := range hosts {
			if denied[i][j] && confirmed[j].Load() >= 2 {
				n++
			}
		}
		s.mu.Lock()
		s.hidden += n
		n = s.hidden
		s.mu.Unlock()
		if n > maxDenied {
			p.drop(s)
		}
	}
}

// Distrusted returns the resolvers that were dropped because others kept
// contradicting them.
func (p *Pool) Distrusted() []string {
	p.trust.Lock()
	defer p.trust.Unlock()
	return slices.Clone(p.distrusted)
}

// read collects the alias chain of host and the addresses at its end.
func (a *Answer) read(host string, m *dns.Msg) {
	owner := dns.Fqdn(host)
	add := func(l *[]string, v string) {
		if !slices.Contains(*l, v) {
			*l = append(*l, v)
		}
	}
	// Servers may list the chain in any order, so follow it by owner name.
	for range 16 {
		next := ""
		for _, rr := range m.Answer {
			if c, ok := rr.(*dns.CNAME); ok && strings.EqualFold(c.Hdr.Name, owner) {
				next = c.Target
			}
		}
		if next == "" {
			break
		}
		add(&a.CNAME, clean(next))
		owner = next
	}
	for _, rr := range m.Answer {
		if !strings.EqualFold(rr.Header().Name, owner) {
			continue
		}
		switch r := rr.(type) {
		case *dns.A:
			add(&a.A, r.A.String())
		case *dns.AAAA:
			add(&a.AAAA, r.AAAA.String())
		}
	}
	slices.Sort(a.A)
	slices.Sort(a.AAAA)
}

func clean(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// ApexTypes are the record types collected for a root domain, and for every
// host when full record collection is on.
var ApexTypes = []uint16{dns.TypeNS, dns.TypeMX, dns.TypeTXT, dns.TypeSOA, dns.TypeCAA}

// Records fetches the given record types of name.
func (p *Pool) Records(ctx context.Context, name string, types []uint16) []model.Record {
	var out []model.Record
	for _, t := range types {
		m, _, err := p.Exchange(ctx, name, t)
		if err != nil {
			continue
		}
		for _, rr := range m.Answer {
			if rr.Header().Rrtype == t && strings.EqualFold(rr.Header().Name, dns.Fqdn(name)) {
				out = append(out, model.Record{Type: dns.TypeToString[t], Value: recordValue(rr), TTL: rr.Header().Ttl})
			}
		}
	}
	return out
}

func recordValue(rr dns.RR) string {
	switch r := rr.(type) {
	case *dns.NS:
		return clean(r.Ns)
	case *dns.MX:
		return fmt.Sprintf("%d %s", r.Preference, clean(r.Mx))
	case *dns.TXT:
		return strings.Join(r.Txt, "")
	case *dns.SRV:
		return fmt.Sprintf("%d %d %d %s", r.Priority, r.Weight, r.Port, clean(r.Target))
	case *dns.CNAME:
		return clean(r.Target)
	}
	return strings.TrimPrefix(rr.String(), rr.Header().String())
}
