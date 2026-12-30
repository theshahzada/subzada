package resolve

import (
	"context"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
)

// The servers of a zone know more than a resolver tells: the original TTL of a
// record, where a resolver counts it down, and what is true now. They are the
// target's own though, and many of them limit how much one address may ask. So
// they are only asked with permission, slowly, and about names in doubt.
const (
	directServers = 3                     // addresses used per zone
	directLimit   = 200                   // queries per zone
	directPause   = 50 * time.Millisecond // between two queries to a zone
	directTimeout = 2 * time.Second       //
	directRest    = time.Second           // after a server refused, and four times as long each further time
	maxRefused    = 3                     // then it is left alone
	ttlProbes     = 3                     // invented names that must agree about the wildcard's TTL
)

// Direct says how the name servers of a zone may be asked.
type Direct struct {
	Allow func(ip string) bool // addresses that may be contacted
	Port  string               // "53" if empty
}

type authority struct {
	mu      sync.Mutex
	found   bool
	servers []*direct
	asked   int
	last    time.Time

	probed bool
	ttl    map[uint16]uint32 // of the wildcard's records, if all are the same
}

type direct struct {
	addr    string
	refused int
	until   time.Time
}

// Permit allows asking the name servers of the zones directly.
func (w *Wildcards) Permit(d Direct) {
	if d.Port == "" {
		d.Port = "53"
	}
	w.direct = &d
}

// authority returns what is known about the servers of the zone that holds the
// names directly below name.
func (w *Wildcards) authority(name string) *authority {
	z := w.zone(name)
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.auth == nil {
		z.auth = &authority{ttl: map[uint16]uint32{}}
	}
	return z.auth
}

// find looks up the name servers. It needs au.mu.
func (w *Wildcards) find(ctx context.Context, au *authority, zone string) {
	if au.found {
		return
	}
	var hosts []string
	for ; strings.Contains(zone, ".") && len(hosts) == 0 && ctx.Err() == nil; zone = names.Parent(zone) {
		for _, r := range w.pool.Records(ctx, zone, []uint16{dns.TypeNS}) {
			hosts = append(hosts, r.Value)
		}
	}
	for _, h := range hosts {
		// One address of each, because they are kept on different machines.
		for _, ip := range w.pool.Lookup(ctx, h, false).Addrs() {
			if len(au.servers) == directServers || !w.direct.Allow(ip) {
				continue
			}
			addr := net.JoinHostPort(ip, w.direct.Port)
			if !slices.ContainsFunc(au.servers, func(s *direct) bool { return s.addr == addr }) {
				au.servers = append(au.servers, &direct{addr: addr})
			}
			break
		}
	}
	au.found = ctx.Err() == nil
}

// ask sends one question to a server of the zone that is not avoided. It returns
// nil if there is no answer that can be relied on. It needs au.mu.
func (w *Wildcards) ask(ctx context.Context, au *authority, host string, qtype uint16, avoid ...string) (*dns.Msg, string) {
	for _, s := range au.servers {
		if slices.Contains(avoid, s.addr) || s.refused >= maxRefused || time.Now().Before(s.until) {
			continue
		}
		if au.asked >= directLimit {
			return nil, ""
		}
		select {
		case <-time.After(time.Until(au.last.Add(directPause))):
		case <-ctx.Done():
			return nil, ""
		}
		if w.pool.limiter.Wait(ctx) != nil {
			return nil, ""
		}
		au.asked++
		au.last = time.Now()
		w.pool.queries.Add(1)
		req := new(dns.Msg).SetQuestion(dns.Fqdn(host), qtype)
		req.RecursionDesired = false
		req.SetEdns0(1232, false)
		m, _, err := (&dns.Client{Timeout: directTimeout}).ExchangeContext(ctx, req, s.addr)
		if err == nil && m.Truncated {
			m, _, err = (&dns.Client{Net: "tcp", Timeout: directTimeout}).ExchangeContext(ctx, req, s.addr)
		}
		if err != nil || m.Rcode == dns.RcodeRefused || m.Rcode == dns.RcodeServerFailure {
			// Silence can be a limit as well.
			s.until = time.Now().Add(directRest << (2 * s.refused))
			s.refused++
			continue
		}
		if !m.Authoritative || m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError {
			continue // the name belongs to another zone
		}
		return m, s.addr
	}
	return nil, ""
}

// ttlOf returns the TTL of the records of host itself.
func ttlOf(m *dns.Msg, host string) (ttl uint32, kind uint16, ok bool) {
	if m == nil {
		return 0, 0, false
	}
	for _, rr := range m.Answer {
		if h := rr.Header(); strings.EqualFold(h.Name, dns.Fqdn(host)) && h.Rrtype != dns.TypeRRSIG {
			return h.Ttl, h.Rrtype, true
		}
	}
	return 0, 0, false
}

// ownTTL reports whether the records of host have another TTL than those that
// the wildcard of its zone gives to invented names. All records that come from
// one wildcard record share its TTL, so host then has its own.
func (w *Wildcards) ownTTL(ctx context.Context, host, zone string, a Answer) bool {
	if w.direct == nil {
		return false
	}
	qtype := dns.TypeA
	if len(a.A) == 0 && len(a.AAAA) > 0 {
		qtype = dns.TypeAAAA
	}
	au := w.authority(zone)
	au.mu.Lock()
	defer au.mu.Unlock()
	w.find(ctx, au, zone)
	if !au.probed {
		au.probed = true
		for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
			if usual, ok := w.wildcardTTL(ctx, au, zone, t); ok {
				au.ttl[t] = usual
			}
		}
	}
	usual, ok := au.ttl[qtype]
	if !ok {
		return false
	}
	m, from := w.ask(ctx, au, host, qtype)
	got, kind, ok := ttlOf(m, host)
	if !ok || got == usual {
		return false
	}
	// The servers must agree, and the wildcard must still be as it was.
	if len(au.servers) > 1 {
		m, _ = w.ask(ctx, au, host, qtype, from)
		if again, k, ok := ttlOf(m, host); !ok || again != got || k != kind {
			return false
		}
	}
	name := Invent(zone)
	m, _ = w.ask(ctx, au, name, qtype)
	now, _, ok := ttlOf(m, name)
	if ok && now != usual {
		delete(au.ttl, qtype) // it changes, so it says nothing
	}
	return ok && now == usual
}

func (w *Wildcards) wildcardTTL(ctx context.Context, au *authority, zone string, qtype uint16) (usual uint32, ok bool) {
	last := ""
	for i := range ttlProbes {
		name := Invent(zone)
		if len(name) > 253 {
			return 0, false
		}
		m, from := w.ask(ctx, au, name, qtype, last)
		if m == nil && last != "" { // there is only one server
			m, from = w.ask(ctx, au, name, qtype)
		}
		got, _, found := ttlOf(m, name)
		if !found || i > 0 && got != usual {
			return 0, false
		}
		usual, last = got, from
	}
	return usual, true
}

// Settle asks the servers of its zone about a host on which resolvers
// disagree. ok is false if they may not be asked or do not say.
func (w *Wildcards) Settle(ctx context.Context, host string, a Answer) (settled Answer, ok bool) {
	if w.direct == nil {
		return a, false
	}
	zone := names.Parent(host)
	au := w.authority(zone)
	au.mu.Lock()
	defer au.mu.Unlock()
	w.find(ctx, au, zone)
	m, _ := w.ask(ctx, au, host, dns.TypeA)
	if m == nil {
		return a, false
	}
	if gone, _ := absent(host, m); gone {
		return Answer{Status: model.Dead, from: a.from}, true
	}
	if a.Status != model.Dead {
		return a, len(m.Answer) > 0
	}
	b := Answer{from: a.from}
	b.read(host, m)
	if len(b.A) == 0 {
		return a, false // an alias or another type: only resolvers can follow it
	}
	b.Status = model.Live
	return b, true
}
