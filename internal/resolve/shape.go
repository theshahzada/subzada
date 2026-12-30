package resolve

import (
	"context"
	"strings"

	"github.com/miekg/dns"
)

// A name with a record of its own takes nothing from the wildcard (RFC 4592).
// So it is real if it has a type of record that invented names lack, or lacks
// one that they have. In a signed zone the signature even tells directly how
// long the name of the original record is (RFC 4034, section 3.1.3). Neither
// depends on addresses, which helps when a load balancer gives every invented
// name a fixed one.

// shapeTypes are the types that are compared.
var shapeTypes = []uint16{dns.TypeAAAA, dns.TypeTXT, dns.TypeMX}

// shapeProbes is how many invented names have to agree about the wildcard.
const shapeProbes = 3

// shapeTries is how many names of a zone are compared by type without finding a
// single real one, before that is given up there. Certificates can list
// thousands of invented names.
const shapeTries = 60

// shape describes the answers for invented names of a zone.
type shape struct {
	known  bool
	signed bool // signatures show that a wildcard answered
	// has says for each type whether invented names have it. Types about which
	// they differ, or which could not be asked for, are missing.
	has   map[uint16]bool
	tries int // since the last real host
}

// origin is what a signature says about the record behind an answer.
type origin int

const (
	unsigned origin = iota
	fromWildcard
	ofItsOwn
)

// OwnRecord reports whether host, whose answer a looks like that of its zone's
// wildcard, has a record of its own nevertheless. false means that nothing
// shows it. Comparing types takes several queries, so it is only done if
// thorough is set.
func (w *Wildcards) OwnRecord(ctx context.Context, host, zoneName string, a Answer, thorough bool) bool {
	z := w.zone(zoneName)
	z.mu.Lock()
	if !z.shape.known && z.wildcard {
		z.shape = w.shapeOf(ctx, zoneName)
	}
	if thorough {
		z.shape.tries++
	}
	sh := z.shape
	z.mu.Unlock()
	if sh.signed {
		first, s := w.origin(ctx, host)
		switch first {
		case ofItsOwn:
			second, _ := w.origin(ctx, host, s)
			return second == ofItsOwn
		case fromWildcard:
			return false
		}
	}
	if !thorough {
		return false
	}
	return w.ownTypes(ctx, host, z, sh, a) || w.ownTTL(ctx, host, zoneName, a)
}

func (w *Wildcards) ownTypes(ctx context.Context, host string, z *zone, sh shape, a Answer) bool {
	if sh.tries > shapeTries || len(a.CNAME) > 0 { // other types come from the alias's target
		return false
	}
	for _, t := range shapeTypes {
		usual, ok := sh.has[t]
		if !ok {
			continue
		}
		if got, s, ok := w.has(ctx, host, t); ok && got != usual {
			// One resolver may filter or invent this type.
			if again, _, ok := w.has(ctx, host, t, s); ok && again == got {
				z.mu.Lock()
				z.shape.tries = 0
				z.mu.Unlock()
				return true
			}
		}
	}
	return false
}

func (w *Wildcards) shapeOf(ctx context.Context, zoneName string) shape {
	sh := shape{signed: true, has: map[uint16]bool{}}
	unclear := map[uint16]bool{}
	for i := range shapeProbes {
		host := randomLabel() + "." + zoneName
		if len(host) > 253 {
			return shape{known: true}
		}
		if sh.signed {
			o, _ := w.origin(ctx, host)
			sh.signed = o == fromWildcard
		}
		for _, t := range shapeTypes {
			got, _, ok := w.has(ctx, host, t)
			if !ok || i > 0 && got != sh.has[t] {
				unclear[t] = true
			}
			sh.has[t] = got
		}
	}
	for t := range unclear {
		delete(sh.has, t)
	}
	sh.known = ctx.Err() == nil
	return sh
}

// has reports whether host has a record of type t. ok is false if that could
// not be found out.
func (w *Wildcards) has(ctx context.Context, host string, t uint16, avoid ...*server) (has bool, from *server, ok bool) {
	m, s, err := w.pool.Exchange(ctx, host, t, avoid...)
	if err != nil || m.Rcode != dns.RcodeSuccess {
		return false, s, false
	}
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == t {
			return true, s, true
		}
	}
	return false, s, true
}

// origin reads the signature of host's address or alias.
func (w *Wildcards) origin(ctx context.Context, host string, avoid ...*server) (origin, *server) {
	m, s, err := w.pool.ExchangeSigned(ctx, host, dns.TypeA, avoid...)
	if err != nil {
		return unsigned, s
	}
	for _, rr := range m.Answer {
		sig, ok := rr.(*dns.RRSIG)
		if !ok || !strings.EqualFold(sig.Hdr.Name, dns.Fqdn(host)) || sig.TypeCovered != dns.TypeA && sig.TypeCovered != dns.TypeCNAME {
			continue
		}
		if int(sig.Labels) < dns.CountLabel(sig.Hdr.Name) {
			return fromWildcard, s
		}
		return ofItsOwn, s
	}
	return unsigned, s
}
