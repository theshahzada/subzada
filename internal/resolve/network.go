package resolve

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/model"
)

// Networks finds out which network announces an address. It asks the DNS zones
// that Team Cymru runs for this purpose, https://www.team-cymru.com/ip-asn-mapping,
// at most once for each /24 or /48, because smaller ranges are not routed.
type Networks struct {
	pool *Pool
	mu   sync.Mutex
	nets map[netip.Prefix]*netEntry
	name map[int]*nameEntry
}

type netEntry struct {
	once sync.Once
	net  *model.Network
}

type nameEntry struct {
	once sync.Once
	name string
}

// NewNetworks returns a lookup with an empty cache.
func NewNetworks(p *Pool) *Networks {
	return &Networks{pool: p, nets: map[netip.Prefix]*netEntry{}, name: map[int]*nameEntry{}}
}

// Lookup returns the network of addr, or nil when it is unknown.
func (n *Networks) Lookup(ctx context.Context, addr string) *model.Network {
	ip, err := netip.ParseAddr(addr)
	if err != nil {
		return nil
	}
	ip = ip.Unmap()
	bits := 24
	if ip.Is6() {
		bits = 48
	}
	key, _ := ip.Prefix(bits)
	n.mu.Lock()
	e := n.nets[key]
	if e == nil {
		e = &netEntry{}
		n.nets[key] = e
	}
	n.mu.Unlock()
	e.once.Do(func() { e.net = n.origin(ctx, ip) })
	return e.net
}

func (n *Networks) origin(ctx context.Context, ip netip.Addr) *model.Network {
	rev, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return nil
	}
	q := strings.TrimSuffix(rev, "in-addr.arpa.") + "origin.asn.cymru.com"
	if ip.Is6() {
		q = strings.TrimSuffix(rev, "ip6.arpa.") + "origin6.asn.cymru.com"
	}
	var best *model.Network
	longest := -1
	for _, r := range n.pool.Records(ctx, q, []uint16{dns.TypeTXT}) {
		f := fields(r.Value)
		if len(f) < 3 {
			continue
		}
		// A prefix announced by several networks lists them all.
		first, _, _ := strings.Cut(f[0], " ")
		asn, err := strconv.Atoi(first)
		p, err2 := netip.ParsePrefix(f[1])
		if err == nil && err2 == nil && p.Bits() > longest {
			best, longest = &model.Network{ASN: asn, Prefix: f[1], Country: f[2]}, p.Bits()
		}
	}
	if best != nil {
		best.Name = n.asName(ctx, best.ASN)
	}
	return best
}

func (n *Networks) asName(ctx context.Context, asn int) string {
	n.mu.Lock()
	e := n.name[asn]
	if e == nil {
		e = &nameEntry{}
		n.name[asn] = e
	}
	n.mu.Unlock()
	e.once.Do(func() {
		for _, r := range n.pool.Records(ctx, "AS"+strconv.Itoa(asn)+".asn.cymru.com", []uint16{dns.TypeTXT}) {
			if f := fields(r.Value); len(f) >= 5 {
				e.name = f[4]
				if i := strings.LastIndex(e.name, ", "); i > 0 && len(e.name)-i == 4 { // the country again
					e.name = e.name[:i]
				}
			}
		}
	})
	return e.name
}

func fields(s string) []string {
	f := strings.Split(strings.Trim(s, `"`), "|")
	for i := range f {
		f[i] = strings.TrimSpace(f[i])
	}
	return f
}

// Reverse returns the names that addr points back to.
func (p *Pool) Reverse(ctx context.Context, addr string) []string {
	rev, err := dns.ReverseAddr(addr)
	if err != nil {
		return nil
	}
	m, _, err := p.Exchange(ctx, rev, dns.TypePTR)
	if err != nil {
		return nil
	}
	var out []string
	for _, rr := range m.Answer {
		// Ranges smaller than a /24 are delegated with aliases (RFC 2317), so the
		// record can belong to another name than the one that was asked for.
		if r, ok := rr.(*dns.PTR); ok {
			out = append(out, clean(r.Ptr))
		}
	}
	return out
}
