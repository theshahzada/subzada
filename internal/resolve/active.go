package resolve

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/names"
)

// Services are the SRV names checked in active mode.
var Services = []string{
	"_ldap._tcp", "_kerberos._tcp", "_kerberos._udp", "_kpasswd._tcp", "_gc._tcp", "_autodiscover._tcp",
	"_sip._tcp", "_sip._udp", "_sips._tcp", "_sip._tls", "_sipfederationtls._tcp", "_h323cs._tcp",
	"_xmpp-client._tcp", "_xmpp-server._tcp", "_jabber._tcp", "_matrix._tcp", "_matrix-fed._tcp",
	"_smtp._tcp", "_submission._tcp", "_submissions._tcp", "_imap._tcp", "_imaps._tcp", "_pop3s._tcp", "_jmap._tcp",
	"_caldav._tcp", "_caldavs._tcp", "_carddav._tcp", "_carddavs._tcp",
	"_http._tcp", "_https._tcp", "_ntp._udp", "_stun._udp", "_turn._udp", "_minecraft._tcp",
	"_vlmcs._tcp", "_etcd-server._tcp", "_etcd-client._tcp", "_mongodb._tcp", "_puppet._tcp", "_collab-edge._tls",
}

// maxSPFLookups is the limit of RFC 7208 for the DNS lookups of one SPF check.
const maxSPFLookups = 10

// MailPolicy returns the text of the mail policy records of root that name
// hosts: its SPF record and the SPF records it includes or redirects to
// within root, and its DMARC record. When root publishes an MTA-STS policy,
// the policy host is returned as well.
func (p *Pool) MailPolicy(ctx context.Context, root string) (texts, hosts []string) {
	queue, seen := []string{root}, map[string]bool{}
	for lookups := 0; len(queue) > 0 && lookups < maxSPFLookups && ctx.Err() == nil; lookups++ {
		d := queue[0]
		queue = queue[1:]
		if seen[d] {
			continue
		}
		seen[d] = true
		for _, r := range p.Records(ctx, d, []uint16{dns.TypeTXT}) {
			if !strings.HasPrefix(strings.ToLower(r.Value), "v=spf1") {
				continue
			}
			texts = append(texts, r.Value)
			for f := range strings.FieldsSeq(r.Value) {
				f = strings.ToLower(f)
				_, target, ok := strings.Cut(f, "include:")
				if !ok {
					_, target, ok = strings.Cut(f, "redirect=")
				}
				if target = strings.TrimSuffix(target, "."); ok && names.Under(target, root) && !seen[target] {
					queue = append(queue, target)
				}
			}
		}
	}
	for _, r := range p.Records(ctx, "_dmarc."+root, []uint16{dns.TypeTXT}) {
		if strings.HasPrefix(strings.ToLower(r.Value), "v=dmarc1") {
			texts = append(texts, r.Value)
		}
	}
	for _, r := range p.Records(ctx, "_mta-sts."+root, []uint16{dns.TypeTXT}) {
		if strings.HasPrefix(strings.ToLower(r.Value), "v=stsv1") {
			hosts = append(hosts, "mta-sts."+root)
			break
		}
	}
	return texts, hosts
}

// Transfer attempts a zone transfer of zone from each of its name servers and
// returns every owner name and host target received. port is normally "53".
// allow says which addresses may be contacted, because the owner of the zone
// can name any address as a server, also one in the network of the user.
func (p *Pool) Transfer(ctx context.Context, zone string, servers []string, port string, allow func(ip string) bool) (found []string, from string) {
	for _, ns := range servers {
		ips := []string{ns}
		if net.ParseIP(ns) == nil {
			ips = p.Lookup(ctx, ns, false).Addrs()
		}
		for _, ip := range ips {
			if ctx.Err() != nil {
				return nil, ""
			}
			if !allow(ip) {
				continue
			}
			if got := transfer(ctx, zone, net.JoinHostPort(ip, port)); len(got) > 0 {
				return got, ns
			}
		}
	}
	return nil, ""
}

// A hostile server could send a zone that never ends.
var (
	maxTransfer     = 500_000 // names
	maxTransferTime = 3 * time.Minute
)

func transfer(ctx context.Context, zone, addr string) []string {
	ctx, cancel := context.WithTimeout(ctx, maxTransferTime)
	defer cancel()
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	t := dns.Transfer{Conn: &dns.Conn{Conn: c}, ReadTimeout: 10 * time.Second}
	ch, err := t.In(new(dns.Msg).SetAxfr(dns.Fqdn(zone)), addr)
	if err != nil {
		return nil
	}
	var out []string
	for env := range ch {
		if env.Error != nil {
			continue
		}
		if len(out) >= maxTransfer {
			_ = c.Close() // ends the loop
			continue
		}
		for _, rr := range env.RR {
			out = append(out, clean(rr.Header().Name))
			switch r := rr.(type) {
			case *dns.CNAME:
				out = append(out, clean(r.Target))
			case *dns.MX:
				out = append(out, clean(r.Mx))
			case *dns.NS:
				out = append(out, clean(r.Ns))
			case *dns.SRV:
				out = append(out, clean(r.Target))
			}
		}
	}
	return out
}

// WalkNSEC lists a DNSSEC-signed zone by following its NSEC chain. It stops
// quietly for unsigned zones, for NSEC3, and for servers that make up NSEC
// records on the fly.
func (p *Pool) WalkNSEC(ctx context.Context, zone string, limit int) []string {
	var out []string
	seen := map[string]bool{}
	cur := zone
	for len(out) < limit {
		m, _, err := p.Exchange(ctx, cur, dns.TypeNSEC)
		if err != nil {
			return out
		}
		next := ""
		for _, rr := range m.Answer {
			if n, ok := rr.(*dns.NSEC); ok && clean(n.Hdr.Name) == cur {
				next = clean(n.NextDomain)
			}
		}
		// Synthesized "black lies" point to \000.name.
		if next == "" || next == zone || seen[next] || strings.Contains(next, `\000`) || !names.Under(next, zone) {
			return out
		}
		seen[next] = true
		out = append(out, next)
		cur = next
	}
	return out
}

// SRV looks up the common service names of zone and returns the service names
// that exist and the hosts they point to.
func (p *Pool) SRV(ctx context.Context, zone string) (services, targets []string) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 10)
	for _, s := range Services {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			name := s + "." + zone
			m, _, err := p.Exchange(ctx, name, dns.TypeSRV)
			if err != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			for _, rr := range m.Answer {
				if r, ok := rr.(*dns.SRV); ok && r.Target != "." {
					services = append(services, name)
					targets = append(targets, clean(r.Target))
				}
			}
		})
	}
	wg.Wait()
	return services, targets
}
