// Package testdns runs a small authoritative DNS server for tests. It supports
// wildcards, aliases, empty non-terminals, NSEC records and zone transfers.
package testdns

import (
	"math/rand/v2"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
)

// Server answers from a zone.
type Server struct {
	Addr string // "127.0.0.1:port", for UDP and TCP
	Port string

	// Transfer allows AXFR.
	Transfer atomic.Bool
	hook     atomic.Pointer[Hook]

	Queries atomic.Int64
	all     []dns.RR
	byName  map[string][]dns.RR
	nodes   map[string]bool // every existing name, empty non-terminals included
}

// Hook sees every query first. If it returns true, it has dealt with the query;
// not writing anything makes the client time out.
type Hook func(w dns.ResponseWriter, r *dns.Msg) bool

// SetHook installs h. It may be called while the server is running.
func (s *Server) SetHook(h Hook) { s.hook.Store(&h) }

// Start serves zone, which has the usual zone file syntax, until the test ends.
func Start(t testing.TB, zone string, configure ...func(*Server)) *Server {
	t.Helper()
	s := &Server{byName: map[string][]dns.RR{}, nodes: map[string]bool{}}
	p := dns.NewZoneParser(strings.NewReader("$TTL 60\n"+zone), ".", "")
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		n := strings.ToLower(rr.Header().Name)
		s.all = append(s.all, rr)
		s.byName[n] = append(s.byName[n], rr)
		for i, end := 0, false; !end; i, end = dns.NextLabel(n, i) {
			s.nodes[n[i:]] = true
		}
	}
	if err := p.Err(); err != nil {
		t.Fatal(err)
	}
	for _, c := range configure {
		c(s)
	}
	pc, l := listen(t)
	s.Addr = pc.LocalAddr().String()
	_, s.Port, _ = net.SplitHostPort(s.Addr)
	for _, srv := range []*dns.Server{{PacketConn: pc, Handler: s}, {Listener: l, Handler: s}} {
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = srv.ActivateAndServe() }()
		<-ready
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	return s
}

// listen opens the same port for UDP and TCP. Windows reserves blocks of more
// than a hundred ports for one of the two and hands out free ports in order, so
// asking the system for the next one can fail many times. Random ports do not.
func listen(t testing.TB) (net.PacketConn, net.Listener) {
	t.Helper()
	var last error
	for range 100 {
		addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(20000+rand.IntN(40000)))
		l, err := net.Listen("tcp", addr)
		if err != nil {
			last = err
			continue
		}
		pc, err := net.ListenPacket("udp", addr)
		if err == nil {
			return pc, l
		}
		last = err
		_ = l.Close()
	}
	t.Fatal(last)
	return nil, nil
}

// ServeDNS implements dns.Handler.
func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	s.Queries.Add(1)
	if h := s.hook.Load(); h != nil && (*h)(w, r) {
		return
	}
	q := r.Question[0]
	m := new(dns.Msg).SetReply(r)
	if q.Qtype == dns.TypeAXFR {
		if !s.Transfer.Load() {
			m.Rcode = dns.RcodeRefused
			_ = w.WriteMsg(m)
			return
		}
		ch := make(chan *dns.Envelope, 1)
		soa := s.all[0] // a transfer starts and ends with the SOA record
		ch <- &dns.Envelope{RR: append(append([]dns.RR{}, s.all...), soa)}
		close(ch)
		_ = new(dns.Transfer).Out(w, r, ch)
		return
	}
	name := strings.ToLower(q.Name)
	for range 10 {
		rrs, exists := s.find(name)
		if !exists {
			m.Rcode = dns.RcodeNameError
			break
		}
		alias := ""
		for _, rr := range rrs {
			c, isAlias := rr.(*dns.CNAME)
			if rr.Header().Rrtype != q.Qtype && !isAlias {
				continue
			}
			rr = dns.Copy(rr)
			rr.Header().Name = name
			if name == strings.ToLower(q.Name) {
				rr.Header().Name = q.Name
			}
			m.Answer = append(m.Answer, rr)
			if isAlias && q.Qtype != dns.TypeCNAME {
				alias = strings.ToLower(c.Target)
			}
		}
		if alias == "" {
			break
		}
		name = alias
	}
	_ = w.WriteMsg(m)
}

// find returns the records of name, or those of the closest wildcard.
func (s *Server) find(name string) (rrs []dns.RR, exists bool) {
	if rrs, ok := s.byName[name]; ok {
		return rrs, true
	}
	if s.nodes[name] {
		return nil, true
	}
	for i, end := dns.NextLabel(name, 0); !end; i, end = dns.NextLabel(name, i) {
		if rrs, ok := s.byName["*."+name[i:]]; ok {
			return rrs, true
		}
		if s.nodes[name[i:]] {
			return nil, false // a closer name exists, so no wildcard above applies
		}
	}
	return nil, false
}
