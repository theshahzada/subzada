package resolve

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/testdns"
)

func rr(t *testing.T, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAbsent(t *testing.T) {
	for _, c := range []struct {
		about, name string
		rcode       int
		ad          bool
		record      string
		gone, proof bool
	}{
		{"plain denial", "x.example.com", dns.RcodeNameError, false, "example.com. 60 IN SOA ns. a. 1 1 1 1 1", true, false},
		{"in the gap", "m.example.com", dns.RcodeNameError, true, "c.example.com. 60 IN NSEC p.example.com. A", true, true},
		{"in the gap, but nobody checked", "m.example.com", dns.RcodeNameError, false, "c.example.com. 60 IN NSEC p.example.com. A", true, false},
		{"another gap", "z.example.com", dns.RcodeNameError, true, "c.example.com. 60 IN NSEC p.example.com. A", true, false},
		{"last gap", "z.example.com", dns.RcodeNameError, true, "p.example.com. 60 IN NSEC example.com. A", true, true},
		{"last gap of another zone", "z.example.net", dns.RcodeNameError, true, "p.example.com. 60 IN NSEC example.com. A", true, false},
		{"minimal gap", "m.example.com", dns.RcodeNameError, true, `l\255.example.com. 60 IN NSEC m\000.example.com. A`, true, true},
		{"made up on the fly", "m.example.com", dns.RcodeSuccess, true, `m.example.com. 60 IN NSEC \000.m.example.com. RRSIG NSEC TYPE128`, true, true},
		{"exists without a record", "m.example.com", dns.RcodeSuccess, true, `m.example.com. 60 IN NSEC \000.m.example.com. RRSIG NSEC`, false, false},
		{"has other records", "m.example.com", dns.RcodeSuccess, true, `m.example.com. 60 IN NSEC \000.m.example.com. TXT RRSIG NSEC`, false, false},
		{"about another name", "m.example.com", dns.RcodeSuccess, true, `n.example.com. 60 IN NSEC \000.n.example.com. RRSIG NSEC TYPE128`, false, false},
	} {
		m := &dns.Msg{Ns: []dns.RR{rr(t, c.record)}}
		m.Rcode, m.AuthenticatedData = c.rcode, c.ad
		if gone, proof := absent(c.name, m); gone != c.gone || proof != c.proof {
			t.Errorf("%s: %v %v, want %v %v", c.about, gone, proof, c.gone, c.proof)
		}
	}
	// NSEC3: the record covers a name above, or belongs to another range.
	h := func(n string) string { return dns.HashName(n, dns.SHA1, 0, "") }
	below := h("gone.example.com.")
	first, last := below[:len(below)-1]+"0", below[:len(below)-1]+"V"
	m := &dns.Msg{Ns: []dns.RR{rr(t, first+".example.com. 60 IN NSEC3 1 0 0 - "+last+" A")}}
	m.Rcode, m.AuthenticatedData = dns.RcodeNameError, true
	if below > first && below < last {
		if _, proof := absent("a.b.gone.example.com", m); !proof {
			t.Error("NSEC3 above the name does not count")
		}
	}
	if _, proof := absent("www.example.com", m); proof {
		t.Error("NSEC3 of another range counts")
	}
}

// The example of RFC 4034, section 6.1.
func TestOrder(t *testing.T) {
	l := []string{"example.", "a.example.", "yljkjljk.a.example.", "Z.a.example.", "zABC.a.EXAMPLE.", "z.example.", `\001.z.example.`, "*.z.example.", `\200.z.example.`}
	for i := range l {
		for j := range l {
			if got := order(dns.CanonicalName(l[i]), dns.CanonicalName(l[j])); (got < 0) != (i < j) || (got > 0) != (i > j) {
				t.Errorf("order(%s, %s) = %d", l[i], l[j], got)
			}
		}
	}
}

// compact answers like Cloudflare for signed zones: a name that does not exist
// looks as if it had no address, unless signatures are asked for.
func compact(s *testdns.Server, exists func(string) bool) testdns.Hook {
	return func(w dns.ResponseWriter, r *dns.Msg) bool {
		q := r.Question[0]
		if exists(strings.ToLower(q.Name)) {
			return false
		}
		m := new(dns.Msg).SetReply(r)
		m.AuthenticatedData = true
		if o := r.IsEdns0(); o != nil && o.Do() {
			m.Ns = []dns.RR{&dns.NSEC{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 60},
				NextDomain: `\000.` + q.Name, TypeBitMap: []uint16{dns.TypeRRSIG, dns.TypeNSEC, typeNXNAME}}}
		}
		_ = w.WriteMsg(m)
		return true
	}
}

func TestDenialMadeUpOnTheFly(t *testing.T) {
	var l []*testdns.Server
	for range 3 {
		s := testdns.Start(t, "example.com. SOA ns. a. 1 1 1 1 1\nwww.example.com. A 192.0.2.1\nhost.empty.example.com. A 192.0.2.2\n")
		s.SetHook(compact(s, func(n string) bool {
			return n == "www.example.com." || n == "example.com." || strings.HasSuffix(n, "empty.example.com.")
		}))
		l = append(l, s)
	}
	p := pool(t, Config{}, l...)
	a := p.Lookup(t.Context(), "nothing.example.com", true)
	if n, _ := p.Counters(); a.Status != model.Dead || !a.Seconded() || n != 2 {
		t.Errorf("nothing: %v, seconded %v, %d queries", a.Status, a.Seconded(), n)
	}
	if a := p.Lookup(t.Context(), "empty.example.com", true); a.Status != model.NoAddress {
		t.Errorf("empty: %v", a.Status)
	}
	if a := p.Lookup(t.Context(), "www.example.com", true); a.Status != model.Live {
		t.Errorf("www: %v", a.Status)
	}
	if w := NewWildcards(p); w.NoData(t.Context(), "example.com") {
		t.Error("the zone counts as one in which every name exists")
	}
	before, _ := p.Counters()
	gone := p.Gone(t.Context(), "nothing.example.com", 3)
	if n, _ := p.Counters(); !gone || n-before != enoughProofs {
		t.Errorf("gone %v after %d queries", gone, n-before)
	}
	if p.Gone(t.Context(), "empty.example.com", 3) {
		t.Error("the empty name counts as gone")
	}
}

const ttlZone = `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
example.com. NS ns1.example.com.
example.com. NS ns2.example.com.
ns1.example.com. A 127.0.0.1
ns2.example.com. A 127.0.0.1
*.example.com. 300 A 192.0.2.1
own.example.com. 3600 A 192.0.2.1
same.example.com. 300 A 192.0.2.1
`

func TestOwnTTL(t *testing.T) {
	auth := testdns.Start(t, ttlZone)
	var refuse, vary atomic.Bool
	var direct, count atomic.Int64
	auth.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
		m := new(dns.Msg).SetReply(r)
		if r.RecursionDesired {
			t.Error("a server of the zone was asked for recursion")
		}
		direct.Add(1)
		if refuse.Load() {
			m.Rcode = dns.RcodeRefused
			_ = w.WriteMsg(m)
			return true
		}
		m.Authoritative = true
		if r.Question[0].Qtype != dns.TypeA {
			_ = w.WriteMsg(m)
			return true
		}
		ttl := uint32(300)
		if strings.HasPrefix(r.Question[0].Name, "own.") {
			ttl = 3600
		}
		if vary.Load() {
			ttl = uint32(100 + count.Add(1))
		}
		m.Answer = []dns.RR{rr(t, "x. 60 IN A 192.0.2.1")}
		m.Answer[0].Header().Name, m.Answer[0].Header().Ttl = r.Question[0].Name, ttl
		_ = w.WriteMsg(m)
		return true
	})
	// Resolvers count the TTL down, so theirs says nothing.
	res := testdns.Start(t, strings.NewReplacer(" 3600 ", " 17 ", " 300 ", " 250 ").Replace(ttlZone))
	test := func(permit bool) (own, same bool, w *Wildcards) {
		p := pool(t, Config{}, res)
		w = NewWildcards(p)
		if permit {
			w.Permit(Direct{Allow: func(ip string) bool { return ip == "127.0.0.1" }, Port: auth.Port})
		}
		is := func(h string) bool {
			a := p.Lookup(t.Context(), h, true)
			return w.Judge(t.Context(), h, a) != Same || w.OwnRecord(t.Context(), h, "example.com", a, true)
		}
		return is("own.example.com"), is("same.example.com"), w
	}
	if own, same, _ := test(false); own || same || direct.Load() != 0 {
		t.Errorf("without permission: %v %v, %d direct queries", own, same, direct.Load())
	}
	if own, same, _ := test(true); !own || same {
		t.Errorf("with permission: own %v, same %v", own, same)
	}
	vary.Store(true)
	if own, same, _ := test(true); own || same {
		t.Errorf("TTLs that change prove something: %v %v", own, same)
	}
	vary.Store(false)
	refuse.Store(true)
	direct.Store(0)
	if own, same, _ := test(true); own || same || direct.Load() > 2*maxRefused {
		t.Errorf("refused: %v %v, %d direct queries", own, same, direct.Load())
	}
}

func TestDirectLimits(t *testing.T) {
	auth := testdns.Start(t, ttlZone)
	p := pool(t, Config{}, auth)
	w := NewWildcards(p)
	w.Permit(Direct{Allow: func(string) bool { return false }, Port: auth.Port})
	if _, ok := w.Settle(t.Context(), "own.example.com", Answer{Status: model.Live}); ok || len(w.authority("example.com").servers) != 0 {
		t.Error("a forbidden address was used")
	}
	w = NewWildcards(p)
	w.Permit(Direct{Allow: func(string) bool { return true }, Port: auth.Port})
	au := w.authority("example.com")
	w.find(t.Context(), au, "example.com")
	au.asked = directLimit
	if m, _ := w.ask(t.Context(), au, "own.example.com", dns.TypeA); m != nil {
		t.Error("the limit is not kept")
	}
	// This server does not claim to be authoritative.
	au.asked = 0
	if m, _ := w.ask(t.Context(), au, "own.example.com", dns.TypeA); m != nil || au.asked == 0 {
		t.Error("an answer from a cache counts as the zone's own")
	}
}

func TestSettle(t *testing.T) {
	const zone = "example.com. SOA ns1.example.com. a. 1 1 1 1 1\nexample.com. NS ns1.example.com.\nns1.example.com. A 127.0.0.1\nnew.example.com. A 192.0.2.7\ntext.example.com. TXT hello\n"
	auth := testdns.Start(t, zone)
	auth.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
		m := new(dns.Msg).SetReply(r)
		m.Authoritative = true
		switch r.Question[0].Name {
		case "new.example.com.":
			m.Answer = []dns.RR{rr(t, "new.example.com. 60 IN A 192.0.2.7")}
		case "text.example.com.":
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
		return true
	})
	w := NewWildcards(pool(t, Config{}, testdns.Start(t, zone)))
	live, dead := Answer{Status: model.Live, A: []string{"192.0.2.9"}}, Answer{Status: model.Dead}
	if _, ok := w.Settle(t.Context(), "new.example.com", dead); ok {
		t.Error("settled without permission")
	}
	w.Permit(Direct{Allow: func(string) bool { return true }, Port: auth.Port})
	for _, c := range []struct {
		host   string
		before Answer
		want   model.Status
		ok     bool
	}{
		{"new.example.com", dead, model.Live, true},
		{"new.example.com", live, model.Live, true},
		{"old.example.com", live, model.Dead, true},
		{"old.example.com", dead, model.Dead, true},
		{"text.example.com", live, model.Live, false},
	} {
		if a, ok := w.Settle(t.Context(), c.host, c.before); a.Status != c.want || ok != c.ok {
			t.Errorf("%s, before %v: %v %v", c.host, c.before.Status, a.Status, ok)
		}
	}
}
