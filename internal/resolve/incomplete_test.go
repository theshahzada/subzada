package resolve

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/testdns"
)

func poolOf(t *testing.T, retries int, servers ...*testdns.Server) *Pool {
	t.Helper()
	var addrs []string
	for _, s := range servers {
		addrs = append(addrs, s.Addr)
	}
	p, err := NewPool(Config{Servers: addrs, Timeout: 300 * time.Millisecond, Retries: retries})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	return p
}

// truncating cuts every answer over UDP down to its first keep records, and
// refuses to give the rest over TCP.
func truncating(keep int, rrs ...string) testdns.Hook {
	return func(w dns.ResponseWriter, r *dns.Msg) bool {
		if _, udp := w.RemoteAddr().(*net.UDPAddr); !udp {
			_ = w.Close()
			return true
		}
		m := new(dns.Msg).SetReply(r)
		m.Truncated = true
		if r.Question[0].Qtype == dns.TypeA {
			for _, x := range rrs[:keep] {
				rr, _ := dns.NewRR(x)
				m.Answer = append(m.Answer, rr)
			}
		}
		_ = w.WriteMsg(m)
		return true
	}
}

const bigZone = "big.example.com. A 192.0.2.1\nbig.example.com. A 192.0.2.2\n"

func TestCutAnswerIsNotTakenForTheWholeOne(t *testing.T) {
	bad, good := testdns.Start(t, bigZone), testdns.Start(t, bigZone)
	bad.SetHook(truncating(0))
	p := poolOf(t, 3, bad, good)
	for range 20 {
		if a := p.Lookup(t.Context(), "big.example.com", false); a.Status != model.Live || len(a.A) != 2 {
			t.Fatalf("got %s %v, want both addresses from the resolver that gives the whole answer", a.Status, a.A)
		}
	}
}

func TestCutAnswerIsBetterThanNone(t *testing.T) {
	s := testdns.Start(t, bigZone)
	s.SetHook(truncating(1, "big.example.com. A 192.0.2.1"))
	if a := poolOf(t, 1, s).Lookup(t.Context(), "big.example.com", false); a.Status != model.Live {
		t.Errorf("part of an answer proves that the host exists, but it is %s", a.Status)
	}
	s.SetHook(truncating(0))
	if a := poolOf(t, 1, s).Lookup(t.Context(), "big.example.com", false); a.Status != model.Failed {
		t.Errorf("an answer without its content says nothing, but the host is %s", a.Status)
	}
}

// A validating resolver answers SERVFAIL for a zone whose signatures are broken.
func TestBrokenSignaturesHideNoHost(t *testing.T) {
	s := testdns.Start(t, "www.example.com. A 192.0.2.1\n")
	s.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
		if r.CheckingDisabled {
			return false
		}
		_ = w.WriteMsg(new(dns.Msg).SetRcode(r, dns.RcodeServerFailure))
		return true
	})
	if a := poolOf(t, 2, s).Lookup(t.Context(), "www.example.com", false); a.Status != model.Live {
		t.Errorf("got %s", a.Status)
	}
}

func TestOneOwnAddressBesidesTheWildcards(t *testing.T) {
	const zone = `
example.com. A 192.0.2.1
*.example.com. A 198.51.100.1
*.example.com. AAAA 2001:db8::1
api.example.com. A 198.51.100.1
api.example.com. AAAA 2001:db8:5::99
`
	p := poolOf(t, 2, testdns.Start(t, zone), testdns.Start(t, zone), testdns.Start(t, zone), testdns.Start(t, zone))
	w := NewWildcards(p)
	a := p.Lookup(t.Context(), "api.example.com", true)
	if v := w.Judge(t.Context(), "api.example.com", a); v != Own {
		t.Errorf("an address that the wildcard never gives was overlooked: verdict %d for %v", v, a.Addrs())
	}
	for range 30 {
		n := Invent("example.com")
		if v := w.Judge(t.Context(), n, p.Lookup(t.Context(), n, true)); v != Same {
			t.Fatalf("invented name: verdict %d", v)
		}
	}
}
