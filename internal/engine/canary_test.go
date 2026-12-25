package engine

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/model"
)

// invented matches the names that the lying resolver makes up an answer for:
// the guesses of this test and random names, which do not exist.
var invented = regexp.MustCompile(`^(w[0-9]+|[a-z][a-z0-9]{13})\.example\.com\.$`)

func TestCanariesCatchAResolverThatStartsLying(t *testing.T) {
	words := []string{"vpn"} // vpn exists; the rest does not
	for i := range 450 {
		words = append(words, fmt.Sprintf("w%d", i))
	}
	s := newEngine(t, func(o *config.Options) { o.Brute = true }, src("ct", "ct", "www.example.com"))
	s.Words = words
	var lying atomic.Bool
	for _, d := range s.dns {
		d.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
			q := r.Question[0]
			if strings.HasPrefix(q.Name, "w10.") {
				lying.Store(true) // from the eleventh guess on
			}
			if !lying.Load() || q.Qtype != dns.TypeA || !invented.MatchString(strings.ToLower(q.Name)) {
				return false
			}
			m := new(dns.Msg).SetReply(r)
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.99")})
			_ = w.WriteMsg(m)
			return true
		})
	}
	r := s.scan(t)
	for _, h := range r.Hosts {
		if h.Status.Exists() && strings.HasPrefix(h.Name, "w") && h.Name != "www.example.com" {
			t.Errorf("invented name reported as real: %s %s", h.Name, h.Status)
		}
	}
	if h := find(r, "vpn.example.com"); h == nil || h.Status != model.Live {
		t.Errorf("a real guess was lost: %+v", h)
	}
	warned := false
	for _, w := range r.Warnings {
		warned = warned || strings.Contains(w, "invents answers")
	}
	if !warned {
		t.Errorf("no warning about invented answers: %v", r.Warnings)
	}
}

func TestCanariesStayQuietOnAnHonestZone(t *testing.T) {
	words := []string{"vpn", "www", "mail"}
	for i := range 250 {
		words = append(words, fmt.Sprintf("w%d", i))
	}
	s := newEngine(t, func(o *config.Options) { o.Brute = true }, src("ct", "ct", "api-dev.example.com"))
	s.Words = words
	r := s.scan(t)
	for _, w := range r.Warnings {
		if strings.Contains(w, "invents answers") {
			t.Errorf("false alarm: %s", w)
		}
	}
	for _, n := range []string{"vpn.example.com", "www.example.com"} {
		if h := find(r, n); h == nil || h.Status != model.Live {
			t.Errorf("%s: %+v", n, h)
		}
	}
}
