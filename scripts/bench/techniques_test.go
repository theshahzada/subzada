package main

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func testDiscoverZone(t *testing.T) *techniqueZone {
	t.Helper()
	labels, err := builtinLabels("../../internal/wordlist/labels.txt")
	if err != nil {
		t.Fatal(err)
	}
	return buildTechniques(labels, 1)
}

func query(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m, _, err := new(dns.Client).Exchange(new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype), addr)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDiscoverZone(t *testing.T) {
	z := testDiscoverZone(t)
	if again := testDiscoverZone(t); len(again.Hosts) != len(z.Hosts) || again.Records != z.Records {
		t.Fatal("the same seed must give the same zone")
	}
	count := map[string]int{}
	for _, g := range z.Hosts {
		count[g]++
	}
	for _, g := range groupOrder {
		if count[g] == 0 {
			t.Errorf("group %s is empty", g)
		}
	}
	for _, s := range z.Seed {
		if z.Hosts[s] == "" && z.Traps[s] == "" {
			t.Errorf("seed name %s is neither a host nor a trap", s)
		}
		if g := z.Hosts[s]; g != "" && g != gSeed && g != gWildReal {
			t.Errorf("seed name %s gives away hidden group %s", s, g)
		}
	}
}

func TestDiscoverDNS(t *testing.T) {
	z := testDiscoverZone(t)
	srv, err := newTechniqueDNS(z)
	if err != nil {
		t.Fatal(err)
	}
	addr, stop, err := serveDNS(srv)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	for h := range z.Hosts {
		if m := query(t, addr, h, dns.TypeA); len(m.Answer) == 0 {
			t.Errorf("host %s has no answer", h)
		}
	}
	for n, kind := range z.Traps {
		m := query(t, addr, n, dns.TypeA)
		switch kind {
		case tDead:
			if m.Rcode != dns.RcodeNameError {
				t.Errorf("%s: rcode %d, want NXDOMAIN", n, m.Rcode)
			}
		case tWildEmpty:
			if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
				t.Errorf("%s: want NOERROR without records, got %v", n, m)
			}
		default:
			if len(m.Answer) == 0 {
				t.Errorf("%s: the wildcard did not answer", n)
			}
		}
	}
	if m := query(t, addr, "int."+techniqueDomain, dns.TypeA); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
		t.Errorf("empty level: want NOERROR without records, got %v", m)
	}

	// The NSEC chain of the signed sub-zone covers all its hosts.
	seen := map[string]bool{}
	cur := "sec." + techniqueDomain
	for range 20 {
		m := query(t, addr, cur, dns.TypeNSEC)
		if len(m.Answer) != 1 {
			t.Fatalf("no NSEC record at %s", cur)
		}
		cur = strings.TrimSuffix(m.Answer[0].(*dns.NSEC).NextDomain, ".")
		if cur == "sec."+techniqueDomain {
			break
		}
		seen[cur] = true
	}
	for h, g := range z.Hosts {
		if g == gNSECSub && !seen[h] {
			t.Errorf("NSEC chain misses %s", h)
		}
	}

	// Only the delegated sub-zone may be transferred, and only its names.
	tr := new(dns.Transfer)
	if ch, err := tr.In(new(dns.Msg).SetAxfr(techniqueDomain+"."), addr); err == nil {
		for env := range ch {
			if env.Error == nil && len(env.RR) > 0 {
				t.Error("the apex must refuse transfers")
			}
		}
	}
	ch, err := new(dns.Transfer).In(new(dns.Msg).SetAxfr("legacy."+techniqueDomain+"."), addr)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for env := range ch {
		if env.Error != nil {
			t.Fatal(env.Error)
		}
		for _, rr := range env.RR {
			n := strings.TrimSuffix(strings.ToLower(rr.Header().Name), ".")
			if !strings.HasSuffix(n, "legacy."+techniqueDomain) {
				t.Errorf("transfer leaks %s", n)
			}
			got[n] = true
		}
	}
	for h, g := range z.Hosts {
		if g == gAXFRSub && !got[h] {
			t.Errorf("transfer misses %s", h)
		}
	}
}

func TestDiscoverLyingResolver(t *testing.T) {
	z := testDiscoverZone(t)
	srv, err := newTechniqueDNS(z)
	if err != nil {
		t.Fatal(err)
	}
	srv.lieAfter = 1
	addr, stop, err := serveDNS(srv)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	query(t, addr, "warmup."+techniqueDomain, dns.TypeA)
	if m := query(t, addr, "nothing-here."+techniqueDomain, dns.TypeA); len(m.Answer) != 1 {
		t.Errorf("the resolver should lie by now, got %v", m)
	}
}
