package main

import (
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/realnames"
)

func TestNamesDNS(t *testing.T) {
	s := newNamesDNS([]realnames.Org{{Domain: "example.com", Given: []string{"www.example.com"}, Hidden: map[string]bool{"api.eu.example.com": true}}})
	addr, stop, err := serveDNS(s)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for name, want := range map[string]struct{ rcode, answers int }{
		"www.example.com":    {dns.RcodeSuccess, 1},
		"API.eu.example.com": {dns.RcodeSuccess, 1},
		"eu.example.com":     {dns.RcodeSuccess, 0}, // only a parent
		"no.example.com":     {dns.RcodeNameError, 0},
	} {
		m := query(t, addr, name, dns.TypeA)
		if m.Rcode != want.rcode || len(m.Answer) != want.answers {
			t.Errorf("%s: %s with %d answers", name, dns.RcodeToString[m.Rcode], len(m.Answer))
		}
	}
	if n := s.queries["example.com"].Load(); n != 4 {
		t.Errorf("%d queries counted", n)
	}
}

func TestNamesMarkdown(t *testing.T) {
	md := namesMarkdown(NamesResult{Part: "test", Orgs: 2, Runs: []NamesScore{
		{Run: Run{Tool: "a"}, Hidden: 10, Found: 5, Worded: 4, WordedFound: 1, Queries: 1000}, {Run: Run{Tool: "a"}, Hidden: 90, Found: 9, Queries: 1000},
	}})
	if !strings.Contains(md, "| a | 100 | 14 | 14.0% | 30.0% | 1 of 4 | 2000 | 7.00 | 0 |") {
		t.Error(md)
	}
}
