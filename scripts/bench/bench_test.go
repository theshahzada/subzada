package main

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

func TestExtract(t *testing.T) {
	out := "www.example.com\n\x1b[32mapi.example.com\x1b[0m (FQDN) --> a_record --> 1.2.3.4 (IPAddress)\n" +
		"*.dev.example.com, notexample.com, example.com.evil.org, mail.EXAMPLE.com"
	got := extract(out, "example.com")
	for _, want := range []string{"www.example.com", "api.example.com", "dev.example.com", "mail.example.com"} {
		if !got[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	for _, bad := range []string{"notexample.com", "example.com.evil.org"} {
		if got[bad] {
			t.Errorf("%s is not below example.com", bad)
		}
	}
}

func TestVerifier(t *testing.T) {
	tr := buildTruth(20, 1)
	addr, stop, err := startDNS(tr)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	v := newVerifier([]string{addr})
	var live string
	for n := range tr.Live {
		live = n
		break
	}
	got := v.check(context.Background(), labDomain, []string{live, tr.Dead[0], tr.Wildcard[0]})
	for name, want := range map[string]string{live: "exists", tr.Dead[0]: "dead", tr.Wildcard[0]: "wildcard"} {
		if got[name] != want {
			t.Errorf("%s: %s, want %s", name, got[name], want)
		}
	}
}

func TestScoreWeb(t *testing.T) {
	tr := &truth{Sites: map[string]site{"a.example.com": {200, "A"}, "b.example.com": {403, "B"}}}
	out := []byte(`{"input":"a.example.com","status_code":200,"title":"A"}
{"input":"c.example.com","status_code":200,"title":"C"}
{"input":"a.example.com","status_code":200,"title":"A"}`)
	s := scoreWeb(Run{Tool: "httpx", Stdout: out}, tr, httpxServices)
	if s.Found != 1 || s.Missed != 1 || s.Phantom != 1 || s.StatusRight != 1 || s.TitleRight != 1 {
		t.Errorf("%+v", s)
	}
}

func TestDiscoverScoring(t *testing.T) {
	c := buildCompany(300, 1)
	report := func(names ...string) Run {
		var hosts []string
		for _, n := range names {
			hosts = append(hosts, fmt.Sprintf(`{"host":%q,"status":"live"}`, n))
		}
		return Run{Stdout: []byte(`{"scans":[{"hosts":[` + strings.Join(hosts, ",") + `]}]}`)}
	}
	// A program that does nothing finds nothing, and one that repeats what it
	// was given is not precise.
	if s := scoreDiscover(Run{}, c); s.Recall != 0 || s.Precision != 0 {
		t.Errorf("no output: %+v", s)
	}
	if s := scoreDiscover(report(c.given...), c); s.Precision > 0.6 || s.KnownKept != len(c.known) || s.Found != 0 {
		t.Errorf("everything given: %+v", s)
	}
	if s := scoreDiscover(report(slices.Collect(maps.Keys(c.records))...), c); s.Recall != 1 || s.Precision != 1 {
		t.Errorf("the truth: %+v", s)
	}
	if s := scoreDNS(Run{}, buildTruth(20, 1)); s.Missed != 20 {
		t.Errorf("the lab forgives a program that does nothing: %+v", s)
	}
}

func TestVerifierKnowsRotatingWildcards(t *testing.T) {
	c := buildCompany(100, 1)
	var f atomic.Pointer[fault]
	f.Store(&faults[0])
	var n atomic.Int64
	var servers []string
	for id := range 3 {
		addr, stop, err := serveDNS(companyDNS{c, id, &f, &n, 3})
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		servers = append(servers, addr)
	}
	v := newVerifier(servers)
	var real string
	for h := range c.known {
		if strings.HasSuffix(h, ".edge."+companyDomain) {
			real = h
		}
	}
	got := v.check(t.Context(), companyDomain, []string{"made-up.edge." + companyDomain, "made-up.pages." + companyDomain, real})
	if got["made-up.edge."+companyDomain] == "exists" || got["made-up.pages."+companyDomain] != "wildcard" || got[real] != "exists" {
		t.Errorf("%v", got)
	}
}

func TestToolPaths(t *testing.T) {
	b := binFlag{"subfinder": "/x/subfinder", "subfinder-nW": "/y/subfinder"}
	if b.path("subfinder-nW") != "/y/subfinder" || b.path("subfinder") != "/x/subfinder" {
		t.Error("the path of a variant is ignored")
	}
	delete(b, "subfinder-nW")
	if b.path("subfinder-nW") != "/x/subfinder" || b.path("amass") != "amass" {
		t.Error("the path of the tool does not serve its variant")
	}
}

func TestBBOTNamesAfterTheTimeLimit(t *testing.T) {
	dir := t.TempDir()
	log := `{"type": "SCAN", "data_json": {"id": "x.example.com"}}
{"type": "DNS_NAME", "data": "www.example.com"}
{"type": "DNS_NAME_UNRESOLVED", "data": "old.example.com"}
{"type": "DNS_NAME", "data": "ns1.elsewhere.net"}
{"type": "DNS_NA`
	if err := os.WriteFile(filepath.Join(dir, "output.json"), []byte(log), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := extract(bbotNames(dir), "example.com"); len(got) != 1 || !got["www.example.com"] {
		t.Errorf("without the final list: %v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "subdomains.txt"), []byte("mail.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := extract(bbotNames(dir), "example.com"); len(got) != 1 || !got["mail.example.com"] {
		t.Errorf("with the final list: %v", got)
	}
}

// A misspelled tool must not be left out of a comparison without a word.
func TestUnknownToolIsAnError(t *testing.T) {
	err := real([]string{"-domains", "example.com", "-tools", "nosuchtool,subzada", "-out", t.TempDir()})
	if err == nil || !strings.Contains(err.Error(), "nosuchtool") {
		t.Errorf("got %v", err)
	}
}
