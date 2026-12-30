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

// Only the unclear names are asked again, and the others keep their verdict.
func TestSettle(t *testing.T) {
	tr := buildTruth(20, 1)
	addr, stop, err := startDNS(tr)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	var live []string
	for n := range tr.Live {
		live = append(live, n)
	}
	res := RealResult{
		Rows:     []RealScore{{Run: Run{Tool: "subzada", Target: labDomain}, Round: 1, Names: append(slices.Clone(live), tr.Dead[0])}},
		Existing: map[string][]string{labDomain: live[1:]},
		Verdicts: map[string]string{live[0]: "unverified", tr.Dead[0]: "alias"}, // not true, so it shows that nobody asked
	}
	v := newVerifier([]string{addr})
	v.wild[labDomain] = &wild{failed: true}
	res.Known = map[string]int{}
	settle(t.Context(), &res, v, []string{labDomain})
	if s := res.Rows[0]; s.Existing != len(live) || s.Unverified != 0 || s.Alias != 1 {
		t.Errorf("%d of %d exist, %d unverified, %d aliases", s.Existing, len(live), s.Unverified, s.Alias)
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

// A sample must give about the same numbers as checking everything, and names
// that a checking tool or a short list reports must always be checked.
func TestSample(t *testing.T) {
	const d = "example.com"
	verdict := map[string]string{}
	list := func(prefix, v string, n int) (l []string) {
		for i := range n {
			h := fmt.Sprintf("%s%d.%s", prefix, i, d)
			verdict[h], l = v, append(l, h)
		}
		return l
	}
	both, only, gone, own := list("b", "exists", 300), list("o", "exists", 4000), list("g", "dead", 16000), list("s", "exists", 100)
	rows := []RealScore{
		{Run: Run{Tool: "subzada", Target: d}, Round: 1, Names: slices.Concat(both, own)},
		{Run: Run{Tool: "subzada-old", Target: d}, Round: 1, Names: slices.Concat(both, own)},
		{Run: Run{Tool: "findomain", Target: d}, Round: 1, Names: slices.Concat(both, only, gone)},
		{Run: Run{Tool: "assetfinder", Target: d}, Round: 1, Names: gone[:50]},
	}
	run := func(sample int) RealResult {
		res := RealResult{Rows: slices.Clone(rows), Existing: map[string][]string{}, Verdicts: map[string]string{}, Known: map[string]int{}}
		sure, drawn, weight := pick(res.Rows, d, sample)
		if sample > 0 && (len(sure) != 450 || len(drawn) != sample) {
			t.Errorf("%d names always checked and %d drawn, want 450 and %d", len(sure), len(drawn), sample)
		}
		got := map[string]string{}
		for _, n := range slices.Concat(sure, drawn) {
			got[n] = verdict[n]
		}
		score(&res, d, got, drawn, weight)
		return res
	}
	all, part := run(0), run(2000)
	for i, want := range []RealScore{{Existing: 400, Unique: 100}, {Existing: 400, Unique: 100}, {Existing: 4300, Unique: 4000, Dead: 16000}, {Dead: 50}} {
		a, p := all.Rows[i], part.Rows[i]
		if a.Existing != want.Existing || a.Unique != want.Unique || a.Dead != want.Dead {
			t.Errorf("%s: %d exist, %d unique, %d dead; want %d, %d, %d", a.Tool, a.Existing, a.Unique, a.Dead, want.Existing, want.Unique, want.Dead)
		}
		for _, x := range [][2]int{{p.Existing, want.Existing}, {p.Unique, want.Unique}, {p.Dead, want.Dead}} {
			if diff := x[0] - x[1]; diff > 600 || diff < -600 || i != 2 && diff != 0 {
				t.Errorf("%s from a sample: %d, want about %d", p.Tool, x[0], x[1])
			}
		}
	}
	if all.Known[d] != 4400 {
		t.Errorf("%d known, want 4400", all.Known[d])
	}
}
