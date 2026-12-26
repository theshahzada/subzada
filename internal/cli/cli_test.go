package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/testdns"
)

const zoneText = `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
example.com. A 127.0.0.1
www.example.com. A 127.0.0.1
api.example.com. A 127.0.0.1
later.example.com. A 127.0.0.1
example.org. A 127.0.0.1
www.example.org. A 127.0.0.1
`

// env runs the program against local servers only.
type env struct {
	t    *testing.T
	app  *App
	home string
	args []string // added to every scan
	name []string // what the only source knows
	dns  []*testdns.Server
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, home: t.TempDir(), name: []string{"www.example.com", "api.example.com", "dead.example.com"}}
	t.Setenv("SUBZADA_HOME", e.home)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(e.name) }))
	t.Cleanup(srv.Close)
	d1, d2 := testdns.Start(t, zoneText), testdns.Start(t, zoneText)
	e.app = &App{Version: "v1.2.3", Endpoints: map[string]string{"anubis": srv.URL}}
	e.dns = []*testdns.Server{d1, d2}
	e.args = []string{"--sources", "anubis", "--resolvers", d1.Addr + "," + d2.Addr}
	return e
}

func (e *env) runCtx(ctx context.Context, stdin string, args ...string) (stdout, stderr string, code int) {
	e.t.Helper()
	files := make([]*os.File, 2)
	for i := range files {
		f, err := os.CreateTemp(e.t.TempDir(), "out")
		if err != nil {
			e.t.Fatal(err)
		}
		defer f.Close()
		files[i] = f
	}
	e.app.Stdin, e.app.Stdout, e.app.Stderr = strings.NewReader(stdin), files[0], files[1]
	code = e.app.Main(ctx, args)
	read := func(f *os.File) string {
		_, _ = f.Seek(0, io.SeekStart)
		b, _ := io.ReadAll(f)
		return string(b)
	}
	return read(files[0]), read(files[1]), code
}

func (e *env) run(args ...string) (stdout, stderr string, code int) {
	e.t.Helper()
	return e.runCtx(e.t.Context(), "", args...)
}

func (e *env) scan(args ...string) (stdout, stderr string, code int) {
	e.t.Helper()
	return e.run(append(args, e.args...)...)
}

func sortedLines(s string) []string {
	l := strings.Fields(s)
	slices.Sort(l)
	return l
}

func TestScanPrintsNames(t *testing.T) {
	e := newEnv(t)
	out, errOut, code := e.scan("-d", "example.com")
	if code != 0 || !slices.Equal(sortedLines(out), []string{"api.example.com", "example.com", "www.example.com"}) {
		t.Fatalf("code %d, output %q, errors %q", code, out, errOut)
	}
	if !strings.Contains(errOut, "3 hosts in") || !strings.Contains(errOut, "authorized") {
		t.Errorf("the summary is missing: %s", errOut)
	}
	if strings.Contains(errOut, "\x1b[") {
		t.Error("escape sequences in a file")
	}
	if out, errOut, code := e.scan("example.com", "--silent"); code != 0 || errOut != "" || len(sortedLines(out)) != 3 {
		t.Errorf("silent: %d %q %q", code, out, errOut)
	}
}

func TestWaysToNameTargets(t *testing.T) {
	e := newEnv(t)
	list := filepath.Join(e.home, "list.txt")
	if err := os.WriteFile(list, []byte("\ufeffexample.com\n# note\nhttps://example.org/\nwww.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.name = nil
	for name, args := range map[string][]string{
		"list": {"-l", list}, "commas": {"-d", "example.com,example.org"}, "repeated": {"-d", "example.com", "--domain", "example.org"},
		"positional": {"example.com", "--silent", "example.org"}, "scan command": {"scan", "example.com", "example.org"},
	} {
		if out, errOut, code := e.scan(append(args, "--json")...); code != 0 || !strings.Contains(out, `"domain": "example.org"`) || strings.Count(out, `"tool"`) != 2 {
			t.Errorf("%s: %d %q %s", name, code, out, errOut)
		}
	}
	if out, _, code := e.runCtx(t.Context(), "example.org\n", append([]string{"--silent"}, e.args...)...); code != 0 || out != "example.org\n" {
		t.Errorf("standard input: %d %q", code, out)
	}
}

func TestOutputFiles(t *testing.T) {
	e := newEnv(t)
	base := filepath.Join(e.home, "new", "result")
	if out, errOut, code := e.scan("-d", "example.com", "-o", base+".json"); code != 0 || out != "" {
		t.Fatalf("%d %q %s", code, out, errOut)
	}
	b, err := os.ReadFile(base + ".json")
	var doc struct{ Scans []model.Result }
	if err != nil || json.Unmarshal(b, &doc) != nil || len(doc.Scans) != 1 || len(doc.Scans[0].Hosts) != 3 {
		t.Errorf("%v: %s", err, b)
	}
	if _, errOut, code := e.scan("-d", "example.com", "-o", base, "--all-formats"); code != 0 {
		t.Fatal(errOut)
	}
	for _, ext := range []string{"txt", "json", "jsonl", "csv", "md", "html"} {
		if st, err := os.Stat(base + "." + ext); err != nil || st.Size() == 0 {
			t.Errorf("%s: %v", ext, err)
		}
	}
	left, _ := filepath.Glob(filepath.Join(e.home, "new", ".subzada-*"))
	if len(left) > 0 {
		t.Errorf("temporary files stay behind: %v", left)
	}
}

func TestHistoryDiffExport(t *testing.T) {
	e := newEnv(t)
	e.name = []string{"www.example.com"}
	if out, errOut, code := e.scan("example.com", "--new-only"); code != 0 || out != "" || !strings.Contains(errOut, "first complete scan") {
		t.Errorf("%d %q %s", code, out, errOut)
	}
	time.Sleep(1100 * time.Millisecond)
	e.name = []string{"www.example.com", "later.example.com"}
	if out, errOut, code := e.scan("example.com", "--new-only"); code != 0 || out != "later.example.com\n" || !strings.Contains(errOut, "1 new, 0 removed") {
		t.Errorf("%d %q %s", code, out, errOut)
	}
	out, _, code := e.run("history", "-d", "example.com")
	if lines := strings.Split(strings.TrimSpace(out), "\n"); code != 0 || len(lines) != 2 || !strings.Contains(lines[1], "3 hosts") {
		t.Fatalf("history: %d %q", code, out)
	}
	first := strings.Fields(out)[0]
	if out, _, code := e.run("diff", "-d", "example.com"); code != 0 || !strings.Contains(out, "+ later.example.com") {
		t.Errorf("diff: %d %q", code, out)
	}
	out, _, code = e.run("diff", "-d", "example.com", "--from", first, "--json")
	var d struct{ Changes []model.Change }
	if err := json.Unmarshal([]byte(out), &d); code != 0 || err != nil || len(d.Changes) != 1 || d.Changes[0].Kind != "new" {
		t.Errorf("diff --json: %d %v %q", code, err, out)
	}
	if out, _, code := e.run("export", "-d", "example.com", "--scan", first); code != 0 || len(sortedLines(out)) != 2 {
		t.Errorf("export of the first scan: %d %q", code, out)
	}
	if out, _, code := e.run("explain", "later.example.com"); code != 0 || !strings.Contains(out, "1 of 2 stored") || !strings.Contains(out, "Change") || !strings.Contains(out, "Named by") {
		t.Errorf("explain: %d %q", code, out)
	}
	for _, args := range [][]string{{"explain"}, {"explain", "www.example.org"}, {"explain", "nothing.example.com"}} {
		if _, _, code := e.run(args...); code == 0 {
			t.Errorf("%v succeeded", args)
		}
	}
	page := filepath.Join(e.home, "r.html")
	if _, errOut, code := e.run("export", "-d", "example.com", "-o", page); code != 0 {
		t.Error(errOut)
	} else if b, _ := os.ReadFile(page); !strings.Contains(string(b), "later.example.com") {
		t.Error("the exported report lacks a host")
	}
	for _, args := range [][]string{{"diff"}, {"export"}, {"diff", "-d", "example.org"}, {"export", "-d", "example.com", "--scan", "x"}} {
		if _, _, code := e.run(args...); code == 0 {
			t.Errorf("%v succeeded", args)
		}
	}
}

func TestNotify(t *testing.T) {
	e := newEnv(t)
	got := make(chan string, 5)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { b, _ := io.ReadAll(r.Body); got <- string(b) }))
	defer hook.Close()
	if _, errOut, code := e.scan("example.com", "--notify"); code != exitUsage || !strings.Contains(errOut, "SUBZADA_WEBHOOK") {
		t.Errorf("without a webhook: %d %s", code, errOut)
	}
	t.Setenv("SUBZADA_WEBHOOK", hook.URL)
	e.name = nil
	if _, errOut, code := e.scan("example.com", "--notify"); code != 0 || len(got) != 0 {
		t.Errorf("the first scan sent a message: %d %s", code, errOut)
	}
	time.Sleep(1100 * time.Millisecond)
	e.name = []string{"later.example.com"}
	if _, errOut, code := e.scan("example.com", "--notify"); code != 0 || len(got) != 1 || !strings.Contains(<-got, "later.example.com") {
		t.Errorf("%d %s", code, errOut)
	}
}

func TestUsageErrors(t *testing.T) {
	e := newEnv(t)
	for want, args := range map[string][]string{
		"did you mean --passive":     {"-d", "example.com", "--pasive"},
		"did you mean sources":       {"soruces"},
		"no target":                  {"--passive"},
		"public suffix":              {"-d", "co.uk"},
		"cannot be combined":         {"-d", "example.com", "--passive", "--active"},
		"passive mode sends nothing": {"-d", "example.com", "--passive", "--probe"},
		"unknown source":             {"-d", "example.com", "-s", "nope"},
		"unknown format":             {"-d", "example.com", "-f", "xml"},
		"contradict":                 {"-d", "example.com", "--json", "-f", "csv"},
		"unknown profile":            {"-d", "example.com", "--profile", "nope"},
		"invalid exclusion":          {"-d", "example.com", "--exclude", "!"},
		"at least 1m":                {"-d", "example.com", "--watch", "5s"},
		"need the scan history":      {"-d", "example.com", "--new-only", "--no-history"},
		"invalid resolver":           {"-d", "example.com", "-r", "dns.example"},
		"invalid proxy":              {"-d", "example.com", "--proxy", "nonsense"},
		"use one of":                 {"-d", "example.com", "-f", "x"},
		"config init":                {"config", "delete"},
		"completion":                 {"completion", "tcsh"},
	} {
		out, errOut, code := e.run(args...)
		if code != exitUsage || !strings.Contains(errOut, want) || out != "" {
			t.Errorf("%v: code %d, %q; want %q", args, code, errOut, want)
		}
	}
	if _, errOut, code := e.run("-d", "example.com", "--resolver-file", "none"); code != exitFailure || errOut == "" {
		t.Errorf("a missing file: %d %s", code, errOut)
	}
}

func TestInterrupt(t *testing.T) {
	e := newEnv(t)
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer slow.Close()
	e.app.Endpoints["anubis"] = slow.URL
	ctx, cancel := context.WithTimeout(t.Context(), 700*time.Millisecond)
	defer cancel()
	begin := time.Now()
	out, errOut, code := e.runCtx(ctx, "", append([]string{"-d", "example.com"}, e.args...)...)
	if d := time.Since(begin); d > 4*time.Second {
		t.Errorf("stopping took %v", d)
	}
	if code == 0 || !strings.Contains(out, "example.com") || !strings.Contains(errOut, "interrupted") {
		t.Errorf("%d %q %s", code, out, errOut)
	}
}

func TestSourcesCommand(t *testing.T) {
	e := newEnv(t)
	t.Setenv("SUBZADA_KEY_SHODAN", "top-secret-value")
	out, _, code := e.run("sources")
	if code != 0 || strings.Contains(out, "top-secret") || !strings.Contains(out, "set (1)") || !strings.Contains(out, "of 49 sources") {
		t.Errorf("%d %s", code, out)
	}
	if out, _, code := e.run("sources", "test", "-s", "anubis"); code != 0 || !strings.Contains(out, "ok") || !strings.Contains(out, "3 names") {
		t.Errorf("%d %s", code, out)
	}
}

func TestSetup(t *testing.T) {
	e := newEnv(t)
	accept := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Access-Token") != "right" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		fmt.Fprint(w, `{"subdomains":["a.example.com"]}`)
	}))
	defer accept.Close()
	e.app.Endpoints["bevigil"] = accept.URL
	answers := "bevigill\nnosuchservice\nbevigil\nwrong\ny\nn\nbevigil\nright\n\nchaos\nuntested\nn\n\n"
	out, errOut, code := e.runCtx(t.Context(), answers, "setup")
	if code != 0 || !strings.Contains(out, "2 keys added") {
		t.Fatalf("%d %s %s", code, out, errOut)
	}
	for _, want := range []string{"Did you mean bevigil?", "Unknown source. Type ? for the list.", "It did not work: access denied", "It works."} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing in %s", want, out)
		}
	}
	f, err := config.Load(filepath.Join(e.home, "config.yaml"), true)
	if err != nil {
		t.Fatal(err)
	}
	if k := f.APIKeys(nil); len(k) != 2 || k["bevigil"][0] != "right" || k["chaos"][0] != "untested" {
		t.Errorf("%v", k)
	}
	if out, _, code := e.run("config", "show"); code != 0 || strings.Contains(out, "untested") || !strings.Contains(out, "bevigil (1), chaos (1)") {
		t.Errorf("config show: %d %s", code, out)
	}
	if _, errOut, code := e.run("config", "init"); code != exitFailure || !strings.Contains(errOut, "already exists") {
		t.Errorf("config init: %d %s", code, errOut)
	}
}

func TestPluginInScan(t *testing.T) {
	e := newEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "later.example.com") }))
	defer srv.Close()
	dir := filepath.Join(e.home, "plugins")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "mine.yaml")
	if err := os.WriteFile(file, []byte("name: mine\nurl: "+srv.URL+"/?d={{domain}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := e.scan("-d", "example.com", "-s", "mine", "--silent")
	if code != 0 || !strings.Contains(out, "later.example.com") {
		t.Errorf("%d %q %s", code, out, errOut)
	}
	if err := os.WriteFile(file, []byte("name: crtsh\nurl: "+srv.URL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := e.scan("-d", "example.com"); code == 0 || !strings.Contains(errOut, "duplicate") {
		t.Errorf("a plugin with the name of a built-in source: %d %s", code, errOut)
	}
}

func TestCompletion(t *testing.T) {
	sources, profiles := []string{"chaos", "crtsh", "shodan"}, []string{"deep", "mine"}
	for _, c := range []struct {
		words, want []string
	}{
		{[]string{"hi"}, []string{"history"}},
		{[]string{"--prob"}, []string{"--probe", "--probe-private", "--probe-rate", "--probe-timeout", "--probe-workers"}},
		{[]string{"-s", "c"}, []string{"chaos", "crtsh"}},
		{[]string{"--sources", "shodan,cr"}, []string{"shodan,crtsh"}},
		{[]string{"--profile", ""}, profiles},
		{[]string{"-d", "example.com", "--wildcard", "s"}, []string{"smart", "strict"}},
		{[]string{"-o", ""}, nil},
		{[]string{"config", ""}, []string{"init", "path", "show"}},
		{[]string{"diff", "--f"}, []string{"--from"}},
	} {
		if got := candidates(c.words, sources, profiles); !slices.Equal(got, c.want) {
			t.Errorf("%q: got %q, want %q", c.words, got, c.want)
		}
	}
	e := newEnv(t)
	for _, shell := range []string{"bash", "zsh", "fish", "powershell"} {
		if out, _, code := e.run("completion", shell); code != 0 || !strings.Contains(out, "__complete") {
			t.Errorf("%s: %d", shell, code)
		}
	}
	if out, _, _ := e.run("__complete", "--profile", "gen="); out != "gentle\n" {
		t.Errorf("%q", out)
	}
}

func TestUsageListsEveryFlag(t *testing.T) {
	var s scanArgs
	o := config.Default()
	fs := scanFlags(&s, &o)
	documented := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:^|\s)--?([a-zA-Z][a-z-]*)`).FindAllStringSubmatch(usage, -1) {
		documented[m[1]] = true
	}
	for _, n := range flagNames("scan") {
		if !documented[strings.TrimPrefix(n, "--")] {
			t.Errorf("%s is not in the help text", n)
		}
	}
	section := usage[strings.Index(usage, "TARGETS"):strings.Index(usage, "OTHER COMMANDS")]
	for _, m := range regexp.MustCompile(`(?m)^\s+(?:-\w, )?--([a-z-]+)`).FindAllStringSubmatch(section, -1) {
		if fs.Lookup(m[1]) == nil {
			t.Errorf("the help text lists --%s, which does not exist", m[1])
		}
	}
	for _, l := range strings.Split(usage, "\n") {
		if len(l) > 100 {
			t.Errorf("a line of the help text is %d characters long", len(l))
		}
	}
}

func TestTableIsSafeAndReadable(t *testing.T) {
	r := &model.Result{Domain: "example.com", Modes: []string{"passive", "resolve", "probe"}, Hosts: []*model.Host{
		{Name: "admin.example.com", Status: model.Live, Priority: "high", Reasons: []string{"administration name"}, New: true,
			HTTP: []model.HTTP{{URL: "https://admin.example.com/", StatusCode: 200, Title: "a\x1b]0;owned\x07b\nc", Tech: []string{"nginx"}}}},
		{Name: "old.example.com", Status: model.Dangling, Priority: "high", CNAME: []string{"gone.example.net"}},
		{Name: "plain.example.com", Status: model.Live, Priority: "low", Confidence: model.Confirmed, A: []string{"192.0.2.1"}},
		{Name: "maybe.example.com", Status: model.Live, Priority: "low", Confidence: model.Likely, A: []string{"192.0.2.2"}},
	}}
	var b bytes.Buffer
	(&ui{}).table(&b, r, 100)
	if got := b.String(); strings.ContainsAny(got, "\x1b\x07") || !strings.Contains(got, "HIGH + admin.example.com") || !strings.Contains(got, "dangling -> gone.example.net") {
		t.Errorf("%q", got)
	}
	if got := b.String(); strings.Contains(got, "low") || strings.Contains(got, model.Confirmed) || !strings.Contains(got, "likely 192.0.2.2") {
		t.Errorf("the label says the wrong thing: %q", got)
	}
	for _, l := range strings.Split(b.String(), "\n") {
		if len(l) > 100 {
			t.Errorf("too wide: %q", l)
		}
	}
}

func TestNearest(t *testing.T) {
	l := []string{"history", "sources", "setup"}
	for in, want := range map[string]string{"histroy": "history", "souces": "sources", "setpu": "setup", "example": "", "x": ""} {
		if got := nearest(in, l); got != want {
			t.Errorf("nearest(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLearnAndReport(t *testing.T) {
	e := newEnv(t)
	// The zone has api, www and later; the miner learns from api and www.
	e.name = []string{"www.example.com", "api.example.com"}
	out, errOut, code := e.scan("example.com", "--learn", "--permutations", "0", "--json")
	if code != 0 {
		t.Fatalf("%d %s", code, errOut)
	}
	var doc struct{ Scans []model.Result }
	if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Scans) != 1 {
		t.Fatalf("%v: %s", err, out)
	}
	results := doc.Scans
	if !strings.Contains(errOut, "guesses from learned-patterns") || !slices.Contains(results[0].Modes, "permute") {
		t.Errorf("--learn did not run: modes %v\n%s", results[0].Modes, errOut)
	}

	out, errOut, code = e.run("report", "-d", "example.com")
	if code != 0 || !strings.Contains(out, "# Attack surface of example.com") || !strings.Contains(out, "## Naming patterns") || strings.Contains(out, "Assessment") {
		t.Fatalf("report: %d %s %s", code, out, errOut)
	}

	// A local Ollama stand-in.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/tags":
			io.WriteString(w, `{"models":[{"name":"tiny"}]}`)
		default:
			io.WriteString(w, `{"message":{"role":"assistant","content":"{\"ready\":true,\"summary\":\"A small surface.\"}"}}`)
		}
	}))
	defer srv.Close()
	cfg := filepath.Join(e.home, "ai.yaml")
	os.WriteFile(cfg, []byte("ai: {provider: ollama, base_url: \""+srv.URL+"\"}\n"), 0o600)
	md := filepath.Join(e.home, "r.md")
	if _, errOut, code := e.run("report", "-d", "example.com", "--ai", "--config", cfg, "-o", md); code != 0 {
		t.Fatalf("report --ai: %d %s", code, errOut)
	}
	if b, _ := os.ReadFile(md); !strings.Contains(string(b), "Written by ollama (tiny)") || !strings.Contains(string(b), "A small surface.") {
		t.Errorf("report --ai:\n%s", b)
	}
	if out, errOut, code := e.run("ai", "test", "--config", cfg); code != 0 || !strings.Contains(out, "ollama (tiny) answered") {
		t.Errorf("ai test: %d %s %s", code, out, errOut)
	}
	// The evaluation compares models, and a -d scan is only sent out if allowed.
	out, errOut, code = e.run("ai", "eval", "--ai-model", "tiny,other", "--only", "assess", "--config", cfg)
	if code != 0 || !strings.Contains(out, "# Comparison") || !strings.Contains(out, "| other | 0 of 0 asked |") {
		t.Errorf("ai eval: %d %s %s", code, out, errOut)
	}
	if _, errOut, code := e.run("ai", "eval", "-d", "example.com", "--ai-provider", "openai", "--ai-model", "m"); code == 0 || !strings.Contains(errOut, "allow_remote") {
		t.Errorf("ai eval with a scan: %d %s", code, errOut)
	}
	// A remote provider is refused without allow_remote.
	remote := filepath.Join(e.home, "remote.yaml")
	os.WriteFile(remote, []byte("ai: {provider: openai, model: m}\n"), 0o600)
	if _, errOut, code := e.run("report", "-d", "example.com", "--ai", "--config", remote); code == 0 || !strings.Contains(errOut, "allow_remote") {
		t.Errorf("remote provider: %d %s", code, errOut)
	}
	if _, _, code := e.run("report"); code == 0 {
		t.Error("report without a domain succeeded")
	}
	if _, errOut, code := e.scan("example.com", "--passive", "--learn"); code == 0 || !strings.Contains(errOut, "passive") {
		t.Errorf("--passive --learn: %d %s", code, errOut)
	}
}

func TestKnownNamesFromAPipe(t *testing.T) {
	e := newEnv(t)
	out, errs, code := e.runCtx(t.Context(), "later.example.com and invented.example.com\n", append(e.args, "-d", "example.com", "--known", "-")...)
	if code != 0 || !strings.Contains(out, "later.example.com") || strings.Contains(out, "invented") {
		t.Errorf("%d %s %s", code, out, errs)
	}
}

func TestExitCodeWhenEverySourceFails(t *testing.T) {
	e := newEnv(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	e.app.Endpoints["anubis"] = down.URL
	for _, mode := range [][]string{{"--passive"}, nil} {
		out, errOut, code := e.scan(append([]string{"-d", "example.com", "--json"}, mode...)...)
		if code != exitNoSources {
			t.Errorf("%v: code %d, want %d; %s", mode, code, exitNoSources, errOut)
		}
		if !strings.Contains(errOut, "every source failed") {
			t.Errorf("%v: the warning is missing: %s", mode, errOut)
		}
		var doc struct {
			Scans []model.Result `json:"scans"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil || len(doc.Scans) != 1 || !doc.Scans[0].SourcesFailed {
			t.Errorf("%v: the results must still be written and say so: %v %q", mode, err, out)
		}
	}
}

func TestProfileIsShownAndFlagsWin(t *testing.T) {
	e := newEnv(t)
	_, errOut, code := e.scan("-d", "example.com", "--profile", "redteam", "--no-history")
	if code != 0 || !strings.Contains(errOut, "Profile redteam sets all_sources: true, dns_rate: 20, dns_workers: 10.") ||
		!strings.Contains(errOut, "This scan checks the names it finds with public resolvers only.") {
		t.Errorf("%d\n%s", code, errOut)
	}
	// --probe=false wins over the profile, and the description follows it.
	_, errOut, code = e.scan("-d", "example.com", "--profile", "bugbounty", "--probe=false", "--no-history")
	if code != 0 || !strings.Contains(errOut, "This scan guesses names. Options on the command line win") {
		t.Errorf("%d\n%s", code, errOut)
	}
}

func TestAgentsCannotUseProfiles(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"pentest", "deep", "bugbounty"} {
		m := e.talkScan(t, fmt.Sprintf(`{"domain":"example.com","mode":%q}`, p), "--allow-active")["1"]
		if _, failed := toolText(m); !failed {
			t.Errorf("an agent could start a scan with the profile %s", p)
		}
	}
}
