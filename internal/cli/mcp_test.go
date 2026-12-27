package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// talk sends one line for each request and returns the answers by their id.
func (e *env) talk(args []string, lines ...string) map[string]map[string]any {
	e.t.Helper()
	out, errs, code := e.runCtx(e.t.Context(), strings.Join(lines, "\n")+"\n", append([]string{"mcp"}, args...)...)
	if code != 0 {
		e.t.Fatalf("exit %d: %s", code, errs)
	}
	got := map[string]map[string]any{}
	for l := range strings.Lines(out) {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			e.t.Fatalf("not a message: %q", l)
		}
		got[fmt.Sprint(m["id"])] = m
	}
	return got
}

func toolText(m map[string]any) (text string, failed bool) {
	r, _ := m["result"].(map[string]any)
	c, _ := r["content"].([]any)
	if len(c) == 0 {
		return fmt.Sprint(m), true
	}
	return c[0].(map[string]any)["text"].(string), r["isError"].(bool)
}

func tool(id int, name, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, name, args)
}

// What a hostile page may talk an agent into must lead nowhere.
func TestAgentCannotLeaveItsLimits(t *testing.T) {
	e := newEnv(t)
	if _, errs, code := e.run(append(e.args, "example.com")...); code != 0 {
		t.Fatal(errs)
	}
	secret := filepath.Join(e.home, "config.yaml")
	before, _ := os.ReadFile(secret)
	got := e.talk([]string{"--allow", "example.com"},
		tool(1, "get_overview", `{"domain":"../../example.com"}`), tool(2, "get_report", `{"domain":"..\\..\\example.com"}`),
		tool(3, "explain_host", `{"host":"--config=/etc/passwd"}`), tool(4, "explain_host", `{"host":"../config.yaml"}`),
		tool(5, "scan_domain", `{"domain":"example.org"}`), tool(6, "scan_domain", `{"domain":"example.com --notify"}`),
		tool(7, "scan_domain", `{"domain":"example.com","mode":"probe --screenshots x"}`), tool(8, "run_command", `{"command":"whoami"}`),
		tool(9, "scan_domain", `{"domain":"sub.example.com"}`), tool(10, "scan_domain", `{"domain":"EXAMPLE.ORG#example.com"}`))
	for id := 1; id <= 10; id++ {
		m := got[fmt.Sprint(id)]
		if text, failed := toolText(m); !failed || strings.Contains(text, "keys:") {
			t.Errorf("request %d was served: %s", id, text)
		}
	}
	if after, _ := os.ReadFile(secret); string(after) != string(before) {
		t.Error("the configuration changed")
	}
	// Names are data for a file, never options.
	inject := e.talkScan(t, `{"domain":"example.com","mode":"standard","names":["--ai","-o","x\n--notify","www.example.org","$(whoami).example.com"]}`, "--allow-active")
	if text, _ := toolText(inject["1"]); !strings.Contains(text, `"exist":[]`) {
		t.Error(text)
	}
}

func TestAgentInterface(t *testing.T) {
	e := newEnv(t)
	if _, errs, code := e.run(append(e.args, "example.com")...); code != 0 {
		t.Fatal(errs)
	}
	got := e.talk(nil,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		tool(3, "list_scans", `{}`),
		tool(4, "get_hosts", `{"domain":"example.com","search":"API","limit":5}`),
		tool(5, "get_overview", `{"domain":"example.com"}`),
		tool(6, "explain_host", `{"host":"www.example.com"}`),
		tool(7, "scan_domain", `{"domain":"example.com"}`),
		tool(8, "get_hosts", `{"domain":"example.org"}`),
		`{"jsonrpc":"2.0","id":9,"method":"nonsense"}`,
		`{broken`,
		`{"jsonrpc":"2.0","id":10,"method":"ping"}`,
	)
	init := got["1"]["result"].(map[string]any)
	if init["protocolVersion"] != "2025-06-18" || init["serverInfo"].(map[string]any)["name"] != "subzada" {
		t.Errorf("initialize: %v", init)
	}
	var names []string
	for _, x := range got["2"]["result"].(map[string]any)["tools"].([]any) {
		names = append(names, x.(map[string]any)["name"].(string))
	}
	if !slices.Equal(names, []string{"list_scans", "get_overview", "get_hosts", "get_report", "explain_host", "learn_patterns"}) {
		t.Errorf("tools without --allow: %v", names)
	}
	for id, want := range map[string]string{"3": `"example.com"`, "4": `"matching":1`, "5": `"live":3`, "6": "Named by"} {
		if text, failed := toolText(got[id]); failed || !strings.Contains(text, want) {
			t.Errorf("answer %s: %v %s", id, failed, text)
		}
	}
	if text, _ := toolText(got["5"]); strings.Contains(text, `"hosts":[`) && strings.Contains(text, `"host":"www`) {
		t.Errorf("the overview lists hosts: %s", text)
	}
	if text, failed := toolText(got["7"]); !failed || !strings.Contains(text, "not allowed") {
		t.Errorf("a scan ran without permission: %s", text)
	}
	if text, failed := toolText(got["8"]); !failed || !strings.Contains(text, "no stored scan") {
		t.Errorf("unknown domain: %s", text)
	}
	if got["9"]["error"] == nil || got["<nil>"]["error"] == nil || got["10"]["result"] == nil {
		t.Errorf("protocol errors: %v %v %v", got["9"], got["<nil>"], got["10"])
	}
	if _, _, code := e.run("mcp", "--allow", "com"); code != 2 {
		t.Errorf("a whole top-level domain was allowed: %d", code)
	}
}

// patient hands out one request and ends the input only after the answer.
type patient struct {
	line   *strings.Reader
	answer *os.File
}

func (p patient) Read(b []byte) (int, error) {
	if n, _ := p.line.Read(b); n > 0 {
		return n, nil
	}
	for range 200 {
		if b, err := os.ReadFile(p.answer.Name()); err == nil && strings.Contains(string(b), `"id":`) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 0, io.EOF
}

// talkScan asks for one scan of example.com, which is allowed, and waits for it.
func (e *env) talkScan(t *testing.T, args string, flags ...string) map[string]map[string]any {
	t.Helper()
	b := e.scanOutput(t, tool(1, "scan_domain", args), flags...)
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("not one message: %q", b)
	}
	return map[string]map[string]any{"1": m}
}

// scanOutput returns everything the server writes for one request.
func (e *env) scanOutput(t *testing.T, request string, flags ...string) []byte {
	t.Helper()
	conf := fmt.Sprintf("defaults:\n  sources: [anubis]\n  resolvers: [%s]\n  history: false\n  check_resolvers: false\n", strings.ReplaceAll(e.args[3], ",", ", "))
	if err := os.WriteFile(filepath.Join(e.home, "config.yaml"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	old := *e.app
	defer func() { *e.app = old }()
	out, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	errs, err := os.Create(filepath.Join(t.TempDir(), "err"))
	if err != nil {
		t.Fatal(err)
	}
	defer errs.Close()
	e.app.Stdout, e.app.Stderr = out, errs
	e.app.Stdin = patient{strings.NewReader(request + "\n"), out}
	if code := e.app.Main(t.Context(), append([]string{"mcp", "--allow", "example.com"}, flags...)); code != 0 {
		t.Fatalf("exit %d", code)
	}
	b, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A client that asks for progress hears from a long scan until its answer.
func TestAgentHearsProgress(t *testing.T) {
	defer func(d time.Duration) { heartbeatEvery = d }(heartbeatEvery)
	heartbeatEvery = time.Millisecond
	e := newEnv(t)
	b := e.scanOutput(t, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan_domain","arguments":{"domain":"example.com"},"_meta":{"progressToken":"tok-1"}}}`)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	last := -1.0
	for i, l := range lines {
		var m struct {
			ID     int
			Method string
			Params struct {
				Token    string `json:"progressToken"`
				Progress float64
			}
		}
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("not a message: %q", l)
		}
		if i == len(lines)-1 {
			if m.ID != 1 {
				t.Errorf("the last message is not the answer: %q", l)
			}
		} else if m.Method != "notifications/progress" || m.Params.Token != "tok-1" || m.Params.Progress <= last {
			t.Errorf("bad progress after %v: %q", last, l)
		}
		last = m.Params.Progress
	}
	if len(lines) < 2 {
		t.Error("no progress")
	}
}

func TestAgentGetsGuesses(t *testing.T) {
	e := newEnv(t)
	e.name = []string{"www.example.com", "api.example.com"}
	if _, errs, code := e.run(append(e.args, "example.com")...); code != 0 {
		t.Fatal(errs)
	}
	got := e.talk(nil, tool(1, "learn_patterns", `{"domain":"example.com","limit":5}`), tool(2, "learn_patterns", `{"domain":"example.net"}`))
	text, failed := toolText(got["1"])
	var p struct {
		Patterns struct{ Names int }
		Guesses  []string `json:"unchecked_guesses"`
	}
	if err := json.Unmarshal([]byte(text), &p); failed || err != nil || p.Patterns.Names < 2 || len(p.Guesses) != 5 {
		t.Errorf("%v %v %s", failed, err, text)
	}
	if slices.Contains(p.Guesses, "www.example.com") {
		t.Errorf("a known name as a guess: %v", p.Guesses)
	}
	if _, failed := toolText(got["2"]); !failed {
		t.Error("guesses without a scan")
	}
}

func TestAgentMayScanAllowedDomains(t *testing.T) {
	e := newEnv(t)
	m := e.talkScan(t, `{"domain":"example.com","mode":"standard"}`)["1"]
	if text, failed := toolText(m); failed || !strings.Contains(text, `"live":3`) {
		t.Errorf("%v %s", failed, text)
	}
}

// A real model looked for two names at once and filtered by priority as well.
// An empty answer without a word would mean to it that neither exists.
func TestAgentSearchesForSeveralNames(t *testing.T) {
	e := newEnv(t)
	e.talkScan(t, `{"domain":"example.com"}`)
	got := e.talk(nil, tool(1, "get_hosts", `{"domain":"example.com","search":"www.example.com, nothing.example.com,"}`),
		tool(2, "get_hosts", `{"domain":"example.com","search":"nothing.example.com"}`))
	if text, _ := toolText(got["1"]); !strings.Contains(text, `"matching":1`) || strings.Contains(text, "note") {
		t.Error(text)
	}
	if text, _ := toolText(got["2"]); !strings.Contains(text, `"matching":0`) || !strings.Contains(text, "the scan has 3 hosts") {
		t.Error(text)
	}
}

// An agent can propose names itself. DNS decides which of them are real.
func TestAgentProposesNames(t *testing.T) {
	e := newEnv(t)
	got := e.talkScan(t, `{"domain":"example.com","mode":"learn","names":["later.example.com","invented.example.com","www.example.org"]}`, "--allow-active")
	if text, failed := toolText(got["1"]); failed || !strings.Contains(text, `"exist":["later.example.com"],"not_confirmed":["invented.example.com","www.example.org"]`) {
		t.Fatal(text)
	}
	got = e.talk(nil, tool(2, "get_hosts", `{"domain":"example.com"}`), tool(3, "get_report", `{"domain":"example.com"}`), tool(4, "get_report", `{"domain":"example.net"}`))
	hosts, _ := toolText(got["2"])
	if !strings.Contains(hosts, "later.example.com") || strings.Contains(hosts, "invented") || strings.Contains(hosts, "example.org") {
		t.Errorf("hosts: %s", hosts)
	}
	if report, failed := toolText(got["3"]); failed || !strings.Contains(report, "## Naming patterns") {
		t.Errorf("report: %s", report)
	}
	if _, failed := toolText(got["4"]); !failed {
		t.Error("a report without a scan")
	}
	got = e.talkScan(t, `{"domain":"example.com","mode":"passive","names":["www.example.com"]}`, "--allow-active")
	if _, failed := toolText(got["1"]); !failed {
		t.Error("names were accepted in passive mode")
	}
}
