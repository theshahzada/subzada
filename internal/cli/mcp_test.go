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
	if !slices.Equal(names, []string{"list_scans", "get_overview", "get_hosts", "explain_host"}) {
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
		if st, err := os.Stat(p.answer.Name()); err == nil && st.Size() > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	return 0, io.EOF
}

func TestAgentMayScanAllowedDomains(t *testing.T) {
	e := newEnv(t)
	conf := fmt.Sprintf("defaults:\n  sources: [anubis]\n  resolvers: [%s]\n  history: false\n", strings.ReplaceAll(e.args[3], ",", ", "))
	if err := os.WriteFile(filepath.Join(e.home, "config.yaml"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	if e.app.Stdout, err = os.Create(filepath.Join(t.TempDir(), "out")); err != nil {
		t.Fatal(err)
	}
	defer e.app.Stdout.Close()
	if e.app.Stderr, err = os.Create(filepath.Join(t.TempDir(), "err")); err != nil {
		t.Fatal(err)
	}
	defer e.app.Stderr.Close()
	e.app.Stdin = patient{strings.NewReader(tool(1, "scan_domain", `{"domain":"example.com","mode":"standard"}`) + "\n"), e.app.Stdout}
	if code := e.app.Main(t.Context(), []string{"mcp", "--allow", "example.com"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	b, err := os.ReadFile(e.app.Stdout.Name())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("other output than the protocol: %q", b)
	}
	if text, failed := toolText(m); failed || !strings.Contains(text, `"live":3`) {
		t.Errorf("%v %s", failed, text)
	}
}
