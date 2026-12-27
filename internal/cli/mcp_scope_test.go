package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// asked records the names that the resolvers are asked for.
func (e *env) asked() func() []string {
	var mu sync.Mutex
	var l []string
	for _, d := range e.dns {
		d.SetHook(func(_ dns.ResponseWriter, r *dns.Msg) bool {
			mu.Lock()
			l = append(l, strings.TrimSuffix(strings.ToLower(r.Question[0].Name), "."))
			mu.Unlock()
			return false
		})
	}
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(l) }
}

func TestAgentNeedsPermissionToGuess(t *testing.T) {
	e := newEnv(t)
	asked := e.asked()
	for _, args := range []string{`{"domain":"example.com","mode":"learn"}`, `{"domain":"example.com","mode":"probe"}`, `{"domain":"example.com","mode":"auto"}`,
		`{"domain":"example.com","names":["later.example.com"]}`} {
		if text, failed := toolText(e.talkScan(t, args)["1"]); !failed {
			t.Errorf("%s was served: %s", args, text)
		}
	}
	// A misspelled argument must not start an ordinary scan.
	for _, args := range []string{`{"domain":"example.com","scan_mode":"passive"}`, `{"domain":"example.com","exclude":["www.example.com"]}`, `{"mode":"passive"}`, `[]`} {
		m := e.talkScan(t, args)["1"]
		if text, failed := toolText(m); !failed {
			t.Errorf("%s was served: %s", args, text)
		}
	}
	if l := asked(); len(l) > 0 {
		t.Errorf("refused requests led to %d queries: %v", len(l), l)
	}
}

// Every tool and mode, and no question about an excluded host or another domain.
func TestAgentStaysInsideTheScope(t *testing.T) {
	e := newEnv(t)
	e.name = append(e.name, "secret.example.com", "www.example.org")
	asked := e.asked()
	for _, args := range []string{`{"domain":"example.com"}`, `{"domain":"example.com","mode":"learn"}`, `{"domain":"example.com","mode":"auto"}`, `{"domain":"example.com","mode":"probe"}`,
		`{"domain":"example.com","names":["api.example.com","x.secret.example.com","www.example.org"]}`} {
		text, failed := toolText(e.talkScan(t, args, "--allow-active", "--exclude", "api.example.com,secret.example.com,*.secret.example.com")["1"])
		if failed || strings.Contains(text, `"host":"api.example.com"`) {
			t.Errorf("%s: %s", args, text)
		}
	}
	for _, n := range asked() {
		inside := n == "example.com" || strings.HasSuffix(n, ".example.com") || strings.HasSuffix(n, ".cymru.com") || strings.HasSuffix(n, ".arpa")
		if n == "api.example.com" || strings.HasSuffix(n, "secret.example.com") || !inside {
			t.Errorf("DNS was asked for %s", n)
		}
	}
	if _, _, code := e.run("mcp", "--allow-active"); code != 2 {
		t.Error("--allow-active without a domain was accepted")
	}
}

func TestExclusionsInTheConfiguration(t *testing.T) {
	e := newEnv(t)
	asked := e.asked()
	if err := os.WriteFile(filepath.Join(e.home, "config.yaml"), []byte("exclude: [api.example.com]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, errs, code := e.scan("-d", "example.com")
	if code != 0 || strings.Contains(out, "api.") || slices.Contains(asked(), "api.example.com") {
		t.Errorf("%d %s %s", code, out, errs)
	}
}

// Whatever the user prefers for their own scans, a mode of the agent is the same.
func TestAgentModesIgnoreTheDefaults(t *testing.T) {
	e := newEnv(t)
	conf := fmt.Sprintf("defaults: {sources: [anubis], resolvers: [%s], brute: true, permute: true, zone_checks: true, network: true, probe: true}\n", e.dns[0].Addr)
	if err := os.WriteFile(filepath.Join(e.home, "config.yaml"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	s := e.serve(t)
	s.ask(tool(1, "start_scan", `{"domain":"example.com"}`))
	var text string
	for range 200 {
		m := s.ask(tool(2, "scan_status", `{"job":"scan-1"}`))
		if text, _ = toolText(m); !strings.Contains(text, "running") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	m := s.ask(tool(3, "scan_result", `{"job":"scan-1"}`))
	text, failed := toolText(m)
	if failed || !strings.Contains(text, `"modes":["passive","resolve"]`) {
		t.Errorf("%s", text)
	}
	if o, _ := m["result"].(map[string]any)["structuredContent"].(map[string]any); o["domain"] != "example.com" {
		t.Errorf("no structured answer: %v", m)
	}
	if _, failed := toolText(s.ask(tool(4, "scan_result", `{"job":"scan-9"}`))); !failed {
		t.Error("an unknown job has a result")
	}
}

func TestAgentCancelsAJob(t *testing.T) {
	e := newEnv(t)
	hold := make(chan struct{})
	for _, d := range e.dns {
		d.SetHook(func(dns.ResponseWriter, *dns.Msg) bool { <-hold; return false })
	}
	defer close(hold)
	conf := fmt.Sprintf("defaults: {sources: [anubis], resolvers: [%s], check_resolvers: false}\n", e.dns[0].Addr)
	if err := os.WriteFile(filepath.Join(e.home, "config.yaml"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	s := e.serve(t)
	s.ask(tool(1, "start_scan", `{"domain":"example.com"}`))
	if _, failed := toolText(s.ask(tool(2, "start_scan", `{"domain":"example.com"}`))); !failed {
		t.Error("two scans at once")
	}
	s.ask(tool(3, "cancel_scan", `{"job":"scan-1"}`))
	for range 300 {
		if text, _ := toolText(s.ask(tool(4, "scan_status", `{"job":"scan-1"}`))); strings.Contains(text, `"cancelled"`) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the job was not cancelled")
}

type session struct {
	t   *testing.T
	in  io.Writer
	out *os.File
	n   int // answers read so far
}

// serve runs the server until the end of the test.
func (e *env) serve(t *testing.T, flags ...string) *session {
	t.Helper()
	r, w := io.Pipe()
	out, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	errs, err := os.Create(filepath.Join(t.TempDir(), "err"))
	if err != nil {
		t.Fatal(err)
	}
	app := *e.app
	app.Stdin, app.Stdout, app.Stderr = r, out, errs
	done := make(chan struct{})
	go func() {
		defer close(done)
		app.Main(t.Context(), append([]string{"mcp", "--allow", "example.com"}, flags...))
	}()
	t.Cleanup(func() { _ = w.Close(); <-done; _ = out.Close(); _ = errs.Close() })
	return &session{t: t, in: w, out: out}
}

// ask sends one request and waits for the next answer.
func (s *session) ask(line string) map[string]any {
	s.t.Helper()
	if _, err := io.WriteString(s.in, line+"\n"); err != nil {
		s.t.Fatal(err)
	}
	for range 500 {
		b, _ := os.ReadFile(s.out.Name())
		if l := strings.Split(string(b), "\n"); len(l) > s.n+1 {
			s.n++
			var m map[string]any
			if err := json.Unmarshal([]byte(l[s.n-1]), &m); err != nil {
				s.t.Fatal(err)
			}
			return m
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.t.Fatalf("no answer to %s", line)
	return nil
}
