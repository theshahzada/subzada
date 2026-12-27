package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/config"
)

// checkEnv has a zone with a wildcard, a dangling alias and a real host whose
// address differs from the wildcard's.
func checkEnv(t *testing.T) (*env, []string) {
	e := newEnv(t)
	for _, d := range e.dns {
		d.SetHook(func(w dns.ResponseWriter, q *dns.Msg) bool {
			name := strings.ToLower(q.Question[0].Name)
			if !strings.HasSuffix(name, ".wild.example.com.") {
				return false
			}
			m := new(dns.Msg)
			m.SetReply(q)
			ip := "192.0.2.9"
			if name == "real.wild.example.com." {
				ip = "192.0.2.1"
			}
			if q.Question[0].Qtype == dns.TypeA {
				rr, _ := dns.NewRR(name + " 60 A " + ip)
				m.Answer = append(m.Answer, rr)
			}
			_ = w.WriteMsg(m)
			return true
		})
	}
	return e, []string{"check", "--resolvers", e.dns[0].Addr + "," + e.dns[1].Addr}
}

func TestCheckTellsWhatEachNameIs(t *testing.T) {
	e, args := checkEnv(t)
	in := "www.example.com\nhttps://api.example.com/login\nWWW.example.com.\ngone.example.com\nx1.wild.example.com\nreal.wild.example.com\n!!\nwww.example.org\n"
	out, errOut, code := e.runCtx(t.Context(), in, args...)
	want := []string{"api.example.com", "real.wild.example.com", "www.example.com", "www.example.org"}
	if code != 0 || !slices.Equal(sortedLines(out), want) {
		t.Fatalf("code %d, %q, %s", code, out, errOut)
	}
	for _, s := range []string{"6 names: 4 live, 1 only a wildcard answers, 1 dead", "1 line without a host name"} {
		if !strings.Contains(errOut, s) {
			t.Errorf("%q is missing in %s", s, errOut)
		}
	}
	out, errOut, code = e.runCtx(t.Context(), in, append(args, "--json", "--silent", "-d", "example.com", "--exclude", "api.example.com")...)
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var c checked
		if err := json.Unmarshal([]byte(l), &c); err != nil || c.Reason == "" {
			t.Fatalf("%q: %v", l, err)
		}
		got[c.Host] = string(c.Status)
	}
	if code != 0 || errOut != "" || len(got) != 4 || got["gone.example.com"] != "dead" || got["x1.wild.example.com"] != "wildcard" || got["real.wild.example.com"] != "live" {
		t.Errorf("code %d, %v, %q", code, got, errOut)
	}
	// Nothing is stored, or the next scan would report wrong changes.
	if _, err := os.Stat(filepath.Join(e.home, "history")); !os.IsNotExist(err) {
		t.Errorf("a check left history: %v", err)
	}
}

func TestCheckArguments(t *testing.T) {
	e, args := checkEnv(t)
	if out, _, code := e.run(append(args, "www.example.com", "gone.example.com")...); code != 0 || out != "www.example.com\n" {
		t.Errorf("names as arguments: %d %q", code, out)
	}
	list, file := filepath.Join(t.TempDir(), "names.txt"), filepath.Join(t.TempDir(), "out.txt")
	if err := os.WriteFile(list, []byte("api.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := e.run(append(args, "-l", list, "-o", file)...); code != 0 || out != "" {
		t.Errorf("%d %q %s", code, out, errOut)
	}
	if b, _ := os.ReadFile(file); string(b) != "api.example.com\n" {
		t.Errorf("file: %q", b)
	}
	for _, bad := range [][]string{{"--brute", "www.example.com"}, {"-s", "anubis", "www.example.com"}, {}} {
		if _, _, code := e.run(append(args, bad...)...); code != exitUsage {
			t.Errorf("%v: code %d", bad, code)
		}
	}
	for _, f := range checkFlags {
		var s scanArgs
		o := config.Default()
		if scanFlags(&s, &o).Lookup(strings.TrimPrefix(f, "--")) == nil {
			t.Errorf("%s does not exist", f)
		}
	}
}

func TestAgentChecksNames(t *testing.T) {
	e, _ := checkEnv(t)
	call := tool(1, "check_names", `{"domain":"example.com","names":["www.example.com","gone.example.com","x1.wild.example.com","www.example.org","--brute","pay.example.com"]}`)
	for _, a := range [][]string{nil, {"--allow", "example.com"}} {
		if text, failed := toolText(e.talk(a, call)["1"]); !failed {
			t.Errorf("%v: allowed: %s", a, text)
		}
	}
	var m map[string]any
	if err := json.Unmarshal(e.scanOutput(t, call, "--allow-active", "--exclude", "pay.example.com"), &m); err != nil {
		t.Fatal(err)
	}
	text, failed := toolText(m)
	var r struct {
		Exist, Not []checked
		Ignored    []string
	}
	if err := json.Unmarshal([]byte(strings.Replace(text, "not_confirmed", "not", 1)), &r); failed || err != nil {
		t.Fatal(text, err)
	}
	if len(r.Exist) != 1 || r.Exist[0].Host != "www.example.com" || len(r.Not) != 2 || !slices.Equal(r.Ignored, []string{"www.example.org", "--brute", "pay.example.com"}) {
		t.Error(text)
	}
}
