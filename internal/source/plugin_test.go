package source

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	// The command plugin test runs this test binary as the external program.
	if os.Getenv("SUBZADA_TEST_PLUGIN") == "1" {
		fmt.Println("found cmd." + os.Args[len(os.Args)-1])
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestPlugins(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Token") != testKey {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/json/example.com":
			fmt.Fprint(w, `{"results":[{"host":"a.example.com"},{"host":"b.example.com"}],"labels":["x","y"]}`)
		case "/text":
			fmt.Fprint(w, `host=c.example.com; other=d.example.org`)
		}
	}))
	defer srv.Close()
	head := "name: mine\nkey: required\nrate: 1000/s\nheaders: {X-Token: \"{{key}}\"}\n"
	for _, c := range []struct {
		yaml string
		want []string
	}{
		{"url: " + srv.URL + "/json/{{domain}}\nextract: json\npath: results.*.host\n", []string{"a.example.com", "b.example.com"}},
		{"url: " + srv.URL + "/json/{{domain}}\nextract: json\npath: labels\nrelative: true\n", []string{"x.example.com", "y.example.com"}},
		{"url: " + srv.URL + "/text\n", []string{"c.example.com"}},
		{"url: " + srv.URL + "/text\nextract: regex\npattern: 'host=([^;]+)'\n", []string{"c.example.com"}},
	} {
		s, err := ParsePlugin([]byte(head + c.yaml))
		if err != nil {
			t.Fatalf("%s: %v", c.yaml, err)
		}
		if got, status, reason := runSource(t, s, []string{testKey}); status != "ok" || !slices.Equal(got, c.want) {
			t.Errorf("%s: %s %s %v", c.yaml, status, reason, got)
		}
	}
}

func TestCommandPlugin(t *testing.T) {
	t.Setenv("SUBZADA_TEST_PLUGIN", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s, err := ParsePlugin(fmt.Appendf(nil, "name: tool\ncommand: ['%s', '--', '{{domain}}']\n", exe))
	if err != nil {
		t.Fatal(err)
	}
	if got, status, reason := runSource(t, s, nil); status != "ok" || !slices.Equal(got, []string{"cmd.example.com"}) {
		t.Errorf("%s %s %v", status, reason, got)
	}
	s, _ = ParsePlugin([]byte("name: tool\ncommand: [no-such-program-at-all]\n"))
	if _, status, _ := runSource(t, s, nil); status != "failed" {
		t.Errorf("a missing program gave %s", status)
	}
}

func TestPluginErrors(t *testing.T) {
	for _, y := range []string{
		"", "name: x\nurl: https://a.b/", "name: good\n", "name: good\nurl: file:///etc/passwd", "name: good\nurl: https://a.b/\ncommand: [x]",
		"name: good\nurl: https://a.b/\nextract: json", "name: good\nurl: https://a.b/\nextract: regex\npattern: abc",
		"name: good\nurl: https://a.b/\nextract: xml", "name: good\nurl: https://a.b/\nkey: maybe", "name: good\nurl: https://a.b/\nrate: fast",
		"name: good\nurl: https://a.b/\nunknown: 1", "name: Bad Name\nurl: https://a.b/",
	} {
		if _, err := ParsePlugin([]byte(y)); err == nil {
			t.Errorf("accepted: %q", y)
		}
	}
	dir := t.TempDir()
	if l, err := LoadPlugins(filepath.Join(dir, "none")); err != nil || l != nil {
		t.Errorf("a missing directory gave %v, %v", l, err)
	}
	for name, text := range map[string]string{"a.yaml": "name: first\nurl: https://a.b/\n", "b.yml": "name: second\nurl: https://a.b/\n", "notes.txt": "x"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if l, err := LoadPlugins(dir); err != nil || len(l) != 2 {
		t.Errorf("got %v, %v", l, err)
	}
}

// What arrived before a response became too large is still worth having.
func TestPluginKeepsThePartBeforeAnError(t *testing.T) {
	defer func(old int64) { maxBody = old }(maxBody)
	maxBody = 1000
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "host=a.example.com;\n"+strings.Repeat("x\n", 1000))
	}))
	defer srv.Close()
	for _, extract := range []string{"", "extract: regex\npattern: 'host=([^;]+)'\n"} {
		s, err := ParsePlugin([]byte("name: mine\nrate: 1000/s\nurl: " + srv.URL + "\n" + extract))
		if err != nil {
			t.Fatal(err)
		}
		if got, status, reason := runSource(t, s, nil); status != "partial" || !slices.Equal(got, []string{"a.example.com"}) {
			t.Errorf("%q: %s %s %v", extract, status, reason, got)
		}
	}
}
