package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func load(t *testing.T, text string) *File {
	t.Helper()
	f, err := Load(write(t, text), true)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestPrecedence(t *testing.T) {
	f := load(t, `
defaults: {dns_rate: 77, probe_timeout: 3s, ports: [8443]}
profiles:
  mine: {dns_rate: 88, probe: true}
`)
	o, err := f.Options("")
	if err != nil || o.DNSRate != 77 || o.ProbeTimeout != 3*time.Second || !slices.Equal(o.Ports, []int{8443}) || o.DNSWorkers != Default().DNSWorkers {
		t.Errorf("%+v, %v", o, err)
	}
	if o, err = f.Options("mine"); err != nil || o.DNSRate != 88 || !o.Probe || !slices.Equal(o.Ports, []int{8443}) {
		t.Errorf("%+v, %v", o, err)
	}
	if o, err = f.Options("gentle"); err != nil || o.DNSRate != 30 {
		t.Errorf("%+v, %v", o, err)
	}
	if _, err = f.Options("none"); err == nil || !strings.Contains(err.Error(), "mine") {
		t.Errorf("unknown profile: %v", err)
	}
}

func TestBuiltinProfilesAreValid(t *testing.T) {
	for _, n := range (&File{}).ProfileNames() {
		o, err := (&File{}).Options(n)
		if err == nil {
			err = o.Validate()
		}
		if err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestMistakesAreReported(t *testing.T) {
	for _, text := range []string{"defualts: {}", "keys: 5\n", "defaults: {dns_rat: 5}", "defaults: {dns_rate: many}"} {
		f, err := Load(write(t, text), true)
		if err == nil {
			_, err = f.Options("")
		}
		if err == nil {
			t.Errorf("accepted: %s", text)
		}
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none"), true); err == nil {
		t.Error("a missing required file was accepted")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none"), false); err != nil {
		t.Error(err)
	}
	if _, err := Load(write(t, ""), true); err != nil {
		t.Errorf("an empty file: %v", err)
	}
}

func TestKeysAndWebhooks(t *testing.T) {
	f := load(t, "keys:\n  shodan: one\n  GitHub: [a, ' b ', '']\n  censys:\n  fofa: \"\"\nwebhooks: https://hooks.example.com/x\n")
	got := f.APIKeys([]string{"SUBZADA_KEY_SHODAN=two, three", "SUBZADA_KEY_CHAOS=", "PATH=x"})
	if len(got) != 2 || !slices.Equal(got["shodan"], []string{"two", "three"}) || !slices.Equal(got["github"], []string{"a", "b"}) {
		t.Errorf("%v", got)
	}
	if u := f.WebhookURLs(func(string) string { return "" }); !slices.Equal(u, []string{"https://hooks.example.com/x"}) {
		t.Errorf("%v", u)
	}
	if u := f.WebhookURLs(func(string) string { return "https://a.example/1,https://b.example/2" }); len(u) != 2 {
		t.Errorf("%v", u)
	}
}

func TestValidate(t *testing.T) {
	for name, change := range map[string]func(*Options){
		"workers": func(o *Options) { o.DNSWorkers = 0 }, "rate": func(o *Options) { o.DNSRate = -1 }, "depth": func(o *Options) { o.Depth = 11 },
		"wildcard": func(o *Options) { o.WildcardMode = "maybe" }, "port": func(o *Options) { o.Ports = []int{70000} },
		"passive and active": func(o *Options) { o.Resolve, o.Brute = false, true }, "screenshots alone": func(o *Options) { o.Screenshots = "x" },
	} {
		o := Default()
		if err := o.Validate(); err != nil {
			t.Fatal(err)
		}
		if change(&o); o.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTemplateAndSetKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new", "config.yaml")
	sources := [][2]string{{"shodan", "https://shodan.example"}, {"github", "https://github.example"}}
	if err := WriteTemplate(path, sources); err != nil {
		t.Fatal(err)
	}
	if err := WriteTemplate(path, sources); !errors.Is(err, fs.ErrExist) {
		t.Errorf("overwriting gave %v", err)
	}
	if st, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v", st.Mode(), err)
	}
	steps := []struct {
		source, key string
		add         bool
		want        []string
	}{
		{"shodan", "first", false, []string{"first"}},
		{"shodan", "second: #odd", true, []string{"first", "second: #odd"}},
		{"shodan", "third", false, []string{"third"}},
		{"unlisted", "x", true, []string{"x"}},
	}
	for _, s := range steps {
		if err := SetKey(path, s.source, s.key, s.add); err != nil {
			t.Fatal(err)
		}
		f, err := Load(path, true)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.APIKeys(nil)[s.source]; !slices.Equal(got, s.want) {
			t.Errorf("after %+v: %q", s, got)
		}
	}
	b, _ := os.ReadFile(path)
	for _, want := range []string{"# Subzada configuration", "https://shodan.example", "https://github.example", "# Your own profiles", "#   bounty:"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("the comment %q was lost:\n%s", want, b)
		}
	}
	if st, _ := os.Stat(path); runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Errorf("mode after a change: %v", st.Mode())
	}
	for _, text := range []string{"", "keys:\n", "defaults: {dns_rate: 5}\n"} {
		p := write(t, text)
		if err := SetKey(p, "chaos", "k", false); err != nil {
			t.Errorf("%q: %v", text, err)
		} else if f, err := Load(p, true); err != nil || !slices.Equal(f.APIKeys(nil)["chaos"], []string{"k"}) {
			t.Errorf("%q: %v", text, err)
		}
	}
}

func TestExposed(t *testing.T) {
	p := write(t, "")
	if Exposed(p) {
		t.Error("a private file counts as exposed")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, 0o644); err != nil {
			t.Fatal(err)
		}
		if !Exposed(p) {
			t.Error("a readable file does not count as exposed")
		}
	}
}

func TestBuiltinProfilesOnlyNameExistingOptions(t *testing.T) {
	f := &File{}
	for n := range builtinProfiles {
		settings, err := f.ProfileSettings(n)
		if err != nil {
			t.Fatal(n, err)
		}
		for _, s := range settings {
			key, _, _ := strings.Cut(s, ":")
			if !profileKeys[key] {
				t.Errorf("profile %s sets %s, which is not a stage, a limit or a rate", n, key)
			}
		}
	}
}

func TestProfilesSayWhatTheySend(t *testing.T) {
	f := &File{}
	for _, c := range []struct {
		profile string
		want    []string
	}{
		{"passive", []string{"asks only the passive sources, nothing goes to the target"}},
		{"redteam", []string{"checks the names it finds with public resolvers only"}},
		{"bugbounty", []string{"guesses names", "sends HTTP requests to the hosts it finds"}},
		{"pentest", []string{"guesses names", "asks the domain's name servers for zone transfers", "sends HTTP requests to the hosts it finds",
			"asks public services about the addresses it finds"}},
	} {
		o, err := f.Options(c.profile)
		if err != nil {
			t.Fatal(err)
		}
		if got := o.Contacts(); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.profile, got, c.want)
		}
	}
	got, _ := f.ProfileSettings("redteam")
	if !slices.Equal(got, []string{"all_sources: true", "dns_rate: 20", "dns_workers: 10"}) {
		t.Errorf("redteam settings: %q", got)
	}
}

func TestProfileSettingsHideSecrets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	text := "profiles:\n  mine:\n    proxy: http://bob:hidden-pass@127.0.0.1:1\n    headers: {Authorization: Bearer hidden-token}\n    dns_rate: 50\n"
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := Load(p, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.ProfileSettings("mine")
	if want := []string{"proxy (value not shown)", "headers (value not shown)", "dns_rate: 50"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("%q, %v, want %q", got, err, want)
	}
}
