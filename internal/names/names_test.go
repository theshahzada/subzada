package names

import (
	"slices"
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	good := map[string]string{
		"WWW.Example.COM":                    "www.example.com",
		" www.example.com. ":                 "www.example.com",
		"*.example.com":                      "example.com",
		"*.*.dev.example.com":                "dev.example.com",
		"%.example.com":                      "example.com",
		".example.com":                       "example.com",
		"https://user@a.example.com:8443/x?": "a.example.com",
		"mail@example.com":                   "example.com",
		"a.example.com:443":                  "a.example.com",
		"u003ewww.example.com":               "www.example.com",
		"bücher.example.com":                 "xn--bcher-kva.example.com",
		"_dmarc.example.com":                 "_dmarc.example.com",
		"xn--bcher-kva.example.com":          "xn--bcher-kva.example.com",
	}
	for in, want := range good {
		if got, ok := Normalize(in); !ok || got != want {
			t.Errorf("Normalize(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", ".", "com", "a..example.com", "-a.example.com", "a-.example.com", "a b.example.com",
		"a.example.com;id", strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 130) + "com", "exa$mple.com"} {
		if got, ok := Normalize(in); ok {
			t.Errorf("Normalize(%q) = %q; want it rejected", in, got)
		}
	}
}

func TestParseRoot(t *testing.T) {
	for in, want := range map[string]string{
		"example.com": "example.com", "https://example.co.uk/": "example.co.uk", "dev.example.com": "dev.example.com",
		"someone.github.io": "someone.github.io",
	} {
		if got, err := ParseRoot(in); err != nil || got != want {
			t.Errorf("ParseRoot(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"co.uk", "com", "not a domain", "", "192.0.2.1", "http://192.0.2.1:80/"} {
		if got, err := ParseRoot(in); err == nil {
			t.Errorf("ParseRoot(%q) = %q; want an error", in, got)
		}
	}
}

func TestScope(t *testing.T) {
	s, err := NewScope("example.com", []string{"old.example.com", "*.dev.example.com", "", "# note"})
	if err != nil {
		t.Fatal(err)
	}
	for host, want := range map[string]bool{
		"example.com": true, "a.example.com": true, "a.old.example.com": true, "dev.example.com": true,
		"old.example.com": false, "x.dev.example.com": false, "x.y.dev.example.com": false,
		"evil-example.com": false, "example.com.evil.org": false, "com": false,
	} {
		if got := s.Contains(host); got != want {
			t.Errorf("Contains(%q) = %v, want %v", host, got, want)
		}
	}
	if _, err := NewScope("example.com", []string{"not valid!"}); err == nil {
		t.Error("an invalid exclusion was accepted")
	}
}

func TestExtract(t *testing.T) {
	text := `<a href="https://WWW.example.com/x">api.example.com.</a> evil-example.com a.example.com.evil.org
		b.example.community "c.example.com" *.d.example.com, e.example.com-x example.com`
	got := Extract(text, "example.com")
	want := []string{"www.example.com", "api.example.com", "c.example.com", "d.example.com"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// Output of other tools is often coloured.
func TestExtractFromColouredText(t *testing.T) {
	got := Extract("\x1b[31mwww.example.com\x1b[0m [\x1b[1;32mapi.example.com\x1b[0m]", "example.com")
	if !slices.Equal(got, []string{"www.example.com", "api.example.com"}) {
		t.Errorf("%v", got)
	}
}

func FuzzNormalize(f *testing.F) {
	for _, s := range []string{"a.example.com", "https://x@y.example.com:1/", "*.a.b", "u003eu003ea.b", "é.example"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		n, ok := Normalize(raw)
		if !ok {
			return
		}
		if !Valid(n) {
			t.Fatalf("Normalize(%q) = %q, which is not valid", raw, n)
		}
		if again, ok := Normalize(n); !ok || again != n {
			t.Fatalf("not stable: %q gives %q, then %q", raw, n, again)
		}
	})
}

func TestDomain(t *testing.T) {
	for in, want := range map[string]string{
		"a.b.example.com": "example.com", "example.com": "example.com", "x.example.co.uk": "example.co.uk", "co.uk": "", "com": "",
		"me.github.io": "github.io", "a.me.github.io": "github.io", "b.s3.eu-west-1.amazonaws.com": "amazonaws.com", "host.internal": "host.internal",
	} {
		if got, ok := Domain(in); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v, want %q", in, got, ok, want)
		}
	}
}
