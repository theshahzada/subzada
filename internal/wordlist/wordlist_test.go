package wordlist

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/theshahzada/subzada/internal/names"
)

func TestBuiltin(t *testing.T) {
	l := Builtin()
	if len(l) < 1000 {
		t.Fatalf("only %d labels", len(l))
	}
	seen := map[string]bool{}
	for _, w := range l {
		if seen[w] || !names.Valid(w+".example.com") {
			t.Errorf("bad label %q", w)
		}
		seen[w] = true
	}
	for _, w := range []string{"www", "mail", "api", "dev", "vpn"} {
		if !slices.Contains(l[:100], w) {
			t.Errorf("%s is not among the first 100 labels", w)
		}
	}
}

func TestLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(path, []byte("# note\nWWW\r\nwww\n\napi.dev # both\nbad!label\nmail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := Load(path)
	if err != nil || !slices.Equal(got, []string{"www", "api.dev", "mail"}) {
		t.Errorf("got %q, %v", got, err)
	}
	if err := os.WriteFile(path, []byte("# nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("an empty list was accepted")
	}
	if _, err := Load(filepath.Join(t.TempDir(), "none")); err == nil {
		t.Error("a missing file was accepted")
	}
}
