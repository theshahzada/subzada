package source

import (
	"encoding/json"
	"strings"
	"testing"
)

// A plugin file can be damaged, and a service can answer with anything.
func FuzzPlugin(f *testing.F) {
	f.Add([]byte("name: x\nurl: https://x.example/{domain}\nextract: json\npath: a.*.b\n"), `{"a":[{"b":"www.example.com"},{"b":["x"]},3]}`, "a.*.b")
	f.Add([]byte("name: y\ncommand: [x, '{domain}']\nregex: '(a+)+$'\n"), `[[[["a"]]]]`, "*.*.*")
	f.Add([]byte("name: [\nrate: 1/0"), `null`, "")
	f.Fuzz(func(t *testing.T, file []byte, answer, path string) {
		if s, err := ParsePlugin(file); err == nil {
			if in := s.Info(); in.Name == "" || strings.ContainsAny(in.Name, "/\\ ") {
				t.Errorf("accepted the name %q", in.Name)
			}
		}
		var v any
		if json.Unmarshal([]byte(answer), &v) == nil {
			walk(v, strings.Split(path, "."), func(string) {})
		}
	})
}
