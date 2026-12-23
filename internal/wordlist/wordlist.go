// Package wordlist holds the built-in label list and reads custom ones.
package wordlist

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"os"
	"strings"
)

//go:embed labels.txt
var builtin string

// Builtin returns the built-in labels, most common first.
func Builtin() []string {
	l, _ := parse(strings.NewReader(builtin))
	return l
}

// Load reads labels from a file, one per line. Blank lines, comments and
// duplicates are dropped. Labels may contain dots, such as "api.dev".
func Load(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	l, err := parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(l) == 0 {
		return nil, fmt.Errorf("%s contains no usable labels", path)
	}
	return l, nil
}

func parse(r io.Reader) ([]string, error) {
	var out []string
	seen := map[string]struct{}{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		for _, w := range strings.Fields(strings.ToLower(line)) {
			w = strings.Trim(w, ".")
			if _, dup := seen[w]; dup || !usable(w) {
				continue
			}
			seen[w] = struct{}{}
			out = append(out, w)
		}
	}
	return out, sc.Err()
}

func usable(w string) bool {
	if w == "" || len(w) > 200 {
		return false
	}
	for i := 0; i < len(w); i++ {
		c := w[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}
