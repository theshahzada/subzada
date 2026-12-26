package realnames

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	var b strings.Builder
	for org := range 40 {
		for h := range 12 {
			fmt.Fprintf(&b, "%d,h%d.eu.org%d.co.uk\n", org*12+h, h, org)
		}
	}
	for org := range 40 { // a level above the others is no host
		fmt.Fprintf(&b, "%d,eu.org%d.co.uk\n", 900+org, org)
	}
	b.WriteString("1,small.example.com\n2,example.org\n3,not a name\n")
	for i := range 20 {
		fmt.Fprintf(&b, "%d,%d.2.1.in-addr.arpa\n", 500+i, i)
	}
	path := filepath.Join(t.TempDir(), "list.csv")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var all []string
	for _, part := range []string{"dev", "test"} {
		orgs, err := Read(path, part, 10, 100)
		if err != nil || len(orgs) < 8 {
			t.Fatalf("%s: %d organizations, %v", part, len(orgs), err)
		}
		for _, o := range orgs {
			if !strings.HasSuffix(o.Domain, ".co.uk") || len(o.Given)+len(o.Hidden) != 12 {
				t.Errorf("%+v", o)
			}
			for _, h := range o.Given {
				if o.Hidden[h] {
					t.Errorf("%s is both given and hidden", h)
				}
			}
			all = append(all, o.Domain)
		}
	}
	slices.Sort(all)
	if n := len(slices.Compact(all)); n != 40 {
		t.Errorf("%d of 40 organizations, each in one part only", n)
	}
}
