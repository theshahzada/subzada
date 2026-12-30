package model

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestWriteJSONIsWhatTheEncoderWrites(t *testing.T) {
	now := time.Date(2026, 12, 30, 1, 2, 3, 4, time.UTC)
	host := func(n string) *Host {
		return &Host{Name: n, Status: Live, Sources: []string{"a", "b"}, A: []string{"192.0.2.1"}, FirstSeen: now, Basis: `"hosts": [ <b>&`}
	}
	full := &Result{Schema: 1, Tool: `x "hosts":[] "hosts": []`, Domain: "example.com", Started: now, Modes: []string{"passive"}, Warnings: []string{"<&>"},
		Hosts: []*Host{host("a.example.com"), host("b.example.com")}, Unconfirmed: []*Host{host("c.example.com")}}
	one, none, empty := *full, *full, *full
	one.Hosts, none.Hosts, empty.Hosts = full.Hosts[:1], nil, []*Host{}
	for name, r := range map[string]*Result{"two": full, "one": &one, "nil": &none, "empty": &empty} {
		for _, form := range [][2]string{{"", ""}, {"", "  "}, {"    ", "  "}} {
			for _, escape := range []bool{true, false} {
				var got, want bytes.Buffer
				if err := r.WriteJSON(&got, form[0], form[1], escape); err != nil {
					t.Fatal(err)
				}
				enc := json.NewEncoder(&want)
				enc.SetIndent(form[0], form[1])
				enc.SetEscapeHTML(escape)
				if err := enc.Encode(r); err != nil {
					t.Fatal(err)
				}
				if w := strings.TrimSuffix(want.String(), "\n"); got.String() != w {
					t.Errorf("%s hosts, indent %q, escape %v:\n%s\nwant\n%s", name, form, escape, got.String(), w)
				}
			}
		}
	}
}
