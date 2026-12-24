package main

import (
	"context"
	"testing"
)

func TestExtract(t *testing.T) {
	out := "www.example.com\n\x1b[32mapi.example.com\x1b[0m (FQDN) --> a_record --> 1.2.3.4 (IPAddress)\n" +
		"*.dev.example.com, notexample.com, example.com.evil.org, mail.EXAMPLE.com"
	got := extract(out, "example.com")
	for _, want := range []string{"www.example.com", "api.example.com", "dev.example.com", "mail.example.com"} {
		if !got[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	for _, bad := range []string{"notexample.com", "example.com.evil.org"} {
		if got[bad] {
			t.Errorf("%s is not below example.com", bad)
		}
	}
}

func TestVerifier(t *testing.T) {
	tr := buildTruth(20, 1)
	addr, stop, err := startDNS(tr)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	v := newVerifier([]string{addr})
	var live string
	for n := range tr.Live {
		live = n
		break
	}
	got := v.check(context.Background(), labDomain, []string{live, tr.Dead[0], tr.Wildcard[0]})
	for name, want := range map[string]string{live: "exists", tr.Dead[0]: "dead", tr.Wildcard[0]: "wildcard"} {
		if got[name] != want {
			t.Errorf("%s: %s, want %s", name, got[name], want)
		}
	}
}

func TestScoreWeb(t *testing.T) {
	tr := &truth{Sites: map[string]site{"a.example.com": {200, "A"}, "b.example.com": {403, "B"}}}
	out := []byte(`{"input":"a.example.com","status_code":200,"title":"A"}
{"input":"c.example.com","status_code":200,"title":"C"}
{"input":"a.example.com","status_code":200,"title":"A"}`)
	s := scoreWeb(Run{Tool: "httpx", Stdout: out}, tr, httpxServices)
	if s.Found != 1 || s.Missed != 1 || s.Phantom != 1 || s.StatusRight != 1 || s.TitleRight != 1 {
		t.Errorf("%+v", s)
	}
}
