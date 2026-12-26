package main

import (
	"slices"
	"testing"
)

func TestScoreVerify(t *testing.T) {
	verdict := map[string]string{"a.example.com": "exists", "b.example.com": "exists", "x.wild.example.com": "wildcard", "gone.example.com": "dead", "odd.example.com": "unverified"}
	s := scoreVerify(Run{Stdout: []byte("A.example.com.\na.example.com\n\x1b[32mx.wild.example.com\x1b[0m [A] [192.0.2.1]\ngone.example.com\nodd.example.com\nnot.given.example.com\n\n")}, verdict)
	if s.Reported != 4 || s.Right != 1 || s.Wildcard != 1 || s.Dead != 1 || s.Open != 1 || s.Lost != 1 || !slices.Equal(s.Missing, []string{"b.example.com"}) {
		t.Errorf("%+v", s)
	}
}
