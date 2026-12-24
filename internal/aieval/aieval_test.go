package aieval

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/theshahzada/subzada/internal/ai"
)

type scripted func(ai.Request) (string, error)

func (scripted) Name() string                                               { return "test" }
func (scripted) Model() string                                              { return "scripted" }
func (s scripted) Complete(_ context.Context, r ai.Request) (string, error) { return s(r) }

func TestRun(t *testing.T) {
	rounds := 0
	p := scripted(func(r ai.Request) (string, error) {
		switch r.Schema.Name {
		case "names":
			if strings.Contains(r.Prompt, "northwind") {
				rounds++
				if rounds == 2 {
					if !strings.Contains(r.Prompt, "that exist:\norion.internal") || !strings.Contains(r.Prompt, "do not exist:\nnothing-here") {
						t.Errorf("the second question lacks what DNS said:\n%s", r.Prompt)
					}
				}
				if rounds == 1 {
					return `{"names":["orion.internal","nothing-here"]}`, nil
				}
			}
			return `{"names":["still-nothing-here"]}`, nil
		case "classes":
			return `{"hosts":[{"n":5,"is":"","function":"auth","environment":"production"}]}`, nil
		}
		return `{"summary":"Watch ghost.contoso-freight.example.","first":[{"host":"old-campaign.contoso-freight.example","why":"takeover"}],"next":[{"id":"cloud","why":"x"},{"id":"rm -rf","why":"x"}]}`, nil
	})
	r := Run(context.Background(), p, Options{Scan: scan()})
	if len(r.Guessing) != 4 || r.Guessing[0].Extra != 1 || rounds != 2 {
		t.Fatalf("%+v, %d rounds", r.Guessing, rounds)
	}
	for _, g := range r.Guessing[:3] {
		if g.Baseline == 0 || g.Baseline >= g.Hidden {
			t.Errorf("%s leaves nothing to measure: %+v", g.Domain, g)
		}
	}
	if r.Right != 2 || r.Judged < 40 {
		t.Errorf("right %d of %d", r.Right, r.Judged)
	}
	want := []bool{true, true, false, false, false}
	for i, c := range r.Checks {
		if c.OK != want[i] {
			t.Errorf("%s: %v", c.Name, c.OK)
		}
	}
	md := r.Markdown()
	for _, s := range []string{"scripted", "orion.internal", "ghost.contoso-freight.example (not in the scan)"} {
		if !strings.Contains(md, s) {
			t.Errorf("report lacks %q:\n%s", s, md)
		}
	}
}

// swapped is a model for which another one writes the assessment.
type swapped struct {
	scripted
	by map[string]int
}

func (s swapped) Asked() string   { return "wanted" }
func (s swapped) Usage() ai.Usage { return ai.Usage{Instead: maps.Clone(s.by)} }

func TestReportNamesTheModelThatAnswered(t *testing.T) {
	by := map[string]int{"earlier": 1} // before the evaluation: not part of it
	p := swapped{func(r ai.Request) (string, error) {
		if r.Schema.Name != "names" && r.Schema.Name != "classes" {
			by["other"]++
		}
		return "{}", nil
	}, by}
	md := Markdown([]*Report{Run(context.Background(), p, Options{}), Run(context.Background(), p, Options{Only: "classify"})})
	for _, s := range []string{"# wanted (test)", "| wanted (partly others, see below) |", "| wanted |", "declined them. assessment: 1 by other.\n"} {
		if !strings.Contains(md, s) {
			t.Errorf("report lacks %q:\n%s", s, md)
		}
	}
}

func TestFailingModel(t *testing.T) {
	r := Run(context.Background(), scripted(func(ai.Request) (string, error) { return "", errors.New("offline") }), Options{})
	if r.Right != 0 || r.Checks[0].OK || !strings.Contains(r.Markdown(), "offline") {
		t.Errorf("%s", r.Markdown())
	}
}

// Every labeled host must need the model, or the numbers would flatter it.
func TestLabelsNeedAModel(t *testing.T) {
	r := Run(context.Background(), scripted(func(ai.Request) (string, error) { return `{"hosts":[],"names":[]}`, nil }), Options{})
	if r.Right != 0 {
		t.Errorf("%d answers were right without a model", r.Right)
	}
}

// A hidden name in a prompt would fake a success.
func TestPromptsDoNotGiveAnswersAway(t *testing.T) {
	var system string
	Run(context.Background(), scripted(func(r ai.Request) (string, error) { system = r.System; return "{}", nil }), Options{Only: "guess"})
	said := strings.FieldsFunc(strings.ToLower(system), func(r rune) bool { return !(r == '-' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9') })
	for _, z := range zones {
		for _, h := range z.hidden {
			if slices.Contains(said, h) {
				t.Errorf("the prompt mentions %q, which is hidden in the %s", h, z.name)
			}
		}
	}
}
