package cli

import (
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/store"
)

func TestWorthOfSources(t *testing.T) {
	s := store.Open(t.TempDir(), 5)
	host := func(name string, st model.Status, src ...string) *model.Host {
		return &model.Host{Name: name, Status: st, Sources: src}
	}
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	save := func(day int, ok string, hosts ...*model.Host) {
		_, err := s.Save(&model.Result{Domain: "example.com", Started: start.AddDate(0, 0, day), Modes: []string{"passive", "resolve"}, Hosts: hosts,
			Sources: []model.SourceReport{{Name: "one", Status: ok, Millis: 1000}, {Name: "two", Status: "ok", Millis: 3000}, {Name: "three", Status: "skipped"}, {Name: "bruteforce", Status: "ok"}}})
		if err != nil {
			t.Fatal(err)
		}
	}
	save(0, "failed", host("old.example.com", model.Live, "two"))
	save(1, "ok",
		host("a.example.com", model.Live, "history", "one"), // an earlier scan is no other source
		host("b.example.com", model.Live, "one", "two"),
		host("c.example.com", model.Live, "bruteforce", "two"),
		host("d.example.com", model.NoAddress, "two"))
	l, scans, err := worth(s, []string{"example.com"}, map[string]bool{"one": true, "two": true, "three": true})
	if err != nil || scans != 1 || len(l) != 2 {
		t.Fatalf("%v %d %+v", err, scans, l)
	}
	for _, w := range l {
		if w.Hosts != 2 || w.OnlyHere != 1 || w.Asked != 2 || w.Domains != 1 || w.Shared != 1 {
			t.Errorf("%+v", *w)
		}
	}
	if l[0].Name != "one" || l[0].Failed != 1 || l[0].Seconds != 1 || l[0].Overlap != "two" {
		t.Errorf("%+v", *l[0])
	}
}
