package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

func live(name string, ips ...string) *model.Host {
	return &model.Host{Name: name, Status: model.Live, A: ips}
}

func scan(at int, hosts ...*model.Host) *model.Result {
	return &model.Result{Domain: "example.com", Started: time.Date(2026, 1, 1, 0, at, 0, 0, time.UTC), Modes: []string{"passive", "resolve"}, Hosts: hosts}
}

func TestSaveListLoadPrune(t *testing.T) {
	dir := t.TempDir()
	s := Open(dir, 3)
	for i := range 5 {
		if _, err := s.Save(scan(i, live("a.example.com", "192.0.2.1"))); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := s.List("example.com")
	if err != nil || len(ids) != 3 || ids[0] != "20260101T000200Z" {
		t.Fatalf("ids %v, %v", ids, err)
	}
	r, err := s.Load("example.com", ids[2])
	if err != nil || len(r.Hosts) != 1 || r.Hosts[0].A[0] != "192.0.2.1" {
		t.Fatalf("%+v, %v", r, err)
	}
	if d, err := s.Domains(); err != nil || len(d) != 1 || d[0] != "example.com" {
		t.Errorf("domains %v, %v", d, err)
	}
	for _, id := range []string{"../../secret", "", "20260101T000000Z/../x"} {
		if _, err := s.Load("example.com", id); err == nil {
			t.Errorf("id %q was accepted", id)
		}
	}
	if l, err := Open(filepath.Join(dir, "none"), 1).List("example.com"); err != nil || l != nil {
		t.Errorf("an empty store gave %v, %v", l, err)
	}
}

func TestBaselineSkipsUnusableScans(t *testing.T) {
	s := Open(t.TempDir(), 10)
	good := scan(1, live("a.example.com"))
	partial := scan(2)
	partial.Partial = true
	passive := scan(3)
	passive.Modes = []string{"passive"}
	for _, r := range []*model.Result{good, partial, passive} {
		if _, err := s.Save(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(s.dir, "example.com", "20260101T000900Z.json"), []byte("{damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := s.Baseline("example.com", true); err != nil || b == nil || !b.Started.Equal(good.Started) {
		t.Errorf("resolved baseline %+v, %v", b, err)
	}
	if b, err := s.Baseline("example.com", false); err != nil || b == nil || !b.Started.Equal(passive.Started) {
		t.Errorf("passive baseline %+v, %v", b, err)
	}
	if b, err := s.Baseline("other.com", true); err != nil || b != nil {
		t.Errorf("unknown domain %+v, %v", b, err)
	}
}

func TestCompare(t *testing.T) {
	web := func(h *model.Host, code int, title string) *model.Host {
		h.HTTP = []model.HTTP{{URL: "https://" + h.Name + "/", StatusCode: code, Title: title}}
		return h
	}
	alias := func(name, to string) *model.Host {
		return &model.Host{Name: name, Status: model.Live, CNAME: []string{to}, A: []string{"192.0.2.9"}}
	}
	before := scan(1, live("same.example.com", "192.0.2.1"), live("rotates.example.com", "192.0.2.1", "192.0.2.2"),
		live("moved.example.com", "192.0.2.3"), live("gone.example.com", "192.0.2.4"), live("unanswered.example.com", "192.0.2.5"),
		alias("alias.example.com", "a.example.net"), web(live("web.example.com", "192.0.2.6"), 200, "Old"))
	after := scan(2, live("same.example.com", "192.0.2.1"), live("rotates.example.com", "192.0.2.2", "192.0.2.7"),
		live("moved.example.com", "198.51.100.3"), &model.Host{Name: "gone.example.com", Status: model.Dead},
		&model.Host{Name: "unanswered.example.com", Status: model.Failed}, alias("alias.example.com", "b.example.net"),
		web(live("web.example.com", "192.0.2.6"), 403, "Old"), live("fresh.example.com", "192.0.2.8"),
		&model.Host{Name: "guess.example.com", Status: model.Dead})
	want := []model.Change{
		{Kind: "new", Host: "fresh.example.com", After: "192.0.2.8"},
		{Kind: "removed", Host: "gone.example.com", Before: "192.0.2.4"},
		{Kind: "changed", Host: "alias.example.com", Field: "cname", Before: "a.example.net", After: "b.example.net"},
		{Kind: "changed", Host: "moved.example.com", Field: "a", Before: "192.0.2.3", After: "198.51.100.3"},
		{Kind: "changed", Host: "web.example.com", Field: "http_status https://web.example.com/", Before: "200", After: "403"},
	}
	got := Compare(before, after)
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("change %d: got %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestCompareSnapshots(t *testing.T) {
	before := scan(1, live("a.example.com"), live("b.example.com"), live("c.example.com"))
	after := scan(2, live("a.example.com"))
	after.Unconfirmed = []*model.Host{live("c.example.com")}
	got := CompareSnapshots(before, after)
	if len(got) != 1 || got[0].Kind != "removed" || got[0].Host != "b.example.com" {
		t.Errorf("got %+v", got)
	}
	after.Partial = true
	if got := CompareSnapshots(before, after); len(got) != 0 {
		t.Errorf("an interrupted scan cannot prove a removal: %+v", got)
	}
}

func TestInterruptedScansKeepTheBaseline(t *testing.T) {
	s := Open(t.TempDir(), 3)
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	full := &model.Result{Domain: "example.com", Started: at, Modes: []string{"passive", "resolve"}}
	if _, err := s.Save(full); err != nil {
		t.Fatal(err)
	}
	for range 5 { // all in the same second
		if _, err := s.Save(&model.Result{Domain: "example.com", Started: at, Partial: true, Modes: []string{"passive", "resolve"}}); err != nil {
			t.Fatal(err)
		}
	}
	ids, _ := s.List("example.com")
	if b, err := s.Baseline("example.com", true); err != nil || b == nil || len(ids) != 4 {
		t.Errorf("baseline %v, %v, scans %v", b, err, ids)
	}
}
