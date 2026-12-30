package source

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

// While the scan has enough to do, a slow source costs no time.
func TestBusyScanWaitsForSlowSources(t *testing.T) {
	late := func(unsteady bool) Source {
		return New(Info{Name: "late", Category: Archive, Rate: 10000, Unsteady: unsteady, Timeout: 600 * time.Millisecond}, func(ctx context.Context, q *Query) error {
			select {
			case <-time.After(1200 * time.Millisecond):
				q.Emit("late.example.com")
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}
	run := func(s Source, busyFor, limit time.Duration) (model.SourceReport, time.Duration) {
		r, err := NewRunner(RunnerConfig{Sources: []Source{fake("a", CT, false, 30, nil), fake("b", PDNS, false, 30, nil), s}, Patience: 300 * time.Millisecond, Timeout: limit})
		if err != nil {
			t.Fatal(err)
		}
		begin := time.Now()
		busy := func() bool { return time.Since(begin) < busyFor }
		for _, rep := range r.RunUntil(t.Context(), "example.com", false, (&collector{}).emit, nil, Guide{Busy: busy}) {
			if rep.Name == "late" {
				return rep, time.Since(begin)
			}
		}
		t.Fatal("no report")
		return model.SourceReport{}, 0
	}
	for _, unsteady := range []bool{false, true} {
		if rep, _ := run(late(unsteady), 0, 0); rep.Status != "failed" {
			t.Errorf("unsteady %v, idle: %+v", unsteady, rep)
		}
		if rep, _ := run(late(unsteady), time.Minute, 0); rep.Status != "ok" || rep.Names != 1 {
			t.Errorf("unsteady %v, busy: %+v", unsteady, rep)
		}
		// A limit from the user is a limit.
		if rep, _ := run(late(unsteady), time.Minute, 500*time.Millisecond); rep.Status != "failed" {
			t.Errorf("unsteady %v, with --source-timeout: %+v", unsteady, rep)
		}
	}
	// It ends soon after the scan has caught up.
	never := New(Info{Name: "late", Category: Archive, Rate: 10000, Timeout: 300 * time.Millisecond}, func(ctx context.Context, _ *Query) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if rep, took := run(never, 500*time.Millisecond, 0); rep.Status != "failed" || took > 500*time.Millisecond+2*recheck {
		t.Errorf("%+v after %v", rep, took)
	}
}

// A service that fails for one domain is still asked about others, but one that
// fails for several is down.
func TestPauseDependsOnTheDomain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "health.json")
	h := LoadHealth(path)
	for range pauseAfter {
		h.record("x", "one.example", false, 0)
	}
	paused := func(d string) bool { _, p := h.PausedFor("x", d); return p }
	if !paused("one.example") || paused("two.example") {
		t.Errorf("one: %v, two: %v", paused("one.example"), paused("two.example"))
	}
	if err := h.Save(); err != nil {
		t.Fatal(err)
	}
	h = LoadHealth(path)
	h.record("x", "two.example", false, 0)
	h.record("x", "three.example", false, 0)
	if !paused("four.example") {
		t.Error("it failed for three domains in a row and is asked again")
	}
	h.record("x", "four.example", true, time.Second)
	if paused("one.example") {
		t.Error("it answers again and is still paused")
	}

	var asked atomic.Int64
	s := New(Info{Name: "x", Category: PDNS, Rate: 10000}, func(context.Context, *Query) error { asked.Add(1); return nil })
	for range pauseAfter {
		h.record("x", "one.example", false, 0)
	}
	r, err := NewRunner(RunnerConfig{Sources: []Source{s}, Health: h})
	if err != nil {
		t.Fatal(err)
	}
	r.Run(t.Context(), "one.example", false, (&collector{}).emit, nil)
	if asked.Load() != 0 {
		t.Error("it was asked about the domain that it failed for")
	}
	r.Run(t.Context(), "other.example", false, (&collector{}).emit, nil)
	if asked.Load() != 1 {
		t.Error("it was not asked about another domain")
	}
}

// A service that wants a pause longer than the usual budget is not waited for,
// however busy the scan is: that may change at any time.
func TestLongRetryAfterEndsTheSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	s := New(Info{Name: "x", Category: CT, Rate: 10000, Timeout: 20 * time.Second}, func(ctx context.Context, q *Query) error {
		_, err := q.Do(ctx, func(string) Request { return Request{URL: srv.URL} })
		return err
	})
	r, err := NewRunner(RunnerConfig{Sources: []Source{s}, Retries: 2, Patience: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	rep := r.RunUntil(t.Context(), "example.com", false, (&collector{}).emit, nil, Guide{Busy: func() bool { return true }})
	if took := time.Since(begin); rep[0].Status != "failed" || took > 5*time.Second {
		t.Errorf("%+v after %v", rep[0], took)
	}
}
