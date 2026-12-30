package source

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
)

type collector struct {
	mu    sync.Mutex
	names []string
}

func (c *collector) emit(_, n string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.names = append(c.names, n)
	h, ok := names.Normalize(n)
	return ok && names.Under(h, "example.com")
}

func fake(name string, cat Category, reserve bool, n int, err error) Source {
	return New(Info{Name: name, Category: cat, Reserve: reserve, Rate: 10000}, func(_ context.Context, q *Query) error {
		for i := range n {
			q.Emit(fmt.Sprintf("%s%d.example.com", name, i))
		}
		return err
	})
}

func statuses(t *testing.T, cfg RunnerConfig) map[string]string {
	t.Helper()
	cfg.Backoff = time.Millisecond
	r, err := NewRunner(cfg)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, rep := range r.Run(t.Context(), "example.com", false, (&collector{}).emit, nil) {
		out[rep.Name] = rep.Status
	}
	return out
}

func TestReserveSources(t *testing.T) {
	down := errors.New("down")
	cases := []struct {
		name string
		srcs []Source
		want string // status of the reserve source
	}{
		{"not needed", []Source{fake("one", PDNS, false, 30, nil), fake("extra", PDNS, true, 1, nil)}, "skipped"},
		{"few names", []Source{fake("one", PDNS, false, 3, nil), fake("extra", PDNS, true, 1, nil)}, "ok"},
		{"same category failed", []Source{fake("one", PDNS, false, 0, down), fake("two", CT, false, 50, nil), fake("extra", PDNS, true, 1, nil)}, "ok"},
		{"other category failed", []Source{fake("one", CT, false, 0, down), fake("two", PDNS, false, 50, nil), fake("extra", PDNS, true, 1, nil)}, "skipped"},
		{"category without primary", []Source{fake("one", CT, false, 50, nil), fake("extra", PDNS, true, 1, nil)}, "ok"},
	}
	for _, c := range cases {
		if got := statuses(t, RunnerConfig{Sources: c.srcs})["extra"]; got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	srcs := cases[0].srcs
	if got := statuses(t, RunnerConfig{Sources: srcs, All: true})["extra"]; got != "ok" {
		t.Errorf("all sources: %s", got)
	}
	got := statuses(t, RunnerConfig{Sources: srcs, Only: []string{"extra"}})
	if len(got) != 1 || got["extra"] != "ok" {
		t.Errorf("only extra: %v", got)
	}
	if got := statuses(t, RunnerConfig{Sources: srcs, Exclude: []string{"one"}}); got["one"] != "" {
		t.Errorf("an excluded source ran: %v", got)
	}
}

func TestSlowSourcesDoNotHoldUpTheRest(t *testing.T) {
	hang := func(name string, first ...string) Source {
		return New(Info{Name: name, Category: Archive, Rate: 1000}, func(ctx context.Context, q *Query) error {
			for _, n := range first {
				q.Emit(n)
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(700 * time.Millisecond):
				q.Emit("late.example.com")
				return nil
			}
		})
	}
	begin := time.Now()
	srcs := []Source{fake("quick", PDNS, false, 3, nil), hang("silent"), hang("talking", "a.example.com"), fake("extra", Archive, true, 1, nil)}
	got := statuses(t, RunnerConfig{Sources: srcs, Patience: 200 * time.Millisecond, widen: 50 * time.Millisecond})
	if got["silent"] != "failed" || got["talking"] != "ok" || got["extra"] != "ok" {
		t.Errorf("%v", got)
	}
	if d := time.Since(begin); d > 1500*time.Millisecond {
		t.Errorf("took %v", d)
	}
	h := &Health{now: time.Now, State: map[string]*HealthEntry{}}
	h.Record("silent", false, 0)
	begin = time.Now()
	got = statuses(t, RunnerConfig{Sources: srcs[:2], Patience: 600 * time.Millisecond, Health: h})
	if d := time.Since(begin); got["silent"] != "failed" || d > 450*time.Millisecond {
		t.Errorf("after a failure: %v in %v", got, d)
	}
	// "Nothing known" from two sources is an answer as well.
	empty := []Source{fake("one", PDNS, false, 0, nil), fake("two", CT, false, 0, nil), hang("silent")}
	if got := statuses(t, RunnerConfig{Sources: empty, Patience: 200 * time.Millisecond}); got["silent"] != "failed" {
		t.Errorf("empty answers: %v", got)
	}
	// When nobody else has anything, waiting is the only chance.
	if got := statuses(t, RunnerConfig{Sources: []Source{hang("silent")}, Patience: 100 * time.Millisecond}); got["silent"] != "ok" {
		t.Errorf("alone: %v", got)
	}
}

func TestPatienceFollowsExperience(t *testing.T) {
	h := &Health{now: time.Now, State: map[string]*HealthEntry{"fast": {AvgMillis: 800}, "slow": {AvgMillis: 9000}, "slowest": {AvgMillis: 60000}}}
	for name, want := range map[string]time.Duration{"fast": 7500 * time.Millisecond, "slow": 27 * time.Second, "slowest": 30 * time.Second, "unknown": 30 * time.Second} {
		if got := h.patience(name, 30*time.Second); got != want {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	if got := (*Health)(nil).patience("any", time.Second); got != time.Second {
		t.Error(got)
	}
}

func TestPartialPanicAndTimeout(t *testing.T) {
	slow := New(Info{Name: "slow"}, func(ctx context.Context, q *Query) error { <-ctx.Done(); return ctx.Err() })
	panics := New(Info{Name: "panics"}, func(context.Context, *Query) error { panic("bug") })
	r, err := NewRunner(RunnerConfig{Timeout: 50 * time.Millisecond, Sources: []Source{slow, panics, fake("half", PDNS, false, 2, errors.New("cut off"))}})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]model.SourceReport{}
	for _, rep := range r.Run(t.Context(), "example.com", false, (&collector{}).emit, nil) {
		got[rep.Name] = rep
	}
	if g := got["slow"]; g.Status != "failed" || g.Reason != "timed out" {
		t.Errorf("slow: %+v", g)
	}
	if g := got["panics"]; g.Status != "failed" || !strings.Contains(g.Reason, "internal error") {
		t.Errorf("panics: %+v", g)
	}
	if g := got["half"]; g.Status != "partial" || g.Names != 2 {
		t.Errorf("half: %+v", g)
	}
}

func TestRunnerRejectsBadConfiguration(t *testing.T) {
	one := []Source{fake("one", PDNS, false, 1, nil)}
	for name, cfg := range map[string]RunnerConfig{
		"unknown source": {Sources: one, Only: []string{"two"}}, "unknown exclusion": {Sources: one, Exclude: []string{"two"}},
		"bad rate": {Sources: one, Rates: map[string]string{"one": "fast"}}, "rate for unknown": {Sources: one, Rates: map[string]string{"two": "1/s"}},
		"duplicate": {Sources: append(one, one...)},
	} {
		if _, err := NewRunner(cfg); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// web runs a source that sends one request to h.
func web(t *testing.T, keys []string, retries int, h http.HandlerFunc) (model.SourceReport, []string) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	s := New(Info{Name: "web", Rate: 10000, Timeout: 3 * time.Second}, func(ctx context.Context, q *Query) error {
		text, err := q.Text(ctx, func(k string) Request {
			return Request{URL: srv.URL + "/?key=" + k, Header: map[string]string{"X-Key": k}}
		})
		q.EmitText(text)
		return err
	})
	r, err := NewRunner(RunnerConfig{Sources: []Source{s}, Keys: map[string][]string{"web": keys}, Retries: retries, Backoff: time.Millisecond, Agent: "subzada/test"})
	if err != nil {
		t.Fatal(err)
	}
	c := &collector{}
	return r.Run(t.Context(), "example.com", false, c.emit, nil)[0], c.names
}

func TestRetriesTemporaryErrors(t *testing.T) {
	var n atomic.Int64
	rep, got := web(t, nil, 2, func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) < 3 {
			http.Error(w, "busy", http.StatusBadGateway)
			return
		}
		fmt.Fprint(w, "a.example.com ", r.UserAgent())
	})
	if rep.Status != "ok" || rep.Requests != 3 || !slices.Contains(got, "a.example.com") {
		t.Errorf("%+v %v", rep, got)
	}
	n.Store(0)
	rep, _ = web(t, nil, 5, func(w http.ResponseWriter, _ *http.Request) { n.Add(1); http.NotFound(w, nil) })
	if rep.Status != "failed" || n.Load() != 1 {
		t.Errorf("a permanent error was retried: %+v after %d requests", rep, n.Load())
	}
}

func TestRetryAfter(t *testing.T) {
	var n atomic.Int64
	begin := time.Now()
	rep, _ := web(t, nil, 1, func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	})
	if d := time.Since(begin); rep.Status != "ok" || d < time.Second {
		t.Errorf("%+v after %v", rep, d)
	}
	begin = time.Now()
	rep, _ = web(t, nil, 1, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "3600")
		w.WriteHeader(http.StatusTooManyRequests)
	})
	if d := time.Since(begin); rep.Status != "failed" || d > 2*time.Second {
		t.Errorf("must not wait for longer than the time budget: %+v after %v", rep, d)
	}
}

func TestKeyRotationAndRedaction(t *testing.T) {
	keys := []string{"expired-key-1", "exhausted-key-2", "good-key-3"}
	rep, got := web(t, keys, 0, func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("X-Key") {
		case keys[0]:
			w.WriteHeader(http.StatusUnauthorized)
		case keys[1]:
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			fmt.Fprint(w, "a.example.com")
		}
	})
	if rep.Status != "ok" || len(got) != 1 {
		t.Errorf("%+v %v", rep, got)
	}
	// A connection error contains the URL, and the URL contains the key.
	rep, _ = web(t, []string{"user:very/secret+key"}, 0, func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack()
		_ = c.Close()
	})
	if rep.Status != "failed" || strings.Contains(rep.Reason, "secret") {
		t.Errorf("%+v", rep)
	}
	q := &Query{keys: []string{"account:part2secret"}}
	if got := q.redact(errors.New("bad part2secret and account")).Error(); got != "bad *** and ***" {
		t.Errorf("got %q", got)
	}
}

func TestKeysDoNotFollowRedirectsToOtherHosts(t *testing.T) {
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Store(true) }))
	defer other.Close()
	target := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	rep, _ := web(t, []string{"secret-key"}, 0, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) })
	if leaked.Load() || rep.Status != "failed" {
		t.Errorf("leaked %v, %+v", leaked.Load(), rep)
	}
}

func TestOversizedLines(t *testing.T) {
	text := "https://a.example.com/" + strings.Repeat("x", 200_000) + "\nhttps://b.example.com/\nlast"
	var got []string
	if err := scanLines(strings.NewReader(text), func(l string) bool { got = append(got, l[:min(len(l), 22)]); return true }); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"https://a.example.com/", "https://b.example.com/", "last"}) {
		t.Errorf("got %q", got)
	}
}

func TestHealthPausesAndRecovers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "health.json")
	h := LoadHealth(path)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	h.now = func() time.Time { return now }
	for i := range pauseAfter {
		if _, paused := h.PausedUntil("x"); paused {
			t.Fatalf("paused after %d failures", i)
		}
		h.Record("x", false, time.Second)
	}
	if until, paused := h.PausedUntil("x"); !paused || !until.Equal(now.Add(time.Hour)) {
		t.Errorf("until %v, %v", until, paused)
	}
	if err := h.Save(); err != nil {
		t.Fatal(err)
	}
	h2 := LoadHealth(path)
	h2.now = func() time.Time { return now.Add(59 * time.Minute) }
	if _, paused := h2.PausedUntil("x"); !paused {
		t.Error("the pause was not stored")
	}
	h2.now = func() time.Time { return now.Add(61 * time.Minute) }
	if _, paused := h2.PausedUntil("x"); paused {
		t.Error("the pause does not end")
	}
	for range 20 {
		h2.Record("x", false, time.Second)
	}
	if until, _ := h2.PausedUntil("x"); until.Sub(h2.now()) != 24*time.Hour {
		t.Errorf("the pause grew to %v", until.Sub(h2.now()))
	}
	h2.Record("x", true, time.Second)
	if _, paused := h2.PausedUntil("x"); paused {
		t.Error("still paused after a success")
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, paused := LoadHealth(path).PausedUntil("x"); paused {
		t.Error("a damaged file must count as empty")
	}
	// A paused source is skipped, unless it is asked for by name.
	h3 := LoadHealth("")
	for range pauseAfter {
		h3.Record("one", false, 0)
	}
	srcs := []Source{fake("one", PDNS, false, 1, nil)}
	if got := statuses(t, RunnerConfig{Sources: srcs, Health: h3})["one"]; got != "skipped" {
		t.Errorf("paused source: %s", got)
	}
	if got := statuses(t, RunnerConfig{Sources: srcs, Health: h3, Only: []string{"one"}})["one"]; got != "ok" {
		t.Errorf("explicit source: %s", got)
	}
}

// When nearly every source is silent, the connection is slow and not the
// sources, so they get more time.
func TestPatienceOnASlowConnection(t *testing.T) {
	late := func(name string) Source {
		return New(Info{Name: name, Category: PDNS, Rate: 10000}, func(ctx context.Context, q *Query) error {
			select {
			case <-time.After(300 * time.Millisecond):
				q.Emit(name + ".example.com")
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}
	quick := New(Info{Name: "quick", Category: PDNS, Rate: 10000}, func(_ context.Context, q *Query) error {
		q.Emit("quick.example.com")
		return nil
	})
	srcs := []Source{quick, late("a"), late("b"), late("c"), late("d")}
	got := statuses(t, RunnerConfig{Sources: srcs, Patience: 200 * time.Millisecond})
	for _, n := range []string{"a", "b", "c", "d"} {
		if got[n] != "ok" {
			t.Errorf("%s: %s", n, got[n])
		}
	}
	if got = statuses(t, RunnerConfig{Sources: srcs[:2], Patience: 200 * time.Millisecond}); got["a"] != "failed" {
		t.Errorf("one slow source among quick ones: %s", got["a"])
	}
}

func TestRacentWithoutMatches(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"code":0,"data":[]}`)) }))
	defer srv.Close()
	if got := statuses(t, RunnerConfig{Sources: []Source{racent(srv.URL)}}); got["racent"] != "ok" {
		t.Errorf("status %s", got["racent"])
	}
}

// crt.sh and the Web Archive often refuse a few requests in a row.
func TestUnsteadySourcesRecover(t *testing.T) {
	serve := func(refuse int64, code int) (*httptest.Server, *atomic.Int64) {
		var n atomic.Int64
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if n.Add(1) <= refuse {
				w.WriteHeader(code)
				return
			}
			_, _ = w.Write([]byte(`[{"name_value":"a.example.com"}]`))
		})), &n
	}
	for _, c := range []struct {
		name     string
		unsteady bool
		code     int
		retries  int
		want     string
		requests int64
	}{
		{"overloaded", true, 503, 2, "ok", 6},
		{"false 404", true, 404, 2, "ok", 6},
		{"steady source", false, 503, 2, "failed", 3},
		{"rate limited", true, 429, 2, "failed", 3},
		{"other status", true, 403, 2, "failed", 1},
		{"retries turned off", true, 503, 0, "failed", 1},
	} {
		srv, n := serve(5, c.code)
		src := crtsh(srv.URL).(funcSource)
		src.info.Unsteady, src.info.Rate = c.unsteady, 10000
		got := statuses(t, RunnerConfig{Sources: []Source{src}, Retries: c.retries, Backoff: time.Millisecond})
		srv.Close()
		if got["crtsh"] != c.want || n.Load() != c.requests {
			t.Errorf("%s: %s after %d requests, want %s after %d", c.name, got["crtsh"], n.Load(), c.want, c.requests)
		}
	}
}

func TestUnreachableSourceEndsSoon(t *testing.T) {
	var n atomic.Int64
	client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		n.Add(1)
		return nil, errors.New("connection refused")
	})}
	got := statuses(t, RunnerConfig{Sources: []Source{crtsh("http://unreachable.test")}, Client: client, Retries: 2, Backoff: time.Millisecond})
	if got["crtsh"] != "failed" || n.Load() != 3 {
		t.Errorf("%s after %d requests", got["crtsh"], n.Load())
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// An unsteady source gets a second period only while few names are known.
func TestUnsteadySourcesGetTimeWhenFewNamesAreKnown(t *testing.T) {
	late := New(Info{Name: "late", Category: Archive, Rate: 10000, Unsteady: true}, func(ctx context.Context, q *Query) error {
		select {
		case <-time.After(250 * time.Millisecond):
			q.Emit("late.example.com")
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	for names, want := range map[int]string{3: "ok", thinYield + 5: "failed"} {
		srcs := []Source{fake("one", PDNS, false, names, nil), fake("two", CT, false, 1, nil), late}
		if got := statuses(t, RunnerConfig{Sources: srcs, Patience: 200 * time.Millisecond}); got["late"] != want {
			t.Errorf("with %d names known: %s, want %s", names, got["late"], want)
		}
	}
}

// A slow service may go on while names still arrive that nobody knew.
func TestUnsteadySourcesEndWhenNothingNewArrives(t *testing.T) {
	talk := func(name string, say func(i int) string) Source {
		return New(Info{Name: name, Category: Archive, Rate: 10000, Unsteady: true}, func(ctx context.Context, q *Query) error {
			for i := range 30 {
				select {
				case <-time.After(20 * time.Millisecond):
					q.Emit(say(i))
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		})
	}
	old := talk("slow", func(i int) string { return fmt.Sprintf("h%d.example.com", i%5) })
	fresh := talk("slow", func(i int) string { return fmt.Sprintf("new%d.example.com", i) })
	for _, c := range []struct {
		name     string
		src      Source
		patience time.Duration
		want     string
	}{
		{"repeats known names", old, 200 * time.Millisecond, "partial"},
		{"keeps finding names", fresh, 200 * time.Millisecond, "ok"},
		{"the user chose to wait", old, 0, "ok"},
	} {
		srcs := []Source{fake("one", PDNS, false, thinYield+5, nil), fake("two", CT, false, 1, nil), c.src}
		if got := statuses(t, RunnerConfig{Sources: srcs, Patience: c.patience}); got["slow"] != c.want {
			t.Errorf("%s: %s, want %s", c.name, got["slow"], c.want)
		}
	}
}

// A category without any name gets its reserve early, others do not.
func TestSilentCategoryGetsItsReserve(t *testing.T) {
	silent := New(Info{Name: "silent", Category: Archive, Rate: 10000}, func(ctx context.Context, _ *Query) error {
		select {
		case <-time.After(300 * time.Millisecond):
		case <-ctx.Done():
		}
		return nil
	})
	srcs := []Source{fake("many", PDNS, false, thinYield+5, nil), silent, fake("archive2", Archive, true, 1, nil), fake("pdns2", PDNS, true, 1, nil)}
	got := statuses(t, RunnerConfig{Sources: srcs, widen: 50 * time.Millisecond})
	if got["archive2"] != "ok" || got["pdns2"] != "skipped" {
		t.Errorf("%v", got)
	}
}

func TestPageLimitIsReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `h%s.example.com <a href="?page=99">`, r.URL.Query().Get("page"))
	}))
	defer srv.Close()
	s := rapiddns(srv.URL).(funcSource)
	s.info.Rate = 10000
	r, err := NewRunner(RunnerConfig{Sources: []Source{s}})
	if err != nil {
		t.Fatal(err)
	}
	rep := r.Run(t.Context(), "example.com", false, func(string, string) bool { return true }, nil)
	if len(rep) != 1 || rep[0].Status != "partial" || rep[0].Names != 10 || !strings.Contains(rep[0].Reason, "page limit") {
		t.Errorf("%+v", rep)
	}
}

func TestNoRetryStopsAfterALimit(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	s := New(Info{Name: "strict", Category: PDNS, NoRetry: true, Rate: 10000}, func(ctx context.Context, q *Query) error {
		_, err := q.Do(ctx, Get(srv.URL, nil))
		return err
	})
	r, err := NewRunner(RunnerConfig{Sources: []Source{s}, Retries: 3, Backoff: time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"rate limited", "not asked again"} {
		rep := r.Run(t.Context(), "example.com", false, (&collector{}).emit, nil)
		if len(rep) != 1 || rep[0].Status != "failed" || !strings.Contains(rep[0].Reason, want) {
			t.Errorf("run %d: %+v, want %q", i+1, rep, want)
		}
	}
	if n.Load() != 1 {
		t.Errorf("%d requests, want 1", n.Load())
	}
}

// Slow sources are left once the caller says that the others agree, but not
// against the user's wish and not while no certificate source has answered.
func TestRunUntilTheSourcesAgree(t *testing.T) {
	slow := func(c Category) Source {
		return New(Info{Name: "slow", Category: c, Rate: 10000, Unsteady: true}, func(ctx context.Context, _ *Query) error {
			select {
			case <-time.After(700 * time.Millisecond):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}
	quick := func(ct Category, n int) (l []Source) {
		for i := range n {
			c := PDNS
			if i == 0 {
				c = ct
			}
			l = append(l, fake(fmt.Sprintf("quick%d", i), c, false, thinYield+5, nil))
		}
		return append(l, fake("spare", PDNS, true, 1, nil))
	}
	for _, c := range []struct {
		name     string
		srcs     []Source
		patience time.Duration
		agreed   bool
		want     string
	}{
		{"agreed", append(quick(CT, 5), slow(Archive)), 30 * time.Second, true, "skipped"},
		{"the sources differ", append(quick(CT, 5), slow(Archive)), 30 * time.Second, false, "ok"},
		{"the user chose to wait", append(quick(CT, 5), slow(Archive)), 0, true, "ok"},
		{"too few answers", append(quick(CT, 3), slow(Archive)), 30 * time.Second, true, "ok"},
		{"no certificate source yet", append(quick(PDNS, 5), slow(CT)), 30 * time.Second, true, "ok"},
		{"no certificate source, but many others", append(quick(PDNS, 6), slow(CT)), 30 * time.Second, true, "skipped"},
	} {
		h := LoadHealth(filepath.Join(t.TempDir(), "health.json"))
		r, err := NewRunner(RunnerConfig{Sources: c.srcs, Patience: c.patience, agree: 100 * time.Millisecond, Health: h})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]model.SourceReport{}
		for _, rep := range r.RunUntil(t.Context(), "example.com", false, (&collector{}).emit, nil, Guide{Agreed: func() bool { return c.agreed }}) {
			got[rep.Name] = rep
		}
		if got["slow"].Status != c.want || (got["slow"].Reason == Agreed) != (c.want == "skipped") {
			t.Errorf("%s: %+v, want %s", c.name, got["slow"], c.want)
		}
		if got["spare"].Status != "skipped" {
			t.Errorf("%s: the reserve has no report: %+v", c.name, got["spare"])
		}
		if h.Failing("slow") {
			t.Errorf("%s: counted against the source", c.name)
		}
	}
}

// A source that is cut off must not look complete.
func TestOversizedResponseIsReported(t *testing.T) {
	defer func(old int64) { maxBody = old }(maxBody)
	maxBody = 1000
	rep, got := web(t, nil, 0, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("a.example.com\n" + strings.Repeat("x\n", 1000) + "z.example.com\n"))
	})
	if rep.Status != "partial" || !strings.Contains(rep.Reason, "larger than") || len(got) != 1 {
		t.Errorf("%+v %v", rep, got)
	}
	rep, got = web(t, nil, 0, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", 987) + "a.example.com")) // exactly the limit
	})
	if rep.Status != "ok" {
		t.Errorf("%+v %v", rep, got)
	}
}
