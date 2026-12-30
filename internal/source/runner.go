package source

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/rate"
)

// thinYield is the number of names below which automatic mode widens the
// search to the reserve sources.
const thinYield = 25

// widenAfter is how long the primary sources have to pass thinYield before the
// reserve sources join them. Waiting for the slowest one first would add its
// time to theirs.
const widenAfter = 8 * time.Second

// recheck is how often a source that was granted more time is looked at again.
const recheck = 2 * time.Second

var (
	errSlow  = errors.New("too slow: no names yet while others had answered")
	errStale = errors.New("stopped: nothing new for a while")
	errAgree = errors.New(Agreed)
)

// Agreed is the reason given for a source that RunUntil did not wait for.
const Agreed = "not waited for: the other sources agree"

// A scan may end its passive stage early when the caller says that the sources
// agree, but not before this time, nor before this many sources have answered.
const (
	agreeAfter   = 6 * time.Second
	agreeSources = 4
	// Without an answer from a certificate source, it takes more of both.
	agreeAfterNoLogs   = 15 * time.Second
	agreeSourcesNoLogs = 6
)

// RunnerConfig configures a Runner.
type RunnerConfig struct {
	Sources []Source
	Keys    map[string][]string
	Only    []string // run exactly these sources
	Exclude []string
	All     bool              // run reserve and paused sources too
	Rates   map[string]string // per-source limits such as "10/m"
	Timeout time.Duration     // overrides every source's own budget when set
	// Patience ends a source that has not delivered a single name after this
	// time although others have. 0 means to wait for the source's own limit.
	// Unsteady sources also end when this time has passed since the start of
	// the scan and no source has said anything new for half of it.
	Patience time.Duration
	widen    time.Duration // for tests; 0 means widenAfter
	agree    time.Duration // for tests; 0 means agreeAfter
	Retries  int
	Backoff  time.Duration // first retry delay; 0 means one second
	Agent    string
	Client   *http.Client
	Health   *Health // nil disables health tracking
}

// Runner runs sources. It is safe for concurrent use, and all scans of one
// process share its rate limits.
type Runner struct {
	cfg      RunnerConfig
	limiters map[string]*rate.Limiter
	refused  map[string]*atomic.Int64 // for the sources marked NoRetry
}

// Observer receives source events. Calls may come from several goroutines.
type Observer interface {
	SourceStarted(name string)
	SourceDone(r model.SourceReport)
}

// NewRunner validates cfg.
func NewRunner(cfg RunnerConfig) (*Runner, error) {
	if cfg.Client == nil {
		cfg.Client = NewHTTPClient(nil)
	}
	if cfg.Backoff == 0 {
		cfg.Backoff = time.Second
	}
	known := map[string]bool{}
	r := &Runner{cfg: cfg, limiters: map[string]*rate.Limiter{}, refused: map[string]*atomic.Int64{}}
	for _, s := range cfg.Sources {
		in := s.Info()
		if known[in.Name] {
			return nil, fmt.Errorf("duplicate source name %q", in.Name)
		}
		known[in.Name] = true
		n, per := in.Rate, in.Per
		if v, ok := cfg.Rates[in.Name]; ok {
			var err error
			if n, per, err = rate.Parse(v); err != nil {
				return nil, fmt.Errorf("source %s: %w", in.Name, err)
			}
		}
		r.limiters[in.Name] = rate.New(n, per, 1)
		if in.NoRetry {
			r.refused[in.Name] = new(atomic.Int64)
		}
	}
	for _, list := range [][]string{cfg.Only, cfg.Exclude} {
		for _, n := range list {
			if !known[n] {
				return nil, fmt.Errorf("unknown source %q (run \"subzada sources\" for the list)", n)
			}
		}
	}
	for n := range cfg.Rates {
		if !known[n] {
			return nil, fmt.Errorf("rate limit for unknown source %q", n)
		}
	}
	return r, nil
}

// NewHTTPClient returns the client used for sources. It verifies
// certificates, because requests may carry API keys, and does not follow a
// redirect to another host for the same reason.
func NewHTTPClient(proxy *url.URL) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = 4
	if proxy != nil {
		t.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{
		Transport: t,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			// Nor from https to http, where others could read the key.
			if !sameSite(req.URL.Hostname(), via[0].URL.Hostname()) || via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func sameSite(a, b string) bool {
	trim := func(s string) string { return strings.TrimPrefix(strings.ToLower(s), "www.") }
	return trim(a) == trim(b)
}

// Sources returns all sources, in use or not.
func (r *Runner) Sources() []Source { return r.cfg.Sources }

// Run queries the selected sources for domain and returns one report per
// source. emit is called concurrently. With subzone set, only sources that
// return extra names for a sub-zone take part.
func (r *Runner) Run(ctx context.Context, domain string, subzone bool, emit func(source, name string) bool, obs Observer) []model.SourceReport {
	return r.RunUntil(ctx, domain, subzone, emit, obs, Guide{})
}

// Guide tells a run about the scan around it. Both functions may be nil.
type Guide struct {
	// Agreed reports whether the names found so far suggest that few are missing.
	Agreed func() bool
	// Busy reports whether the names found so far keep the scan busy anyway, so
	// that waiting for a slow source costs no time.
	Busy func() bool
}

// maxWait ends a source even if the scan stays busy.
const maxWait = 5 * time.Minute

// RunUntil is Run with a way to end early. When g.Agreed says that few names are
// missing, the sources that are still running
// are stopped, which does not count against them. It is not asked when
// Patience is 0. While no certificate source has answered, it is asked later
// and only when more of the others have: those logs are the most complete record.
func (r *Runner) RunUntil(outer context.Context, domain string, subzone bool, emit func(source, name string) bool, obs Observer, g Guide) []model.SourceReport {
	ctx, end := context.WithCancelCause(outer)
	defer end(nil)
	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		reports []model.SourceReport
		found   int
	)
	agreed, busy := g.Agreed, g.Busy
	if busy == nil {
		busy = func() bool { return false }
	}
	plan := r.plan(domain, subzone)
	report := func(rep model.SourceReport) {
		mu.Lock()
		reports = append(reports, rep)
		mu.Unlock()
		if obs != nil {
			obs.SourceDone(rep)
		}
	}
	for _, rep := range plan.skipped {
		report(rep)
	}

	reserve := plan.reserve
	// take removes and returns the reserve sources that pick accepts. The
	// caller holds mu.
	take := func(pick func(Info) bool) []Source {
		var out, keep []Source
		for _, s := range reserve {
			if pick(s.Info()) {
				out = append(out, s)
			} else {
				keep = append(keep, s)
			}
		}
		reserve = keep
		return out
	}
	begun, fresh := time.Now(), time.Now() // fresh: when a source last gave a name that none had given before
	seen := map[string]struct{}{}
	answered := 0
	category, named := map[string]Category{}, map[Category]bool{} // named: has given a name
	for _, s := range r.cfg.Sources {
		category[s.Info().Name] = s.Info().Category
	}
	// count passes names on and keeps the total up to date while sources run.
	count := func(source, name string) bool {
		ok := emit(source, name)
		if ok {
			mu.Lock()
			found++
			named[category[source]] = true
			if n := strings.ToLower(strings.TrimSuffix(name, ".")); !has(seen, n) {
				seen[n] = struct{}{}
				fresh = time.Now()
			}
			mu.Unlock()
		}
		return ok
	}
	logs := true // whether a certificate source has answered, if there is one
	for _, s := range plan.primary {
		logs = logs && s.Info().Category != CT
	}
	if agreed != nil && r.cfg.Patience > 0 {
		after, late := agreeAfter, agreeAfterNoLogs
		if r.cfg.agree > 0 {
			after, late = r.cfg.agree, r.cfg.agree*3
		}
		go func() {
			t := time.NewTicker(after / 20)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					mu.Lock()
					took := time.Since(begun)
					ask := took >= after && answered >= agreeSources && logs || took >= late && answered >= agreeSourcesNoLogs
					mu.Unlock()
					if ask && agreed() {
						end(errAgree)
						return
					}
				}
			}
		}()
	}
	started := 0
	// others reports whether a silent source is the odd one out. When most
	// sources are silent, the connection here is the more likely cause, so they
	// get a second period before the plain rule applies.
	others := func(again bool) bool {
		mu.Lock()
		defer mu.Unlock()
		if !again && answered*3 < started {
			return false
		}
		// Two sources that answered without knowing a name are an answer too.
		return found > 0 || answered >= 2
	}
	// few reports whether little is known yet, so that every name counts.
	few := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return found < thinYield
	}
	// stale reports whether waiting for the slow services has stopped paying.
	// When little is known, they get half as long again.
	stale := func() bool {
		long := r.cfg.Patience
		if few() {
			long += long / 2
		}
		mu.Lock()
		quiet := time.Since(begun) >= long && time.Since(fresh) >= r.cfg.Patience/2
		mu.Unlock()
		return quiet && others(false) && !busy()
	}
	running := 0
	idle := make(chan struct{}, 1) // signals that no source is running
	var start func(Source)
	start = func(s Source) {
		mu.Lock()
		started++
		running++
		mu.Unlock()
		wg.Go(func() {
			defer func() {
				mu.Lock()
				defer mu.Unlock()
				if running--; running == 0 {
					select {
					case idle <- struct{}{}:
					default:
					}
				}
			}()
			rep, slow := r.runOne(ctx, s, domain, count, others, few, stale, busy, obs)
			report(rep)
			mu.Lock()
			if rep.Status == "ok" {
				answered++
			}
			if rep.Status == "ok" || rep.Status == "partial" {
				logs = logs || s.Info().Category == CT
			}
			var next []Source
			if rep.Status == "failed" && !slow && ctx.Err() == nil {
				next = take(func(i Info) bool { return i.Category == s.Info().Category })
			}
			mu.Unlock()
			for _, f := range next {
				start(f)
			}
		})
	}
	for _, s := range plan.primary {
		start(s)
	}
	widen := r.cfg.widen
	if widen == 0 {
		widen = widenAfter
	}
	if len(plan.primary) > 0 {
		select {
		case <-idle:
		case <-ctx.Done():
		case <-time.After(widen):
			mu.Lock()
			var next []Source
			if running > 0 && ctx.Err() == nil {
				// A category that is silent altogether gets its reserve now and
				// not after its slowest source has given up.
				next = take(func(i Info) bool { return found < thinYield || !named[i.Category] })
			}
			mu.Unlock()
			for _, s := range next {
				start(s)
			}
		}
	}
	wg.Wait()
	if len(reserve) > 0 && outer.Err() == nil {
		if found < thinYield && ctx.Err() == nil {
			for _, s := range take(func(Info) bool { return true }) {
				start(s)
			}
			wg.Wait()
		}
		for _, s := range reserve {
			report(model.SourceReport{Name: s.Info().Name, Status: "skipped", Reason: "reserve source, not needed"})
		}
	}
	return reports
}

type plan struct {
	primary, reserve []Source
	skipped          []model.SourceReport
}

func (r *Runner) plan(domain string, subzone bool) plan {
	var p plan
	only, exclude := set(r.cfg.Only), set(r.cfg.Exclude)
	primaries := map[Category]int{}
	for _, s := range r.cfg.Sources {
		in := s.Info()
		explicit := only[in.Name]
		if len(only) > 0 && !explicit || exclude[in.Name] || subzone && !in.Subzones {
			continue
		}
		skip := func(why string) {
			p.skipped = append(p.skipped, model.SourceReport{Name: in.Name, Status: "skipped", Reason: why})
		}
		if in.Key == RequiredKey && len(r.cfg.Keys[in.Name]) == 0 {
			skip("no API key")
			continue
		}
		if !explicit && !r.cfg.All {
			if until, paused := r.cfg.Health.PausedFor(in.Name, domain); paused {
				skip("paused after repeated failures until " + until.Local().Format("Jan 2 15:04"))
				continue
			}
			if in.Reserve {
				p.reserve = append(p.reserve, s)
				continue
			}
		}
		primaries[in.Category]++
		p.primary = append(p.primary, s)
	}
	// Promote reserves whose category has no primary at all.
	var keep []Source
	for _, s := range p.reserve {
		if primaries[s.Info().Category] == 0 {
			p.primary = append(p.primary, s)
		} else {
			keep = append(keep, s)
		}
	}
	p.reserve = keep
	return p
}

func has(m map[string]struct{}, k string) bool {
	_, ok := m[k]
	return ok
}

func set(l []string) map[string]bool {
	m := make(map[string]bool, len(l))
	for _, x := range l {
		m[x] = true
	}
	return m
}

func (r *Runner) runOne(parent context.Context, s Source, domain string, emit func(source, name string) bool, others func(again bool) bool, few, stale, busy func() bool, obs Observer) (rep model.SourceReport, slow bool) {
	found := 0
	in := s.Info()
	if obs != nil {
		obs.SourceStarted(in.Name)
	}
	timeout := in.Timeout
	if r.cfg.Timeout > 0 {
		timeout = r.cfg.Timeout
	}
	begin := time.Now()
	ctx, stop := context.WithCancelCause(parent)
	defer stop(nil)
	// left is the time that remains. It ends later while the scan is busy.
	left := func() time.Duration {
		t := timeout
		if r.cfg.Timeout == 0 && busy() {
			t = max(t, maxWait)
		}
		return time.Until(begin.Add(t))
	}
	go func() {
		for d := timeout; rate.Sleep(ctx, d) == nil; {
			if d = min(left(), recheck); d <= 0 {
				stop(context.DeadlineExceeded)
				return
			}
		}
	}()

	var mu sync.Mutex
	if r.cfg.Patience > 0 {
		wait := r.cfg.Health.patience(in.Name, r.cfg.Patience)
		if r.cfg.Health.Failing(in.Name) && !in.Unsteady {
			wait /= 3 // it gets a chance to recover, but not much time
		}
		var check func(again bool)
		check = func(again bool) {
			mu.Lock()
			silent := found == 0
			mu.Unlock()
			if silent && ctx.Err() == nil && busy() {
				time.AfterFunc(recheck, func() { check(again) })
				return
			}
			if silent && !(in.Unsteady && !again && few()) && others(again) {
				stop(errSlow)
			}
		}
		first := time.AfterFunc(wait, func() { check(false) })
		defer first.Stop()
		second := time.AfterFunc(2*wait, func() { check(true) })
		defer second.Stop()
		if in.Unsteady {
			done := make(chan struct{})
			defer close(done)
			go func() {
				t := time.NewTicker(r.cfg.Patience / 30)
				defer t.Stop()
				for {
					select {
					case <-done:
						return
					case <-t.C:
						if stale() {
							stop(errStale)
							return
						}
					}
				}
			}()
		}
	}
	seen := map[string]struct{}{}
	q := &Query{
		Domain: domain, until: begin.Add(timeout), keys: r.cfg.Keys[in.Name], client: r.cfg.Client, limiter: r.limiters[in.Name],
		retries: r.cfg.Retries, unsteady: in.Unsteady, backoff: r.cfg.Backoff, agent: r.cfg.Agent, refused: r.refused[in.Name],
		emit: func(name string) {
			mu.Lock()
			_, dup := seen[name]
			seen[name] = struct{}{}
			mu.Unlock()
			if !dup && emit(in.Name, name) {
				mu.Lock()
				found++
				mu.Unlock()
			}
		},
	}
	err := safeFetch(ctx, s, q)
	if err != nil {
		err = q.redact(err)
	}
	if ctx.Err() != nil && parent.Err() == nil && err != nil {
		if err = context.DeadlineExceeded; errors.Is(context.Cause(ctx), errSlow) {
			err, slow = errSlow, true
		} else if errors.Is(context.Cause(ctx), errStale) {
			err, slow = errStale, true
		}
	}
	rep = model.SourceReport{
		Name: in.Name, Status: "ok", Names: found,
		Requests: int(q.requests.Load()), Millis: time.Since(begin).Milliseconds(),
	}
	if err != nil {
		rep.Reason, rep.Status = Reason(err), "failed"
		if errors.Is(context.Cause(parent), errAgree) {
			rep.Reason, rep.Status = errAgree.Error(), "skipped"
		}
		if found > 0 {
			rep.Status = "partial"
		}
	}
	if parent.Err() == nil {
		r.cfg.Health.record(in.Name, domain, rep.Status != "failed", time.Since(begin))
	}
	return rep, slow
}

// safeFetch keeps a bug in one source from ending the scan.
func safeFetch(ctx context.Context, s Source, q *Query) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("internal error: %v", p)
		}
	}()
	return s.Fetch(ctx, q)
}
