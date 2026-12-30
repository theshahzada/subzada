// Package engine runs the enumeration pipeline for one root domain:
//
//	passive sources ─┬─> DNS validation ─> zone checks ─> recursion ─>
//	(streamed)       │   brute force ─> permutation ─> HTTP probing ─>
//	previous scan ───┘   scoring, comparison, snapshot
//
// Names found by any stage go through the same scope, validation and wildcard
// checks, and what a later stage finds is fed back into the earlier checks.
package engine

import (
	"context"
	"hash/maphash"
	"iter"
	"maps"
	"math"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/insight"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/permute"
	"github.com/theshahzada/subzada/internal/probe"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/score"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/store"
)

// Names of the built-in techniques, used as source names in results.
const (
	srcInput    = "input"
	srcHistory  = "history"
	srcRecords  = "dns-records"
	srcTransfer = "zone-transfer"
	srcNSEC     = "nsec-walk"
	srcSRV      = "srv-records"
	srcBrute    = "bruteforce"
	srcPermute  = "permutation"
	srcHTTP     = "http-response"
	srcKnown    = "imported"
	srcReverse  = "reverse-dns"
	srcIPNames  = "internetdb"
	srcScript   = "javascript"
)

// Observer follows a scan. Calls may come from several goroutines.
type Observer interface {
	source.Observer
	// Phase announces a stage. total is 0 when its size is unknown.
	Phase(domain, name string, total int)
	// Tick reports n finished items of the current stage.
	Tick(domain string, n int)
	// Host reports a host as soon as it is confirmed.
	Host(domain string, h model.Host)
	Warn(domain, message string)
}

// Engine holds what scans share. All fields must be set before the first scan,
// except those noted as optional.
type Engine struct {
	Version  string
	Options  config.Options
	Runner   *source.Runner
	Pool     *resolve.Pool     // nil in passive mode
	Prober   *probe.Prober     // nil unless probing
	Networks *resolve.Networks // needed for Options.Network
	Browser  *probe.Browser    // optional
	Store    *store.Store      // optional
	Words    []string
	Known    string // optional text with names that the user already has
	Exclude  []string
	CT       map[string]bool // sources that report certificate names
	Observer Observer
	AXFRPort string // optional, "53" by default
	// IPNames, optional, asks a service which host names it saw on an
	// address. It runs with Options.Network.
	IPNames source.HostNamesOfIP
	// Guessers propose further names after permutation, in active mode. They
	// are optional, and every name they propose is checked like any guess.
	Guessers []Guesser
}

// Guesser is an extra source of guesses, such as the pattern miner or a
// language model in package ai. The engine knows nothing about how it works.
type Guesser struct {
	Name  string // used as the source name of what it finds
	Limit int    // most names to ask for in one scan
	// Rounds splits the limit over several calls, so that later ones can learn
	// from what earlier ones found. It ends early when a round finds nothing.
	Rounds int
	Barren int // rounds in a row that may find nothing before it ends
	// Generate returns up to limit names below root. known are names that
	// exist; skip reports names that were already tried. An error is shown
	// as a warning, and any names returned with it are still checked.
	Generate func(ctx context.Context, known []string, root string, limit int, skip func(string) bool) ([]string, error)
}

type host struct {
	model.Host
	sources nameSet
	skipped bool // not asked for, because its zone does not exist
	settled bool // announced to the observer

	unproven bool // a guess that waits for the next canary

	unsure   bool // whether the zone has a wildcard is unknown
	weak     bool // too few resolvers to tell it from a changing wildcard for certain
	disputed bool // resolvers disagreed, and the majority decided
	site     bool // it answers like the wildcard, but has a web site of its own
}

type guess struct{ name, src string }

type scan struct {
	*Engine
	root     string
	scope    *names.Scope
	wild     *resolve.Wildcards
	baseline *model.Result
	started  time.Time

	mu           sync.Mutex
	hosts        map[string]*host
	tried        map[uint64]struct{}  // guesses already asked for
	hints        map[string]bool      // names without address that have children
	leads        []string             // names seen in answers, not looked at yet
	followed     int                  // how many leads there were
	unproven     map[string][]string  // guesses that exist, by zone, since the zone's last canary
	silent       map[string]string    // guesses without an answer, and who made them
	denials      map[string][]guess   // guesses that do not exist, by the resolver that said so
	denied       int                  // how many those are
	audited      map[string]bool      // hosts that all resolvers were asked about
	flights      map[string]*flight   // by pattern
	states       map[string]zoneState // of the names between the hosts and the root
	visited      map[string]bool      // zones that recursion has dealt with
	zoned        map[string]bool      // sub-zones that the zone checks have dealt with
	strategy     []string
	vhosts       []model.VHost
	storage      []model.Storage
	guesses      int // what is left of the limit for generated names
	reports      map[string]*model.SourceReport
	passiveNames map[string]bool // the sources of the runner
	accepted     map[string]bool // wildcard look-alikes that an earlier scan accepted
	series       map[string]int  // wildcard look-alikes by pattern; -1 once one is real
	// everyName says that each name was asked for by the user, so that none is
	// judged by its likeness to others, and that nothing else is looked for.
	everyName bool
	warnings  []string

	sourcesFailed bool         // every one that was asked
	pending       atomic.Int64 // sourced names that DNS has not answered yet
	lastHost      time.Time    // when the latest host was confirmed
	dropped       atomic.Int64 // guesses that were taken back

	seed         maphash.Seed
	wildcardHits atomic.Int64
	deadGuesses  atomic.Int64
}

// Scan enumerates root. When ctx ends early, it returns what was found so far
// with Partial set.
func (e *Engine) Scan(ctx context.Context, root string) (*model.Result, error) {
	scope, err := names.NewScope(root, e.Exclude)
	if err != nil {
		return nil, err
	}
	own := *e // the automatic mode changes the options of this scan only
	s := &scan{
		Engine: &own, root: root, scope: scope, started: time.Now().UTC(),
		hosts: map[string]*host{}, tried: map[uint64]struct{}{}, hints: map[string]bool{}, silent: map[string]string{}, denials: map[string][]guess{}, audited: map[string]bool{}, unproven: map[string][]string{},
		flights: map[string]*flight{}, states: map[string]zoneState{},
		visited: map[string]bool{}, zoned: map[string]bool{}, guesses: e.Options.Permutations,
		reports: map[string]*model.SourceReport{}, accepted: map[string]bool{}, series: map[string]int{}, seed: maphash.MakeSeed(),
	}
	s.passiveNames = s.passiveSources()
	o := &s.Options
	var q0, t0 int64
	if o.Resolve {
		s.wild = resolve.NewWildcards(e.Pool)
		if s.Options.ZoneChecks {
			s.wild.Permit(resolve.Direct{Allow: s.contactable, Port: s.AXFRPort})
		}
		q0, t0 = e.Pool.Counters()
	}
	if e.Store != nil {
		if s.baseline, err = e.Store.Baseline(root, o.Resolve); err != nil {
			s.warn("history is unavailable: " + err.Error())
		}
	}
	s.passive(ctx)
	if o.Resolve {
		if o.Auto {
			s.plan(ctx)
		}
		s.mine(ctx)
		var before []zoneCount
		if o.Recursive {
			s.recurse(ctx)
			before = s.zones(nil, math.MaxInt)
		}
		if o.Brute {
			s.brute(ctx)
		}
		if o.Permute {
			s.permute(ctx)
		}
		if o.Brute || o.Permute {
			s.extraGuesses(ctx)
		}
		if o.Recursive && (o.Brute || o.Permute) {
			// Guessing can reveal zones that no source mentioned. The ones that
			// were known before had their chance.
			for _, z := range before {
				s.visited[z.name] = true
			}
			if n := len(s.existing()); s.recurse(ctx) && o.Permute && len(s.existing()) > n {
				s.permute(ctx)
			}
		}
		s.zoneChecks(ctx, nil) // of the sub-zones that turned up since
		s.reverse(ctx)
		s.retryFailed(ctx)
		if o.Records {
			s.allRecords(ctx)
		}
		if o.Probe {
			s.probe(ctx)
		}
		if o.Probe {
			s.findStorage(ctx)
		}
		if o.VHosts && o.Probe {
			s.findVHosts(ctx)
		}
		if o.Network {
			s.networks(ctx)
		}
	} else if o.Recursive {
		s.recurse(ctx)
	}
	return s.finish(ctx, q0, t0), nil
}

func (s *scan) warn(msg string) {
	s.mu.Lock()
	dup := slices.Contains(s.warnings, msg)
	if !dup {
		s.warnings = append(s.warnings, msg)
	}
	s.mu.Unlock()
	if !dup {
		s.Observer.Warn(s.root, msg)
	}
}

// add records that src knows name. known says whether the name is in scope,
// fresh whether it was not known before.
func (s *scan) add(raw, src string) (name string, known, fresh bool) {
	n, ok := names.Normalize(raw)
	if !ok || !s.scope.Contains(n) {
		return "", false, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hosts[n]
	if h == nil {
		h = &host{Host: model.Host{Name: n, Status: model.Unchecked}}
		s.hosts[n] = h
		fresh = true
	}
	h.sources.add(src)
	return n, true, fresh
}

// ---- Stage 1: passive sources, resolved while they arrive ----

func (s *scan) passive(ctx context.Context) {
	s.Observer.Phase(s.root, "passive sources", 0)
	s.stream(ctx, func(offer func(string)) {
		if n, ok, _ := s.add(s.root, srcInput); ok {
			offer(n)
		}
		if s.baseline != nil && s.Options.Resolve {
			for _, h := range s.baseline.Known() {
				if h.WildcardMatch {
					s.accepted[h.Name] = true
				}
				if n, ok, fresh := s.add(h.Name, srcHistory); ok && fresh {
					offer(n)
				}
			}
		}
		for _, raw := range names.Extract(s.Known, s.root) {
			if n, _, fresh := s.add(raw, srcKnown); fresh {
				offer(n)
			}
		}
		s.ask(ctx, s.root, false, offer)
	})
	s.mu.Lock()
	var left []string
	for _, r := range s.reports {
		if r.Reason == source.Agreed {
			left = append(left, r.Name)
		}
	}
	s.mu.Unlock()
	if len(left) > 0 {
		slices.Sort(left)
		s.Observer.Phase(s.root, "the sources agree, so slow ones are not waited for: "+strings.Join(left, ", "), 0)
	}
	asked, failed := 0, 0
	s.mu.Lock()
	for _, r := range s.reports {
		switch r.Status {
		case "failed":
			failed++
			fallthrough
		case "ok", "partial":
			asked++
		}
	}
	s.mu.Unlock()
	if failed > 0 && failed == asked && ctx.Err() == nil {
		s.sourcesFailed = true
		s.warn("every source failed, so most hosts are probably missing: check the network, or try again later")
	}
}

// ask runs the passive sources for domain and offers every fresh name.
func (s *scan) ask(ctx context.Context, domain string, subzone bool, offer func(string)) {
	var agreed func() bool
	if s.Options.Resolve && !subzone {
		agreed = s.agreed
	}
	var busy func() bool
	if s.Options.Resolve {
		busy = s.behind
	}
	reports := s.Runner.RunUntil(ctx, domain, subzone, func(src, raw string) bool {
		n, ok, fresh := s.add(raw, src)
		if fresh {
			offer(n)
		}
		return ok
	}, s.Observer, source.Guide{Agreed: agreed, Busy: busy})
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range reports {
		t := s.reports[r.Name]
		if t == nil {
			c := r
			s.reports[r.Name] = &c
			continue
		}
		t.Requests += r.Requests
		t.Millis += r.Millis
	}
}

// stream resolves names while produce is still offering them. The queue is
// unbounded, so slow DNS never makes a source run into its time limit.
func (s *scan) stream(ctx context.Context, produce func(offer func(string))) {
	if !s.Options.Resolve {
		produce(func(n string) {
			s.mu.Lock()
			h := s.hosts[n].Host
			s.mu.Unlock()
			s.Observer.Host(s.root, h)
		})
		return
	}
	q := newQueue()
	var wg sync.WaitGroup
	for range s.Options.DNSWorkers {
		wg.Go(func() {
			for {
				n, ok := q.pop()
				if !ok || ctx.Err() != nil {
					return
				}
				p := pattern(n)
				if s.hold(p, n) {
					continue // it comes back when another one of its series is done
				}
				s.check(ctx, n)
				s.pending.Add(-1)
				s.Observer.Tick(s.root, 1)
				for _, m := range s.release(p) {
					q.push(m)
				}
			}
		})
	}
	produce(func(n string) {
		s.pending.Add(1)
		q.push(n)
	})
	q.close()
	wg.Wait()
	s.secondLook(ctx)
	s.follow(ctx)
	s.secondLook(ctx) // for what those cleared
	s.settle()
}

// longQueue is how far DNS must be behind the sources before it makes no
// difference to the length of the scan whether slow sources are waited for.
const longQueue = 10 * time.Second

// behind reports whether the names that are waiting for DNS keep it busy for
// longer than that. A name takes about three queries.
func (s *scan) behind() bool {
	qps, _ := s.Pool.Rate()
	return qps > 0 && float64(3*s.pending.Load())/qps > longQueue.Seconds()
}

// The owner of a zone decides how long a chain of aliases is and what the
// records name, so following them has limits.
const (
	maxFollow = 10
	maxLeads  = 20_000
)

// lead notes names in scope that an answer mentioned.
func (s *scan) lead(list ...string) {
	for _, raw := range list {
		n, ok := names.Normalize(raw)
		if !ok || !s.scope.Contains(n) {
			continue
		}
		s.mu.Lock()
		if s.hosts[n] == nil && s.followed < maxLeads {
			s.followed++
			s.leads = append(s.leads, n)
		}
		s.mu.Unlock()
	}
}

// follow resolves the names that answers mentioned, and what those mention.
func (s *scan) follow(ctx context.Context) {
	for range maxFollow {
		s.mu.Lock()
		l := s.leads
		s.leads = nil
		s.mu.Unlock()
		if len(l) == 0 || ctx.Err() != nil {
			return
		}
		forEach(ctx, l, s.Options.DNSWorkers, func(raw string) {
			if n, _, fresh := s.add(raw, srcRecords); fresh {
				s.check(ctx, n)
			}
		})
	}
}

// ---- Validation ----

// check resolves a name that some source reported.
func (s *scan) check(ctx context.Context, name string) {
	if s.pointless(name) || s.gone(name) {
		return
	}
	a := s.Pool.Lookup(ctx, name, true)
	if ctx.Err() != nil {
		return
	}
	disputed := false
	denied := a.Status == model.Dead || a.Status == model.Dangling
	if a.Status != model.Failed && !a.Seconded() {
		// A "yes" needs a second opinion as much as a "no": some resolvers show
		// a page of their own for old names.
		a, disputed = s.Pool.Vote(ctx, name, a, denied)
		if disputed {
			settled := false
			a, settled = s.wild.Settle(ctx, name, a)
			disputed = !settled
		}
		if ctx.Err() != nil {
			return
		}
	}
	verdict := s.judge(ctx, name, a, true)
	if ctx.Err() != nil {
		return
	}
	if a.Status == model.Dead {
		s.free(name)
		s.zonesOf(ctx, name)
	} else if a.Status.Exists() {
		s.exists(name)
	}
	match := verdict == resolve.Same
	parentOnly := a.Status == model.NoAddress && len(a.CNAME) == 0 && (name == s.root || !s.wild.NoData(ctx, names.Parent(name)))
	if a.Status.Exists() && !match && !s.everyName {
		s.lead(a.CNAME...)
	}
	s.mu.Lock()
	h := s.hosts[name]
	h.Status, h.A, h.AAAA, h.CNAME = a.Status, a.A, a.AAAA, a.CNAME
	h.unsure, h.weak, h.disputed = verdict == resolve.Unknown, verdict == resolve.Weak, disputed
	if match {
		h.Status, h.WildcardMatch = model.Wildcard, true
	}
	if p := pattern(name); match && s.series[p] >= 0 {
		s.series[p]++
	} else if !match && a.Status.Exists() {
		s.series[p] = -1
	}
	if parentOnly {
		s.hints[name] = true
	}
	s.mu.Unlock()
	s.announce(h)
}

// announce tells the observer about h, once, when it is certain enough.
func (s *scan) announce(h *host) {
	s.mu.Lock()
	ready := h.Reportable() && !h.settled && !h.unproven
	h.settled = h.settled || ready
	if ready {
		s.lastHost = time.Now()
	}
	c := h.Host
	s.mu.Unlock()
	if ready {
		s.Observer.Host(s.root, c)
	}
}

// pointless reports whether name belongs to a long series of numbered names of
// which every one so far answered like the wildcard. settle does not believe
// those in any case, and one certificate log can hold tens of thousands, so the
// rest is not asked for.
func (s *scan) pointless(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.everyName || s.series[pattern(name)] < enoughSeries {
		return false
	}
	h := s.hosts[name]
	h.Status, h.WildcardMatch = model.Wildcard, true
	return true
}

// judge compares the answer for name with the wildcard of its zone. thorough
// spends a few more queries on a name that looks like it, which is worth it for
// names that somebody has seen, and not for thousands of guesses.
func (s *scan) judge(ctx context.Context, name string, a resolve.Answer, thorough bool) resolve.Verdict {
	if s.Options.WildcardMode == "off" || name == s.root || a.Status != model.Live && len(a.CNAME) == 0 {
		return resolve.Own
	}
	v := s.wild.Judge(ctx, name, a)
	if (v == resolve.Same || v == resolve.Weak && thorough) && s.wild.OwnRecord(ctx, name, names.Parent(name), a, thorough) {
		return resolve.Own
	}
	return v
}

// corroboration is how many independent sources must know a name that answers
// like its zone's wildcard before smart mode believes that it is real.
const corroboration = 3

// maxSeries is how many names that differ only in numbers and answer like the
// wildcard are plausible. Single certificates with thousands of invented names
// exist, so beyond this no evidence from outside counts.
const maxSeries = 20

// enoughSeries is how many of them are checked before the rest is taken for the same.
const enoughSeries = 5 * maxSeries

// settle decides about names that look like wildcard answers. It runs when a
// stage has finished, because the evidence arrives from several sources.
func (s *scan) settle() {
	if s.Options.WildcardMode != "smart" {
		return
	}
	var ok []model.Host
	s.mu.Lock()
	series := map[string]int{}
	for _, h := range s.hosts {
		if h.WildcardMatch {
			series[pattern(h.Name)]++
		}
	}
	dropped, example := 0, ""
	for _, h := range s.hosts {
		if h.Status != model.Wildcard {
			continue
		}
		if series[pattern(h.Name)] > maxSeries {
			if dropped++; example == "" || h.Name < example {
				example = h.Name
			}
			continue
		}
		independent, cert := 0, false
		for _, src := range h.sources {
			if src != srcHistory && src != srcInput {
				independent++
			}
			cert = cert || s.CT[src]
		}
		// A certificate issued for exactly this name shows intent.
		if cert || independent >= corroboration || s.accepted[h.Name] {
			h.Status = model.Live
			if len(h.A)+len(h.AAAA) == 0 {
				h.Status = model.NoAddress
			}
			h.settled = true
			ok = append(ok, h.Host)
		}
	}
	s.mu.Unlock()
	if dropped > 0 {
		s.warn("left out long series of similar names such as " + example + ", which answer like the zone's wildcard (--wildcard off keeps them)")
	}
	for _, h := range ok {
		s.Observer.Host(s.root, h)
	}
}

// pattern replaces every number in name by "#", and language codes such as
// en-gb by "@", several in a row by one. Sites with a host name for each language
// have certificates for thousands of such combinations.
func pattern(name string) string {
	var b strings.Builder
	digit, language := false, false
	for name != "" {
		label, rest, more := strings.Cut(name, ".")
		if !isLanguage(label) {
			break
		}
		if !more {
			return name
		}
		language, name = true, rest
	}
	if language {
		b.WriteString("@.")
	}
	for _, r := range name {
		if d := r >= '0' && r <= '9'; !d {
			b.WriteRune(r)
			digit = false
		} else if !digit {
			b.WriteByte('#')
			digit = true
		}
	}
	return b.String()
}

func isLanguage(label string) bool {
	letter := func(c byte) bool { return c >= 'a' && c <= 'z' }
	return len(label) == 5 && letter(label[0]) && letter(label[1]) && label[2] == '-' && letter(label[3]) && letter(label[4])
}

// resolveFresh adds names from src and resolves the ones not seen before.
func (s *scan) resolveFresh(ctx context.Context, src string, list []string) {
	if len(list) == 0 {
		return
	}
	s.stream(ctx, func(offer func(string)) {
		for _, raw := range list {
			if n, _, fresh := s.add(raw, src); fresh {
				offer(n)
			}
		}
	})
}

// guess tries candidate names and returns how many turned out to exist.
// Candidates are kept only when they exist, so memory use follows the results
// and not the size of the wordlist.
func (s *scan) guess(ctx context.Context, phase, src string, candidates iter.Seq[string], total int) int {
	if ctx.Err() != nil {
		return 0
	}
	s.audit(ctx)
	if phase != "" {
		s.Observer.Phase(s.root, phase, total)
	}
	var hits atomic.Int64
	dropped := s.dropped.Load()
	ch := make(chan string, s.Options.DNSWorkers)
	var wg sync.WaitGroup
	for range s.Options.DNSWorkers {
		wg.Go(func() {
			for n := range ch {
				if s.try(ctx, n, src) {
					hits.Add(1)
				}
				s.Observer.Tick(s.root, 1)
			}
		})
	}
	for c := range candidates {
		if ctx.Err() != nil {
			break
		}
		if !names.Valid(c) || !s.scope.Contains(c) || !s.first(c) {
			s.Observer.Tick(s.root, 1)
			continue
		}
		ch <- c
	}
	close(ch)
	wg.Wait()
	for s.audit(ctx) {
	}
	hits.Add(s.repeatDenied(ctx))
	s.mu.Lock()
	zones := slices.Collect(maps.Keys(s.unproven))
	s.mu.Unlock()
	forEach(ctx, zones, s.Options.DNSWorkers, func(z string) { s.canary(ctx, z) })
	s.follow(ctx)
	return int(hits.Load() - s.dropped.Load() + dropped)
}

const (
	auditHosts = 10     // hosts that every resolver is asked about at a time
	auditFresh = 5      // new hosts that make another audit worthwhile
	maxAudited = 60     // hosts in all audits of a scan
	maxDenials = 50_000 // guesses that are kept for another resolver
)

// audit finds resolvers that deny hosts which exist, with hosts of this very
// domain, because some resolvers filter only certain domains. It reports
// whether there was anything to ask about.
func (s *scan) audit(ctx context.Context) bool {
	var l []string
	s.mu.Lock()
	first := len(s.audited) == 0
	if len(s.audited) < maxAudited {
		for n, h := range s.hosts {
			if h.Status == model.Live && !h.WildcardMatch && !h.unsure && !h.weak && !h.disputed && !s.audited[n] {
				l = append(l, n)
			}
		}
	}
	if !first && len(l) < auditFresh {
		l = nil
	}
	slices.Sort(l)
	l = l[:min(len(l), auditHosts)]
	for _, n := range l {
		s.audited[n] = true
	}
	s.mu.Unlock()
	s.Pool.Audit(ctx, l)
	return len(l) > 0 && ctx.Err() == nil
}

// repeatDenied asks again for the guesses that a resolver denied before it was
// found out, and returns how many of them exist.
func (s *scan) repeatDenied(ctx context.Context) int64 {
	var again []guess
	s.mu.Lock()
	for _, r := range s.Pool.Distrusted() {
		again = append(again, s.denials[r]...)
		delete(s.denials, r)
	}
	s.mu.Unlock()
	var hits atomic.Int64
	forEach(ctx, again, s.Options.DNSWorkers, func(g guess) {
		s.deadGuesses.Add(-1)
		if s.try(ctx, g.name, g.src) {
			hits.Add(1)
		}
	})
	return hits.Load()
}

// canaryEvery is how many guesses may turn out to exist in a zone before
// another invented name is tried there.
const canaryEvery = 20

// canary checks that names which cannot exist still do not, because a resolver
// can begin to invent answers in the middle of a scan. If they do, the guesses
// since the last canary are judged again.
func (s *scan) canary(ctx context.Context, zone string) {
	s.mu.Lock()
	recent := s.unproven[zone]
	delete(s.unproven, zone)
	s.mu.Unlock()
	invented := s.Options.WildcardMode != "off" && s.wild.Canary(ctx, zone)
	dropped := 0
	for _, name := range recent {
		s.mu.Lock()
		h := s.hosts[name]
		a := resolve.Answer{Status: h.Status, A: h.A, AAAA: h.AAAA, CNAME: h.CNAME}
		s.mu.Unlock()
		same := invented && s.judge(ctx, name, a, false) == resolve.Same
		s.mu.Lock()
		h.unproven = false
		if same {
			h.Status, h.WildcardMatch = model.Wildcard, true
			dropped++
		}
		s.mu.Unlock()
		s.announce(h)
	}
	if invented {
		s.dropped.Add(int64(dropped))
		s.warn("names that cannot exist began to exist below " + zone + " during the scan: a resolver invents answers, or there is a new wildcard")
	}
}

// first reports whether name was neither guessed nor known before.
func (s *scan) first(name string) bool {
	k := maphash.String(s.seed, name)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hosts[name] != nil {
		return false
	}
	if _, dup := s.tried[k]; dup {
		return false
	}
	s.tried[k] = struct{}{}
	return true
}

// wasTried reports whether name was guessed before.
func (s *scan) wasTried(name string) bool {
	k := maphash.String(s.seed, name)
	s.mu.Lock()
	defer s.mu.Unlock()
	_, dup := s.tried[k]
	return dup || s.hosts[name] != nil
}

func (s *scan) try(ctx context.Context, name, src string) bool {
	a := s.Pool.Lookup(ctx, name, false)
	switch {
	case ctx.Err() != nil:
		return false
	case a.Status == model.Failed:
		s.unanswered(name, src)
		return false
	case a.Status == model.Dead:
		s.deadGuesses.Add(1)
		s.mu.Lock()
		if s.denied < maxDenials {
			s.denied++
			s.denials[a.Resolver()] = append(s.denials[a.Resolver()], guess{name, src})
		}
		s.mu.Unlock()
		return false
	case a.Status == model.NoAddress && len(a.CNAME) == 0:
		// Nothing here, but something exists below this name, unless the
		// zone answers like this for every name.
		if s.wild.NoData(ctx, names.Parent(name)) {
			s.deadGuesses.Add(1)
			return false
		}
		s.mu.Lock()
		s.hints[name] = true
		s.mu.Unlock()
		return false
	}
	switch s.judge(ctx, name, a, false) {
	case resolve.Same:
		s.wildcardHits.Add(1)
		return false
	case resolve.Unknown:
		s.unanswered(name, src)
		return false
	}
	if ctx.Err() != nil || !s.Pool.Confirm(ctx, name, a) {
		return false
	}
	if _, ok, fresh := s.add(name, src); ok {
		s.mu.Lock()
		s.hosts[name].unproven = fresh
		s.mu.Unlock()
		s.check(ctx, name)
		if fresh {
			zone := names.Parent(name)
			s.mu.Lock()
			s.unproven[zone] = append(s.unproven[zone], name)
			full := len(s.unproven[zone]) >= canaryEvery
			s.mu.Unlock()
			if full {
				s.canary(ctx, zone)
			}
		}
	}
	return true
}

// maxSilent limits how many unanswered guesses are asked again.
const maxSilent = 50_000

// unanswered notes a guess that could not be judged, for another try later.
func (s *scan) unanswered(name, src string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.silent) < maxSilent {
		s.silent[name] = src
	}
}

func join(words []string, zone string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, w := range words {
			if !yield(w + "." + zone) {
				return
			}
		}
	}
}

// ---- Stage 2: names inside DNS records, and active zone checks ----

func (s *scan) mine(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}
	s.Observer.Phase(s.root, "DNS records", 0)
	records := s.Pool.Records(ctx, s.root, resolve.ApexTypes)
	found, servers := named(records, s.root)
	texts, hosts := s.Pool.MailPolicy(ctx, s.root)
	for _, t := range texts {
		found = append(found, names.Extract(t, s.root)...)
	}
	found = append(found, hosts...)
	s.mu.Lock()
	if h := s.hosts[s.root]; h != nil {
		h.Records = records
	}
	s.mu.Unlock()
	s.resolveFresh(ctx, srcRecords, found)

	s.zoneChecks(ctx, servers)
}

// maxDelegated limits how many sub-zones are looked at.
const maxDelegated = 50

// zoneChecks asks for zone transfers, NSEC chains and service records of the
// domain, whose name servers are given, and of its delegated sub-zones. Those
// often have other name servers with other settings.
func (s *scan) zoneChecks(ctx context.Context, servers []string) {
	if !s.Options.ZoneChecks || ctx.Err() != nil {
		return
	}
	s.Observer.Phase(s.root, "zone checks", 0)
	if len(servers) > 0 {
		s.zoneCheck(ctx, s.root, servers)
	}
	var l []string
	for _, z := range s.zones(s.zoned, maxDelegated) {
		s.zoned[z.name] = true
		l = append(l, z.name)
	}
	forEach(ctx, l, 5, func(z string) {
		var ns []string
		for _, r := range s.Pool.Records(ctx, z, []uint16{dns.TypeNS}) {
			ns = append(ns, r.Value)
		}
		if len(ns) > 0 { // otherwise it is a part of the zone above
			s.zoneCheck(ctx, z, ns)
		}
	})
}

// contactable reports whether a name server at address a may be asked directly.
// The owner of a zone can name any address, also one in the network of the user.
func (s *scan) contactable(a string) bool {
	ip, err := netip.ParseAddr(a)
	return s.Options.ProbePrivate || s.AXFRPort != "" || err == nil && probe.Public(ip)
}

func (s *scan) zoneCheck(ctx context.Context, zone string, servers []string) {
	port := s.AXFRPort
	if port == "" {
		port = "53"
	}
	if got, from := s.Pool.Transfer(ctx, zone, servers, port, s.contactable); len(got) > 0 {
		s.warn("name server " + from + " allows zone transfers of " + zone + " to anyone")
		s.resolveFresh(ctx, srcTransfer, got)
	}
	s.resolveFresh(ctx, srcNSEC, s.Pool.WalkNSEC(ctx, zone, 5000))
	_, targets := s.Pool.SRV(ctx, zone)
	s.resolveFresh(ctx, srcSRV, targets)
}

// named returns the names below root that records mention, and the name servers.
func named(records []model.Record, root string) (found, servers []string) {
	for _, r := range records {
		text := r.Value
		if r.Type == "SOA" {
			text, _, _ = strings.Cut(text, " ") // the second name is a mail address
		}
		found = append(found, names.Extract(text, root)...)
		if r.Type == "NS" {
			servers = append(servers, r.Value)
		}
	}
	return found, servers
}

// ---- Stage 3: recursion ----

const (
	minZoneHosts = 5 // hosts below a zone that make asking sources about it worthwhile
	// recursiveWord is how many labels are tried below each sub-zone at a time.
	// The next ones follow only if these found something.
	recursiveWord = 100
)

// recurse searches the sub-zones that were not visited yet and reports whether
// there were any.
func (s *scan) recurse(ctx context.Context) (any bool) {
	for range s.Options.Depth {
		zones := s.zones(s.visited, s.Options.RecursiveZones)
		if len(zones) == 0 || ctx.Err() != nil {
			return any
		}
		any = true
		for _, z := range zones {
			s.visited[z.name] = true
			if ctx.Err() != nil {
				return any
			}
			if z.hosts >= minZoneHosts {
				s.Observer.Phase(s.root, "recursion into "+z.name, 0)
				s.stream(ctx, func(offer func(string)) { s.ask(ctx, z.name, true, offer) })
			}
			if s.Options.Brute && !s.wild.IsWildcard(ctx, z.name) {
				phase := "brute force of " + z.name
				for w := range slices.Chunk(s.Words, recursiveWord) {
					if s.guess(ctx, phase, srcBrute, join(w, z.name), len(w)) == 0 {
						break
					}
					phase = "" // announced already
				}
			}
		}
	}
	return any
}

type zoneCount struct {
	name  string
	hosts int
}

// zones returns the sub-zones with the most confirmed hosts below them.
func (s *scan) zones(skip map[string]bool, limit int) []zoneCount {
	count := map[string]int{}
	s.mu.Lock()
	for n, h := range s.hosts {
		if !h.Status.Exists() && h.Status != model.Unchecked {
			continue
		}
		for z := names.Parent(n); names.Under(z, s.root); z = names.Parent(z) {
			if !strings.HasPrefix(z, "_") && !strings.Contains(z, "._") {
				count[z]++
			}
		}
	}
	for z := range s.hints {
		if names.Under(z, s.root) && !strings.Contains(z, "_") {
			count[z] += 0
		}
	}
	s.mu.Unlock()
	var out []zoneCount
	for z, n := range count {
		if !skip[z] && !s.scope.Excluded("x."+z) {
			out = append(out, zoneCount{z, n})
		}
	}
	slices.SortFunc(out, func(a, b zoneCount) int {
		if a.hosts != b.hosts {
			return b.hosts - a.hosts
		}
		return strings.Compare(a.name, b.name)
	})
	return out[:min(limit, len(out))]
}

// ---- Stage 4: permutation ----

const (
	permuteBatch  = 400
	permuteRounds = 25
	barrenGuesses = 2000 // in a row, after which the rest will hardly find more
)

// permute guesses in small batches, the most promising names first. A batch that finds
// something is followed by a new list, because every find can suggest further
// names and shows which zones resemble each other.
func (s *scan) permute(ctx context.Context) {
	barren := 0
	for range permuteRounds {
		if s.guesses <= 0 || ctx.Err() != nil {
			return
		}
		var known []string
		s.mu.Lock()
		for n, h := range s.hosts {
			if h.Status == model.Live || h.Status == model.Dangling {
				known = append(known, n)
			}
		}
		s.mu.Unlock()
		// Making a new list takes time on a large target, so a round is longer there.
		size := max(permuteBatch, len(known)/2)
		list := permute.Generate(known, s.root, min(s.guesses, barrenGuesses+size), s.wasTried)
		if len(list) == 0 {
			return
		}
		s.Observer.Phase(s.root, "permutation", len(list))
		found := false
		for batch := range slices.Chunk(list, size) {
			n := s.guess(ctx, "", srcPermute, slices.Values(batch), len(batch))
			s.guesses -= len(batch)
			if n > 0 {
				barren, found = 0, true
				break
			}
			if barren += len(batch); barren >= barrenGuesses {
				return
			}
		}
		if !found {
			return
		}
	}
}

// extraGuesses runs the optional guessers on what is known by then.
func (s *scan) extraGuesses(ctx context.Context) {
	for _, g := range s.Guessers {
		rounds, left, barren := max(g.Rounds, 1), g.Limit, 0
		for i := 0; i < rounds && left > 0 && g.Generate != nil && ctx.Err() == nil; i++ {
			var known []string
			s.mu.Lock()
			for n, h := range s.hosts {
				if h.Status == model.Live || h.Status == model.Dangling {
					known = append(known, n)
				}
			}
			s.mu.Unlock()
			slices.Sort(known)
			ask := (left + rounds - i - 1) / (rounds - i)
			list, err := g.Generate(ctx, known, s.root, ask, s.wasTried)
			if err != nil && ctx.Err() == nil {
				s.warn(g.Name + ": " + err.Error())
			}
			list = list[:min(len(list), ask)]
			if len(list) == 0 {
				break
			}
			left -= len(list)
			if s.guess(ctx, "guesses from "+g.Name, g.Name, slices.Values(list), len(list)) > 0 {
				barren = 0
			} else if barren++; barren > g.Barren {
				break
			}
		}
	}
}

// retryFailed gives names without a usable answer another chance now that the
// resolvers are less busy.
func (s *scan) retryFailed(ctx context.Context) {
	s.mu.Lock()
	guesses := s.silent
	s.silent = map[string]string{}
	s.mu.Unlock()
	if len(guesses) > 0 && ctx.Err() == nil {
		s.Observer.Phase(s.root, "retrying unanswered guesses", len(guesses))
		forEach(ctx, slices.Sorted(maps.Keys(guesses)), s.Options.DNSWorkers, func(n string) {
			s.try(ctx, n, guesses[n])
			s.Observer.Tick(s.root, 1)
		})
		s.follow(ctx)
		s.settle()
	}
	var l []string
	s.mu.Lock()
	for n, h := range s.hosts {
		if h.Status == model.Failed || h.unsure {
			l = append(l, n)
		}
	}
	s.mu.Unlock()
	if len(l) == 0 || ctx.Err() != nil {
		return
	}
	s.Observer.Phase(s.root, "retrying unanswered names", len(l))
	s.stream(ctx, func(offer func(string)) {
		for _, n := range l {
			offer(n)
		}
	})
}

func (s *scan) existing() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var l []string
	for n, h := range s.hosts {
		if h.Status.Exists() {
			l = append(l, n)
		}
	}
	slices.Sort(l)
	return l
}

func (s *scan) allRecords(ctx context.Context) {
	l := s.existing()
	s.Observer.Phase(s.root, "record collection", len(l))
	forEach(ctx, l, min(s.Options.DNSWorkers, 50), func(n string) {
		if n != s.root {
			r := s.Pool.Records(ctx, n, resolve.ApexTypes)
			s.mu.Lock()
			s.hosts[n].Records = r
			s.mu.Unlock()
			found, _ := named(r, s.root)
			s.lead(found...)
		}
		s.Observer.Tick(s.root, 1)
	})
	s.follow(ctx)
	s.settle()
}

// ---- Stage 5: HTTP ----

// maxCertified limits how many names that look like a wildcard are checked for
// a certificate of their own.
const maxCertified = 200

// certified looks at the names that sources know but that answer like the
// zone's wildcard. A server that has a certificate for exactly this name was set up
// for it. No such certificate means nothing: *.example.com fits every name.
func (s *scan) certified(ctx context.Context) {
	if s.Options.WildcardMode != "smart" {
		return
	}
	addrs := s.lookalikes()
	all := slices.Sorted(maps.Keys(addrs))
	if len(all) == 0 || ctx.Err() != nil {
		return
	}
	if skipped := len(all) - maxCertified; skipped > 0 {
		all = all[:maxCertified]
		s.warn(plural(skipped, "name") + " that answer like a wildcard were not checked for a certificate of their own")
	}
	s.Observer.Phase(s.root, "certificates of possible wildcard names", len(all))
	var mu sync.Mutex
	own := map[string][]string{} // by zone
	forEach(ctx, all, s.Options.ProbeWorkers, func(n string) {
		if slices.Contains(s.Prober.CertNames(ctx, n, addrs[n]), n) {
			mu.Lock()
			own[names.Parent(n)] = append(own[names.Parent(n)], n)
			mu.Unlock()
		}
		s.Observer.Tick(s.root, 1)
	})
	forEach(ctx, slices.Sorted(maps.Keys(own)), s.Options.ProbeWorkers, func(zone string) {
		// Some servers make a certificate for whatever name they are asked for.
		fake := resolve.Invent(zone)
		if slices.Contains(s.Prober.CertNames(ctx, fake, addrs[own[zone][0]]), fake) || ctx.Err() != nil {
			return
		}
		for _, n := range own[zone] {
			s.mu.Lock()
			h := s.hosts[n]
			h.Status = model.Live
			h.sources.add(srcHTTP)
			s.mu.Unlock()
			s.announce(h)
		}
	})
}

// lookalikes returns the names with their addresses that sources know but that
// answer like the zone's wildcard. Long series of numbered names are left out.
func (s *scan) lookalikes() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]string{}
	for n, h := range s.hosts {
		if h.Status == model.Wildcard && len(h.A)+len(h.AAAA) > 0 && s.series[pattern(n)] <= maxSeries {
			out[n] = slices.Concat(h.A, h.AAAA)
		}
	}
	return out
}

// ownSites looks at the names that certified could not tell from the zone's
// wildcard. DNS leads all of them to the same servers, but a server that has a
// site for one of them, and another answer for invented names, knows that name.
func (s *scan) ownSites(ctx context.Context) {
	if s.Options.WildcardMode != "smart" || s.Options.Proxy != "" || ctx.Err() != nil {
		return
	}
	type place struct{ zone, ip string }
	addrs := s.lookalikes()
	all := slices.Sorted(maps.Keys(addrs))
	if len(all) == 0 {
		return
	}
	if skipped := len(all) - maxVHostNames; skipped > 0 {
		// What several sources know is the most likely to be real.
		s.mu.Lock()
		slices.SortStableFunc(all, func(a, b string) int { return len(s.hosts[b].sources) - len(s.hosts[a].sources) })
		s.mu.Unlock()
		all = all[:maxVHostNames]
		s.warn(plural(skipped, "name") + " that answer like a wildcard were not checked for a web site of their own")
	}
	at := map[place][]string{}
	for _, n := range all {
		p := place{names.Parent(n), addrs[n][0]}
		at[p] = append(at[p], n)
	}
	s.Observer.Phase(s.root, "web sites of possible wildcard names", len(at))
	forEach(ctx, slices.Collect(maps.Keys(at)), min(s.Options.ProbeWorkers, maxServers), func(p place) {
		for _, n := range s.Prober.Sites(ctx, p.ip, p.zone, at[p]) {
			s.mu.Lock()
			h := s.hosts[n]
			h.Status, h.site = model.Live, true
			h.sources.add(srcHTTP)
			s.mu.Unlock()
			s.announce(h)
		}
		s.Observer.Tick(s.root, 1)
	})
}

func (s *scan) probe(ctx context.Context) {
	s.certified(ctx)
	s.ownSites(ctx)
	done := map[string]bool{}
	// Certificates and headers name further hosts, which are probed as well. Two
	// extra rounds are enough in practice and guarantee an end.
	for range 3 {
		var todo []string
		s.mu.Lock()
		for n, h := range s.hosts {
			if h.Status == model.Live && !done[n] {
				done[n] = true
				todo = append(todo, n)
			}
		}
		s.mu.Unlock()
		if len(todo) == 0 || ctx.Err() != nil {
			break
		}
		slices.Sort(todo)
		s.Observer.Phase(s.root, "HTTP probing", len(todo))
		var mu sync.Mutex
		var found, inScripts []string
		forEach(ctx, todo, s.Options.ProbeWorkers, func(n string) {
			s.mu.Lock()
			h := s.hosts[n]
			addrs, cname := slices.Concat(h.A, h.AAAA), h.CNAME
			s.mu.Unlock()
			res := s.Prober.Host(ctx, n, addrs, cname)
			s.mu.Lock()
			h.HTTP = res
			s.mu.Unlock()
			mu.Lock()
			for _, r := range res {
				found = append(found, probe.Names(r)...)
				inScripts = append(inScripts, r.Page.ScriptHosts...)
			}
			mu.Unlock()
			s.Observer.Tick(s.root, 1)
		})
		s.resolveFresh(ctx, srcHTTP, found)
		s.resolveFresh(ctx, srcScript, inScripts)
	}
	if waits, lost := s.Prober.Starved(); lost > 0 {
		s.warn(plural(int(lost), "web request") + " could not be sent, because this computer ran out of free ports, so web servers may be missing: use a lower --probe-rate or fewer --ports")
	} else if waits > 0 {
		s.warn("web checks had to wait, because this computer ran out of free ports for a while; nothing was left out")
	}
	if s.Browser != nil && ctx.Err() == nil {
		s.screenshots(ctx)
	}
}

func (s *scan) screenshots(ctx context.Context) {
	var l []string
	s.mu.Lock()
	for n, h := range s.hosts {
		if len(h.HTTP) > 0 {
			l = append(l, n)
		}
	}
	s.mu.Unlock()
	slices.Sort(l)
	s.Observer.Phase(s.root, "screenshots", len(l))
	forEach(ctx, l, 3, func(n string) {
		s.mu.Lock()
		svc := &s.hosts[n].HTTP[0]
		s.mu.Unlock()
		if path, err := s.Browser.Capture(ctx, svc.URL, 40*time.Second); err != nil {
			if ctx.Err() == nil {
				s.warn("screenshot of " + svc.URL + ": " + err.Error())
			}
		} else {
			svc.Screenshot = path
		}
		s.Observer.Tick(s.root, 1)
	})
}

// ---- Stage 6: results ----

func (s *scan) finish(ctx context.Context, q0, t0 int64) *model.Result {
	o := s.Options
	r := &model.Result{
		Schema: model.SchemaVersion, Tool: "subzada " + s.Version, Domain: s.root, Started: s.started,
		Partial: ctx.Err() != nil, Modes: []string{"passive"},
	}
	for _, m := range []struct {
		on   bool
		name string
	}{{o.Resolve, "resolve"}, {o.ZoneChecks, "zone-checks"}, {o.Recursive, "recursive"}, {o.Brute, "brute"},
		{o.Permute, "permute"}, {o.Probe, "probe"}, {o.Network, "network"}, {o.Scripts, "scripts"}, {o.Cloud, "cloud"}, {o.VHosts, "vhosts"}, {o.Learn, "learn"}, {o.AIGuesses > 0, "ai"}, {o.Auto, "auto"}} {
		if m.on {
			r.Modes = append(r.Modes, m.name)
		}
	}
	first := map[string]time.Time{}
	earlier := map[string]*model.Host{}
	if s.baseline != nil {
		for _, h := range s.baseline.Known() {
			first[h.Name] = h.FirstSeen
			earlier[h.Name] = h
		}
	}
	all := make([]*model.Host, 0, len(s.hosts))
	st := &r.Stats
	for _, h := range s.hosts {
		slices.Sort(h.sources)
		h.Sources = h.sources
		h.FirstSeen = s.started
		if t, ok := first[h.Name]; ok {
			h.FirstSeen = t
		} else {
			h.New = s.baseline != nil && !s.baseline.Partial
		}
		if b := earlier[h.Name]; b != nil {
			h.FirstSources = origin(h.Sources, b)
		}
		h.Confidence, h.Basis = h.confidence()
		h.Hosting = insight.Hosting(&h.Host)
		score.Apply(&h.Host, s.root)
		switch h.Status {
		case model.Live:
			st.Live++
		case model.Dangling:
			st.Dangling++
		case model.Dead:
			st.Dead++
			if h.skipped {
				st.Skipped++
			}
		case model.Wildcard:
			st.Wildcard++
		case model.Failed:
			st.Failed++
		}
		if len(h.HTTP) > 0 {
			st.HTTPLive++
		}
		all = append(all, &h.Host)
	}
	slices.SortFunc(all, func(a, b *model.Host) int {
		if a.Score != b.Score {
			return b.Score - a.Score
		}
		return strings.Compare(a.Name, b.Name)
	})
	r.Hosts = all
	if s.baseline != nil {
		r.Baseline = &s.baseline.Started
		r.Changes = store.Compare(s.baseline, r)
		for _, h := range s.baseline.Known() {
			// Without this, a host that a source or resolver missed once would
			// be announced as new the next time.
			if now := s.hosts[h.Name]; s.scope.Contains(h.Name) && (now == nil || now.Status == model.Failed) {
				r.Unconfirmed = append(r.Unconfirmed, h)
			}
		}
	}
	r.Hosts = slices.DeleteFunc(slices.Clone(all), func(h *model.Host) bool { return !h.Reportable() })
	r.Sources = s.sourceReports()
	r.VHosts, r.Strategy = s.vhosts, s.strategy
	r.Storage, r.Related = s.storage, insight.Related(r)
	r.Insights = insight.Analyze(r)
	if !r.Partial { // an estimate needs every source to have had its turn
		r.Coverage = coverage(all, s.passiveSources())
	}
	st.Reported = len(r.Hosts)
	st.Candidates = len(s.hosts) + len(s.tried)
	st.Dead += int(s.deadGuesses.Load())
	st.Wildcard += int(s.wildcardHits.Load())
	if o.Resolve {
		q, t := s.Pool.Counters()
		st.DNSQueries, st.DNSTimeouts = q-q0, t-t0
		_, st.DNSSlowdowns = s.Pool.Rate()
		r.WildcardZones = s.wild.Zones()
	}
	if st.Failed > 0 {
		s.warn(plural(st.Failed, "name") + " got no usable DNS answer and may exist; they are not in the results")
	}
	if n := len(s.silent); n > 0 && !r.Partial {
		s.warn(plural(n, "guess", "guesses") + " could not be checked, even when repeated, so hosts may be missing")
	}
	if o.Resolve {
		for _, a := range s.Pool.Distrusted() {
			s.warn("resolver " + a + " was not used any more, because others kept contradicting it about which names exist")
		}
	}
	st.DurationMS = time.Since(s.started).Milliseconds()
	r.NextSteps = s.nextSteps()
	r.SourcesFailed = s.sourcesFailed
	r.Warnings = s.warnings
	if s.Store != nil {
		if _, err := s.Store.Save(r); err != nil {
			s.warn("could not save the scan history: " + err.Error())
			r.Warnings = s.warnings
		}
	}
	return r
}

// origin returns who found a host in the first place, if nobody but the history
// knows it now.
func origin(now []string, before *model.Host) []string {
	if slices.ContainsFunc(now, func(s string) bool { return s != srcHistory && s != srcInput }) {
		return nil
	}
	if len(before.FirstSources) > 0 {
		return before.FirstSources
	}
	return slices.DeleteFunc(slices.Clone(before.Sources), func(s string) bool { return s == srcHistory || s == srcInput })
}

// confidence follows fixed rules, so that anybody can check it.
func (h *host) confidence() (level, basis string) {
	outside := 0 // sources other than guesses and earlier scans
	for _, src := range h.sources {
		if src != srcHistory && src != srcInput && !score.Guessed(src) {
			outside++
		}
	}
	switch h.Status {
	case model.Unchecked:
		return model.Unverified, "named by " + plural(outside, "source") + ", but not checked with DNS"
	case model.Live, model.NoAddress, model.Dangling:
	default:
		return "", ""
	}
	switch {
	case h.site:
		return model.Likely, "answers like the zone's wildcard, but the web server has a site of its own for it"
	case h.WildcardMatch:
		return model.Likely, "answers like the zone's wildcard, but a certificate or several sources name it"
	case h.unsure:
		return model.Unverified, "DNS answers, but whether the zone has a wildcard could not be found out"
	case h.weak:
		return model.Likely, "the zone has a wildcard with changing addresses, and only two other resolvers confirmed this one"
	case h.disputed:
		return model.Likely, "resolvers disagreed, and most of them say that it exists"
	case h.Status == model.Dangling:
		return model.Confirmed, "the alias exists, and resolvers agree that its target does not"
	case outside == 0 && h.Name != "":
		return model.Confirmed, "two resolvers agree, and it is no wildcard answer"
	}
	return model.Confirmed, "DNS confirms what " + plural(outside, "source") + " said, and it is no wildcard answer"
}

// sourceReports adds attribution to the source reports, and rows for the
// built-in techniques.
func (s *scan) sourceReports() []model.SourceReport {
	for _, r := range s.reports {
		r.Names, r.Unique, r.Live = 0, 0, 0
	}
	for _, h := range s.hosts {
		for _, src := range h.sources {
			if src == srcInput {
				continue
			}
			r := s.reports[src]
			if r == nil {
				r = &model.SourceReport{Name: src, Status: "ok"}
				s.reports[src] = r
			}
			r.Names++
			if h.Status.Exists() {
				r.Live++
			}
			if src != srcHistory && !slices.ContainsFunc(h.Sources, func(o string) bool { return o != src && o != srcHistory && o != srcInput }) {
				r.Unique++
			}
		}
	}
	out := make([]model.SourceReport, 0, len(s.reports))
	for _, r := range s.reports {
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b model.SourceReport) int {
		if a.Names != b.Names {
			return b.Names - a.Names
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}
