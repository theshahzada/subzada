package cli

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/engine"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/notify"
	"github.com/theshahzada/subzada/internal/output"
	"github.com/theshahzada/subzada/internal/probe"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/store"
	"github.com/theshahzada/subzada/internal/wordlist"
)

// scanArgs are the flags that are not part of config.Options.
type scanArgs struct {
	domains, exclude               list
	listFile, excludeFile, cfg     string
	knownFile, known               string // known is the content of the file
	profile, format, outFile       string
	resolverFile                   string
	json, silent, verbose, noColor bool
	newOnly, allFormats            bool
	watch                          time.Duration
	passive, active, all           bool
	noHistory, noCheck, noFavicon  bool
	notify                         bool
	ai                             bool          // --ai
	aiProvider, aiModel            string        // override the configuration file
	usage                          func() string // what the model consumed
}

// intList is a comma-separated list of ports.
type intList struct{ to *[]int }

func (l intList) String() string { return "" }
func (l intList) Set(s string) error {
	*l.to = nil
	for x := range strings.SplitSeq(s, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil {
			return fmt.Errorf("%q is not a number", x)
		}
		*l.to = append(*l.to, n)
	}
	return nil
}

// resetList replaces the configured list on first use instead of extending it.
type resetList struct {
	to    *[]string
	reset *bool
}

func (l resetList) String() string { return "" }
func (l resetList) Set(s string) error {
	if !*l.reset {
		*l.to, *l.reset = nil, true
	}
	return (*list)(l.to).Set(s)
}

type headerFlag struct{ to *map[string]string }

func (h headerFlag) String() string { return "" }
func (h headerFlag) Set(s string) error {
	k, v, ok := strings.Cut(s, ":")
	if k = strings.TrimSpace(k); !ok || k == "" {
		return errors.New("want \"Name: value\"")
	}
	m := map[string]string{http.CanonicalHeaderKey(k): strings.TrimSpace(v)}
	for a, b := range *h.to {
		if _, set := m[http.CanonicalHeaderKey(a)]; !set {
			m[a] = b
		}
	}
	*h.to = m
	return nil
}

func scanFlags(s *scanArgs, o *config.Options) *flag.FlagSet {
	fs := newFlags("subzada")
	str := func(p *string, names ...string) {
		for _, n := range names {
			fs.StringVar(p, n, *p, "")
		}
	}
	boolean := func(p *bool, names ...string) {
		for _, n := range names {
			fs.BoolVar(p, n, *p, "")
		}
	}
	integer := func(p *int, n string) { fs.IntVar(p, n, *p, "") }
	lists := func(p *[]string, names ...string) {
		reset := false
		for _, n := range names {
			fs.Var(resetList{p, &reset}, n, "")
		}
	}
	fs.Var(&s.domains, "d", "")
	fs.Var(&s.domains, "domain", "")
	fs.Var(&s.exclude, "exclude", "")
	str(&s.listFile, "l", "list")
	str(&s.excludeFile, "exclude-file")
	str(&s.knownFile, "known")
	str(&s.cfg, "config")
	str(&s.profile, "profile")

	boolean(&s.passive, "passive")
	boolean(&s.active, "active")
	boolean(&s.all, "all")
	boolean(&o.Recursive, "recursive")
	boolean(&o.Brute, "brute")
	boolean(&o.Permute, "permute")
	boolean(&o.ZoneChecks, "zone-checks")
	boolean(&o.Probe, "probe")
	boolean(&o.Records, "records")
	boolean(&o.Network, "network")
	boolean(&o.VHosts, "vhosts")
	boolean(&o.Scripts, "scripts")
	boolean(&o.Cloud, "cloud")
	boolean(&o.Auto, "auto")
	str(&o.Screenshots, "screenshots")

	lists(&o.Sources, "s", "sources")
	lists(&o.ExcludeSources, "exclude-sources")
	boolean(&o.AllSources, "all-sources")
	fs.DurationVar(&o.SourceTimeout, "source-timeout", o.SourceTimeout, "")
	lists(&o.Resolvers, "r", "resolvers")
	str(&s.resolverFile, "resolver-file")
	boolean(&s.noCheck, "no-resolver-check")
	integer(&o.DNSRate, "dns-rate")
	integer(&o.DNSWorkers, "dns-workers")
	integer(&o.DNSRetries, "dns-retries")
	fs.DurationVar(&o.DNSTimeout, "dns-timeout", o.DNSTimeout, "")
	str(&o.WildcardMode, "wildcard")
	str(&o.Wordlist, "w", "wordlist")
	integer(&o.Depth, "depth")
	integer(&o.RecursiveZones, "recursive-zones")
	integer(&o.Permutations, "permutations")
	boolean(&o.Learn, "learn")
	integer(&o.LearnGuesses, "learn-guesses")
	boolean(&s.ai, "ai")
	integer(&o.AIGuesses, "ai-guesses")
	str(&s.aiProvider, "ai-provider")
	str(&s.aiModel, "ai-model")
	fs.Var(intList{&o.Ports}, "ports", "")
	integer(&o.ProbeRate, "probe-rate")
	integer(&o.ProbeWorkers, "probe-workers")
	fs.DurationVar(&o.ProbeTimeout, "probe-timeout", o.ProbeTimeout, "")
	boolean(&o.ProbePrivate, "probe-private")
	boolean(&s.noFavicon, "no-favicon")
	fs.Var(headerFlag{&o.Headers}, "H", "")
	fs.Var(headerFlag{&o.Headers}, "header", "")
	str(&o.UserAgent, "user-agent")
	str(&o.Proxy, "proxy")
	integer(&o.Domains, "parallel-domains")
	fs.DurationVar(&o.MaxTime, "max-time", o.MaxTime, "")
	boolean(&s.noHistory, "no-history")

	str(&s.outFile, "o", "output")
	str(&s.format, "f", "format")
	boolean(&s.json, "json")
	boolean(&s.allFormats, "all-formats")
	boolean(&s.newOnly, "new-only")
	fs.DurationVar(&s.watch, "watch", 0, "")
	boolean(&s.notify, "notify")
	boolean(&s.silent, "silent")
	boolean(&s.verbose, "v", "verbose")
	boolean(&s.noColor, "no-color")
	return fs
}

func (a *App) scan(ctx context.Context, args []string) error {
	home, err := config.Home()
	if err != nil {
		return err
	}
	// The first pass only finds the configuration file and the profile. The
	// second applies the flags on top of them.
	var first scanArgs
	tmp := config.Default()
	if err := parseTargets(scanFlags(&first, &tmp), args, &first.domains); err != nil {
		return err
	}
	path, explicit := configPath(first.cfg, home)
	file, err := config.Load(path, explicit)
	if err != nil {
		return err
	}
	opts, err := file.Options(first.profile)
	if err != nil {
		return usageError{err}
	}
	if a.plainModes {
		opts.OnlyStages()
	}
	var in scanArgs
	fs := scanFlags(&in, &opts)
	if err := parseTargets(fs, args, &in.domains); err != nil {
		return err
	}
	if err := in.apply(&opts, fs); err != nil {
		return err
	}
	if err := opts.Validate(); err != nil {
		return usageError{err}
	}

	domains, err := a.targets(&in)
	if err != nil {
		return err
	}
	if in.knownFile != "" {
		var b []byte
		var err error
		if in.knownFile == "-" {
			b, err = io.ReadAll(a.Stdin)
		} else {
			b, err = os.ReadFile(in.knownFile)
		}
		if err != nil {
			return err
		}
		in.known = string(b)
	}
	if in.excludeFile != "" {
		l, err := readLines(in.excludeFile)
		if err != nil {
			return err
		}
		in.exclude = append(in.exclude, l...)
	}
	in.exclude = append(in.exclude, file.Exclude...)
	if _, err := names.NewScope(domains[0], in.exclude); err != nil {
		return usageError{err}
	}
	format, err := in.outputFormat()
	if err != nil {
		return err
	}

	var hooks []string
	if in.notify {
		if hooks = file.WebhookURLs(os.Getenv); len(hooks) == 0 {
			return usagef("--notify needs a webhook: set webhooks in %s, or SUBZADA_WEBHOOK", path)
		}
		for _, h := range hooks {
			if err := notify.Check(h); err != nil {
				return usageError{err}
			}
		}
	}

	u := a.newUI(&in, format, len(domains))
	u.targets = domains
	if !in.silent {
		if u.live {
			fmt.Fprintln(a.Stderr, u.st.cyan(strings.TrimPrefix(banner, "\n"))+"  "+tagline+"\n")
		}
		fmt.Fprintf(a.Stderr, "%s  %s\n\n", u.st.bold("Subzada "+a.Version), u.st.dim("scan only what you own or are authorized to test"))
		if in.profile != "" {
			fmt.Fprint(a.Stderr, describeProfile(file, in.profile, opts))
		}
	}
	u.start()
	defer u.end()

	keys := file.APIKeys(os.Environ())
	if len(file.Keys) > 0 && config.Exposed(path) {
		u.Warn(domains[0], path+" holds API keys and is readable by other users: run chmod 600 on it")
	}
	e, cleanup, err := a.build(ctx, home, &in, &opts, file, keys, u)
	if err != nil {
		return err
	}
	defer cleanup()

	for round := 1; ; round++ {
		results, err := a.scanAll(ctx, e, domains, &opts)
		if err != nil {
			return err
		}
		if err := e.Health.Save(); err != nil {
			u.Warn(domains[0], "could not save the source statistics: "+err.Error())
		}
		if err := a.report(u, &in, format, results, round); err != nil {
			return err
		}
		for _, r := range results {
			if len(r.Changes) == 0 || r.Partial {
				continue
			}
			for _, h := range hooks {
				if err := notify.Send(ctx, e.client, h, r); err != nil {
					u.Warn(r.Domain, "the changes were not sent: "+err.Error())
				}
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if in.watch == 0 {
			if slices.ContainsFunc(results, func(r *model.Result) bool { return r.SourcesFailed }) {
				return errNoSources
			}
			return nil
		}
		u.info(fmt.Sprintf("next scan at %s", time.Now().Add(in.watch).Format("15:04:05")))
		select {
		case <-ctx.Done():
			return nil // stopping a watch is the normal way to end it
		case <-time.After(in.watch):
		}
	}
}

// errNoSources ends a scan in which every source failed for at least one
// domain. Its results are written; the exit code tells scripts that most
// hosts are probably missing.
var errNoSources = errors.New("every source failed")

// apply turns the mode flags into options.
func (s *scanArgs) apply(o *config.Options, fs *flag.FlagSet) error {
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if s.passive && (s.active || s.all || set["auto"]) {
		return usagef("--passive cannot be combined with --active, --all or --auto")
	}
	if s.passive {
		o.Resolve = false
	}
	if s.active || s.all {
		o.Brute, o.Permute, o.ZoneChecks = true, true, true
	}
	stages := map[string]*bool{"brute": &o.Brute, "permute": &o.Permute, "zone-checks": &o.ZoneChecks,
		"recursive": &o.Recursive, "probe": &o.Probe, "all-sources": &o.AllSources, "network": &o.Network, "vhosts": &o.VHosts, "learn": &o.Learn,
		"scripts": &o.Scripts, "cloud": &o.Cloud}
	o.Off = map[string]bool{}
	for name := range stages {
		if set[name] && !fs.Lookup(name).Value.(flag.Getter).Get().(bool) {
			o.Off[name] = true
		}
	}
	if s.all {
		o.Recursive, o.Probe, o.AllSources, o.Network, o.VHosts, o.Learn = true, true, true, true, true, true
		o.Scripts, o.Cloud = true, true
		// --all --brute=false should mean what it says.
		for name, p := range stages {
			if o.Off[name] {
				*p = false
			}
		}
	}
	if set["screenshots"] || set["ports"] || set["vhosts"] && o.VHosts ||
		set["scripts"] && o.Scripts || set["cloud"] && o.Cloud {
		o.Probe = true
	}
	if set["w"] || set["wordlist"] {
		o.Brute = true
	}
	if s.ai && o.AIGuesses == 0 {
		o.AIGuesses = 200
	}
	if (o.Learn || o.AIGuesses > 0) && !o.Brute && !o.Permute && !o.Auto && !set["permute"] && o.Resolve {
		o.Permute = true // learned guesses belong to the guessing stages
	}
	if set["no-history"] { // --no-history=false overrides the configuration
		o.History = !s.noHistory
	}
	if s.noCheck {
		o.CheckResolver = false
	}
	if s.noFavicon {
		o.Favicon = false
	}
	if s.resolverFile != "" {
		l, err := readLines(s.resolverFile)
		if err != nil {
			return err
		}
		o.Resolvers = l
	}
	if (s.newOnly || s.watch > 0 || s.notify) && !o.History {
		return usagef("--new-only, --watch and --notify need the scan history")
	}
	if s.watch > 0 && s.watch < time.Minute {
		return usagef("--watch must be at least 1m")
	}
	return nil
}

// describeProfile says what a profile sets and what the scan will therefore
// send or guess. Options given on the command line are already in o.
func describeProfile(file *config.File, profile string, o config.Options) string {
	settings, err := file.ProfileSettings(profile)
	if err != nil || len(settings) == 0 {
		settings = []string{"nothing"}
	}
	what := o.Contacts()
	sentence := what[0]
	if len(what) > 1 {
		sentence = strings.Join(what[:len(what)-1], ", ") + " and " + what[len(what)-1]
	}
	return fmt.Sprintf("Profile %s sets %s.\nThis scan %s. Options on the command line win over the profile.\n\n",
		profile, strings.Join(settings, ", "), sentence)
}

func (s *scanArgs) outputFormat() (string, error) {
	f := s.format
	if s.json {
		if f != "" && f != "json" {
			return "", usagef("--json and --format %s contradict each other", f)
		}
		f = "json"
	}
	if f == "" && s.outFile != "" && !s.allFormats {
		if f = output.Extension(filepath.Ext(s.outFile)); f == "" {
			f = "txt"
		}
	}
	if f != "" && !slices.Contains(output.Formats, f) {
		return "", usagef("unknown format %q: use one of %s", f, strings.Join(output.Formats, ", "))
	}
	if s.allFormats && s.outFile == "" {
		return "", usagef("--all-formats needs a base name (-o results)")
	}
	return f, nil
}

// targets collects the root domains from -d, -l and standard input.
func (a *App) targets(in *scanArgs) ([]string, error) {
	raw := slices.Clone(in.domains)
	if in.listFile != "" {
		l, err := readLines(in.listFile)
		if err != nil {
			return nil, err
		}
		raw = append(raw, l...)
	} else if len(raw) == 0 {
		if a.Stdin != nil && !stdinTerminal(a.Stdin) {
			l, err := lines(a.Stdin)
			if err != nil {
				return nil, err
			}
			raw = append(raw, l...)
		}
	}
	if len(raw) == 0 {
		return nil, usagef("no target: use -d example.com or -l domains.txt")
	}
	var out []string
	for _, r := range raw {
		d, err := names.ParseRoot(r)
		if err != nil {
			return nil, usageError{err}
		}
		if !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	// A target below another target is already covered by it.
	return slices.DeleteFunc(slices.Clone(out), func(d string) bool {
		return slices.ContainsFunc(out, func(p string) bool { return names.Under(d, p) })
	}), nil
}

func readLines(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return lines(f)
}

func lines(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		l, _, _ := strings.Cut(strings.TrimPrefix(sc.Text(), "\ufeff"), "#")
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out, sc.Err()
}

func (a *App) newUI(in *scanArgs, format string, domains int) *ui {
	errWidth, errTTY := terminal(a.Stderr)
	_, outTTY := terminal(a.Stdout)
	u := &ui{
		err: a.Stderr, out: a.Stdout, quiet: in.silent, verbose: in.verbose, domains: domains,
		live: errTTY && !in.silent, width: max(errWidth, 40),
		st: style{errTTY && colorAllowed() && !in.noColor},
	}
	// Plain names go out as soon as they are confirmed, so the next program in
	// a pipe can start at once. Everything else is written at the end.
	if (format == "" && !outTTY || format == "txt") && in.outFile == "" && !in.newOnly && in.watch == 0 {
		var mu sync.Mutex
		seen := map[string]bool{}
		u.stream = func(_ string, h model.Host) string {
			mu.Lock()
			defer mu.Unlock()
			if seen[h.Name] {
				return ""
			}
			seen[h.Name] = true
			return h.Name
		}
	}
	return u
}

// runtime is an engine together with what must be saved after a scan.
type runtime struct {
	*engine.Engine
	Health *source.Health
	client *http.Client
}

// build creates the components that the options ask for.
func (a *App) build(ctx context.Context, home string, in *scanArgs, o *config.Options, file *config.File, keys map[string][]string, u *ui) (*runtime, func(), error) {
	var closers []func()
	cleanup := func() {
		for _, f := range slices.Backward(closers) {
			f()
		}
	}
	fail := func(err error) (*runtime, func(), error) {
		cleanup()
		return nil, nil, err
	}
	srcs, err := a.loadSources(home)
	if err != nil {
		return fail(err)
	}
	known, ct := map[string]bool{}, map[string]bool{}
	for _, s := range srcs {
		known[s.Info().Name] = true
		ct[s.Info().Name] = s.Info().Category == source.CT
	}
	for n := range keys {
		if !known[n] {
			u.line(u.st.yellow("[!] ") + "there is a key for " + n + ", which is not a known source")
		}
	}
	var proxy *url.URL
	if o.Proxy != "" {
		if proxy, err = url.Parse(o.Proxy); err != nil || proxy.Host == "" {
			return fail(usagef("invalid proxy: want a form such as http://127.0.0.1:8080"))
		}
	}
	agent := o.UserAgent
	if agent == "" {
		agent = a.agent()
	}
	client := source.NewHTTPClient(proxy)
	health := source.LoadHealth(filepath.Join(home, "health.json"))
	patience := 30 * time.Second
	if o.AllSources || len(o.Sources) > 0 || o.SourceTimeout > 0 {
		patience = 0 // the user asked for these sources or set a limit
	}
	runner, err := source.NewRunner(source.RunnerConfig{
		Patience: patience,
		Sources:  srcs, Keys: keys, Only: o.Sources, Exclude: o.ExcludeSources, All: o.AllSources,
		Rates: file.Rates, Timeout: o.SourceTimeout, Retries: o.SourceRetries, Agent: agent,
		Client: client, Health: health,
	})
	if err != nil {
		return fail(usageError{err})
	}
	e := &engine.Engine{
		Known:   in.known,
		Version: a.Version, Options: *o, Runner: runner, Exclude: in.exclude, CT: ct, Observer: u, AXFRPort: a.AXFRPort,
		IPNames: source.InternetDB(client, cmp.Or(a.Endpoints["internetdb"], "https://internetdb.shodan.io"), agent),
	}
	if o.History {
		e.Store = store.Open(filepath.Join(home, "history"), o.HistoryKeep)
	}
	if err := a.guessers(e, in, o, file, client); err != nil {
		return fail(err)
	}
	if o.Brute || o.Auto || o.VHosts {
		if e.Words = wordlist.Builtin(); o.Wordlist != "" {
			if e.Words, err = wordlist.Load(o.Wordlist); err != nil {
				return fail(err)
			}
		}
	}
	if o.Resolve {
		c := resolve.Config{Servers: o.Resolvers, QPS: o.DNSRate, Start: startRate, Timeout: o.DNSTimeout, Retries: o.DNSRetries}
		if len(o.Resolvers) == 0 {
			c.Each = perPublic
		}
		if e.Pool, err = resolve.NewPool(c); err != nil {
			return fail(usageError{err})
		}
		closers = append(closers, e.Pool.Close)
		e.Networks = resolve.NewNetworks(e.Pool)
		if o.CheckResolver {
			dropped, err := e.Pool.Verify(ctx)
			if ctx.Err() != nil {
				return fail(ctx.Err())
			}
			for s, why := range dropped {
				u.line(u.st.yellow("[!] ") + "resolver " + s + " is not used: " + why)
			}
			if err != nil {
				return fail(fmt.Errorf("%w: check the network, choose others with --resolvers, or use --passive", err))
			}
		}
	}
	scopes := map[string]*names.Scope{}
	var mu sync.Mutex
	inScope := func(h string) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, d := range u.targets {
			s := scopes[d]
			if s == nil {
				s, _ = names.NewScope(d, in.exclude)
				scopes[d] = s
			}
			if s.Contains(h) {
				return true
			}
		}
		return false
	}
	if o.Probe || o.Auto {
		e.Prober = probe.New(probe.Config{
			Ports: o.Ports, Timeout: o.ProbeTimeout, Retries: 1, RPS: o.ProbeRate, Redirects: o.Redirects,
			Agent: agent, Headers: o.Headers, Favicon: o.Favicon, Scripts: o.Scripts || o.Auto && !o.Off["scripts"], Private: o.ProbePrivate, Proxy: proxy, InScope: inScope,
			Resolve: func(ctx context.Context, h string) []string { return e.Pool.Lookup(ctx, h, false).Addrs() },
		})
		closers = append(closers, e.Prober.Close)
	}
	if o.Screenshots != "" {
		if e.Browser, err = probe.FindBrowser(o.Browser, o.Screenshots, agent, o.ProbePrivate, proxy, inScope); err != nil {
			return fail(err)
		}
	}
	return &runtime{e, health, client}, cleanup, nil
}

// scanAll scans every domain, a few at a time, and keeps the input order.
func (a *App) scanAll(ctx context.Context, e *runtime, domains []string, o *config.Options) ([]*model.Result, error) {
	results := make([]*model.Result, len(domains))
	errs := make([]error, len(domains))
	sem := make(chan struct{}, o.Domains)
	var wg sync.WaitGroup
	for i, d := range domains {
		sem <- struct{}{}
		if ctx.Err() != nil {
			<-sem
			break
		}
		wg.Go(func() {
			defer func() { <-sem }()
			c := ctx
			if o.MaxTime > 0 {
				var cancel context.CancelFunc
				c, cancel = context.WithTimeout(ctx, o.MaxTime)
				defer cancel()
			}
			results[i], errs[i] = e.Scan(c, d)
		})
	}
	wg.Wait()
	results = slices.DeleteFunc(results, func(r *model.Result) bool { return r == nil })
	return results, errors.Join(errs...)
}

// report writes files, prints results and summaries. While watching, only the
// first round prints everything; later ones print what is new.
func (a *App) report(u *ui, in *scanArgs, format string, results []*model.Result, round int) error {
	u.mu.Lock()
	u.erase()
	u.mu.Unlock()
	shown := results
	if in.newOnly || round > 1 {
		shown = make([]*model.Result, len(results))
		for i, r := range results {
			c := *r
			c.Hosts = slices.DeleteFunc(slices.Clone(r.Hosts), func(h *model.Host) bool { return !h.New })
			shown[i] = &c
			if r.Baseline == nil && in.newOnly {
				u.Warn(r.Domain, "this is the first complete scan of "+r.Domain+", so nothing counts as new yet")
			}
		}
	}
	width, tty := terminal(a.Stdout)
	switch {
	case u.stream != nil: // already printed
	case in.outFile != "" && !tty: // the file is the result
	case format == "" || in.outFile != "" && tty:
		if tty {
			tbl := &ui{st: style{colorAllowed() && !in.noColor}}
			for _, r := range shown {
				tbl.table(a.Stdout, r, max(width, 60))
			}
		} else if err := output.Write(a.Stdout, "txt", shown, "."); err != nil {
			return err
		}
	default:
		if err := output.Write(a.Stdout, format, shown, "."); err != nil {
			return err
		}
	}
	if in.outFile != "" {
		if !in.newOnly {
			shown = results // a file always holds the latest complete result
		}
		files := map[string]string{in.outFile: format}
		if in.allFormats {
			files = map[string]string{}
			for _, f := range output.Formats {
				if f != "urls" {
					files[in.outFile+"."+f] = f
				}
			}
		}
		for path, f := range files {
			if err := writeFile(path, f, shown); err != nil {
				return err
			}
		}
		for _, path := range slices.Sorted(maps.Keys(files)) {
			u.info("wrote " + path)
		}
	}
	for _, r := range results {
		u.summary(r)
	}
	if in.usage != nil {
		if s := in.usage(); s != "" {
			u.info(s)
		}
	}
	return nil
}

// writeFile replaces path only after everything was written.
func writeFile(path, format string, results []*model.Result) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".subzada-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	w := bufio.NewWriter(tmp)
	err = errors.Join(output.Write(w, format, results, filepath.Dir(path)), w.Flush(), tmp.Chmod(0o644), tmp.Close())
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// The public resolvers in the default list serve everybody, so the query rate
// starts low, rises only while they answer, and never exceeds perPublic for each.
// --dns-rate lowers or raises the limit.
const (
	startRate = 300
	perPublic = 200
)
