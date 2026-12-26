package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
)

// doctorReport is what "subzada doctor" found. Keys are never part of it,
// only how many are set for each source.
type doctorReport struct {
	Home       string           `json:"home"`
	Writable   bool             `json:"home_writable"`
	ConfigFile string           `json:"config_file,omitempty"`
	Resolvers  []doctorResolver `json:"resolvers"`
	Domain     string           `json:"test_domain"`
	Sources    []doctorSource   `json:"sources"`
	Keys       map[string]int   `json:"keys"` // how many keys are set for each source; never the keys themselves
	Problems   []string         `json:"problems"`
	Advice     []string         `json:"advice,omitempty"`
	Summary    map[string]int   `json:"summary"`
}

type doctorResolver struct {
	Server  string  `json:"server"`
	Works   bool    `json:"works"`
	Problem string  `json:"problem,omitempty"`
	Millis  float64 `json:"typical_ms,omitempty"`
	Lost    int     `json:"lost"`
	Asked   int     `json:"asked"`
}

type doctorSource struct {
	Name    string `json:"name"`
	Key     string `json:"key"`              // required, optional or none
	KeysSet int    `json:"keys_set"`         // how many keys are configured
	State   string `json:"state"`            // ok, failed, partial, needs key, paused, not tested
	Names   int    `json:"names,omitempty"`  // names found for the test domain
	Reason  string `json:"reason,omitempty"` // why it failed
	Millis  int64  `json:"duration_ms"`
}

// doctor checks in one go what a scan depends on: the settings directory,
// the resolvers, every source and every key. It sends the test domain
// (example.com unless -d says otherwise) to the sources, and nothing else.
func (a *App) doctor(ctx context.Context, args []string) error {
	fs := newFlags("doctor")
	cfgFlag := fs.String("config", "", "")
	domain := fs.String("d", "example.com", "")
	fs.StringVar(domain, "domain", *domain, "")
	var resolvers, only list
	fs.Var(&resolvers, "r", "")
	fs.Var(&resolvers, "resolvers", "")
	fs.Var(&only, "s", "")
	fs.Var(&only, "sources", "")
	asJSON := fs.Bool("json", false, "")
	noSources := fs.Bool("no-sources", false, "")
	timeout := fs.Duration("timeout", time.Minute, "")
	if err := parse(fs, args); err != nil {
		return err
	}
	root, err := names.ParseRoot(*domain)
	if err != nil {
		return usageError{err}
	}
	home, err := config.Home()
	if err != nil {
		return err
	}
	path, explicit := configPath(*cfgFlag, home)
	file, err := config.Load(path, explicit)
	if err != nil {
		return err
	}
	o, err := file.Options("")
	if err != nil {
		return err
	}
	if len(resolvers) > 0 {
		o.Resolvers = resolvers
	}
	srcs, err := a.loadSources(home)
	if err != nil {
		return err
	}
	known := make([]string, len(srcs))
	for i, s := range srcs {
		known[i] = s.Info().Name
	}
	for _, n := range only {
		if !slices.Contains(known, n) {
			hint := ""
			if x := nearest(n, known); x != "" {
				hint = fmt.Sprintf(", did you mean %s?", x)
			}
			return usageError{fmt.Errorf("unknown source %q%s", n, hint)}
		}
	}
	rep := &doctorReport{Home: home, Writable: writable(home), Domain: root, Summary: map[string]int{}}
	if _, err := os.Stat(path); err == nil {
		rep.ConfigFile = path
	}
	if !rep.Writable {
		rep.Problems = append(rep.Problems, "cannot write to "+home+": history, health and settings will not be kept (set SUBZADA_HOME)")
	}

	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	a.doctorResolvers(ctx, rep, o)
	if !*noSources {
		keys := file.APIKeys(os.Environ())
		health := source.LoadHealth(filepath.Join(home, "health.json"))
		a.doctorSources(ctx, rep, srcs, only, keys, file.Rates, health)
	}
	doctorKeys(rep, srcs, file.APIKeys(os.Environ()))
	if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ctx.Err()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		// Some free sources are slow on any day, so that alone is no problem.
		text := fmt.Sprintf("the checks did not finish within %s (raise it with --timeout)", *timeout)
		if rep.Summary["resolvers_working"] > 0 && rep.Summary["sources_ok"]+rep.Summary["sources_partial"] > 0 {
			rep.Advice = append(rep.Advice, text)
		} else {
			rep.Problems = append(rep.Problems, text)
		}
	}

	if *asJSON {
		enc := json.NewEncoder(a.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			return err
		}
	} else {
		a.printDoctor(rep)
	}
	if len(rep.Problems) > 0 {
		return fmt.Errorf("%s found", count(len(rep.Problems), "problem"))
	}
	return nil
}

// doctorKeys counts the keys of each source and finds keys for sources that
// do not exist, which are usually misspelt and so never used.
func doctorKeys(rep *doctorReport, srcs []source.Source, keys map[string][]string) {
	known := map[string]bool{}
	for _, s := range srcs {
		known[s.Info().Name] = true
	}
	rep.Keys = map[string]int{}
	var stray []string
	for name, l := range keys {
		rep.Keys[name] = len(l)
		if !known[name] {
			stray = append(stray, name)
		}
	}
	slices.Sort(stray)
	for _, name := range stray {
		hint := ""
		if n := nearest(name, slices.Sorted(maps.Keys(known))); n != "" {
			hint = fmt.Sprintf(", did you mean %s?", n)
		}
		rep.Problems = append(rep.Problems, fmt.Sprintf("a key is set for %q, which is no source, so it is never used%s", name, hint))
	}
}

func writable(dir string) bool {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false
	}
	f, err := os.CreateTemp(dir, ".doctor-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	return os.Remove(name) == nil
}

func (a *App) doctorResolvers(ctx context.Context, rep *doctorReport, o config.Options) {
	pool, err := resolve.NewPool(resolve.Config{Servers: o.Resolvers, Timeout: o.DNSTimeout, Retries: o.DNSRetries})
	if err != nil {
		rep.Problems = append(rep.Problems, "resolvers: "+err.Error())
		return
	}
	defer pool.Close()
	works := 0
	for _, c := range pool.Diagnose(ctx) {
		r := doctorResolver{Server: c.Server, Works: c.Problem == "", Problem: c.Problem, Lost: c.Lost, Asked: c.Asked}
		if c.Typical > 0 {
			r.Millis = float64(c.Typical.Microseconds()) / 1000
		}
		if r.Works {
			works++
		}
		rep.Resolvers = append(rep.Resolvers, r)
	}
	rep.Summary["resolvers"] = len(rep.Resolvers)
	rep.Summary["resolvers_working"] = works
	switch {
	case works == 0:
		rep.Problems = append(rep.Problems, "no resolver works: a scan cannot check any name (try -r with other resolvers, or check the network)")
	case works < len(rep.Resolvers):
		rep.Advice = append(rep.Advice, fmt.Sprintf("%d of %d resolvers fail the check; scans leave them out by themselves", len(rep.Resolvers)-works, len(rep.Resolvers)))
	}
	if works > 0 && works < 3 {
		rep.Advice = append(rep.Advice, "fewer than 3 resolvers work: a second opinion on each guess is weaker, and brute force is slower")
	}
}

func (a *App) doctorSources(ctx context.Context, rep *doctorReport, srcs []source.Source, only []string, keys map[string][]string, rates map[string]string, health *source.Health) {
	if len(only) > 0 {
		srcs = slices.DeleteFunc(slices.Clone(srcs), func(s source.Source) bool { return !slices.Contains(only, s.Info().Name) })
	}
	var run []string
	byName := map[string]int{} // index in rep.Sources
	for _, s := range source.Sorted(srcs) {
		in := s.Info()
		d := doctorSource{Name: in.Name, Key: string(in.Key), KeysSet: len(keys[in.Name]), State: "not tested"}
		if d.Key == "" {
			d.Key = "none"
		}
		_, paused := health.PausedUntil(in.Name)
		switch {
		case in.Key == source.RequiredKey && d.KeysSet == 0:
			d.State = "needs key"
		case paused && d.KeysSet == 0:
			d.State = "paused" // a new key is worth a try, so a source with a key is tested anyway
		default:
			run = append(run, in.Name)
		}
		rep.Sources = append(rep.Sources, d)
		byName[in.Name] = len(rep.Sources) - 1
	}
	if len(run) > 0 {
		reports, err := a.askSources(ctx, rep.Domain, run, srcs, keys, rates) // the same test as "subzada sources test"
		if err != nil {
			rep.Problems = append(rep.Problems, "sources: "+err.Error())
			return
		}
		for _, p := range reports {
			i, ok := byName[p.Name]
			if !ok {
				continue
			}
			d := &rep.Sources[i]
			d.State, d.Names, d.Millis = p.Status, p.Names, p.Millis
			if p.Status != "ok" {
				d.Reason = clean(p.Reason)
			}
		}
	}
	worked := 0
	for i := range rep.Sources {
		d := &rep.Sources[i]
		rep.Summary["sources_"+strings.ReplaceAll(d.State, " ", "_")]++
		switch d.State {
		case "ok":
			worked++
		case "failed", "partial":
			if d.State == "partial" && d.Names > 0 {
				worked++
			}
			if d.KeysSet > 0 && keyRefused(d.Reason) {
				rep.Problems = append(rep.Problems, fmt.Sprintf("%s refused its key: %s (check it with \"subzada setup\")", d.Name, d.Reason))
			} else if d.State == "failed" {
				rep.Advice = append(rep.Advice, fmt.Sprintf("%s failed: %s", d.Name, d.Reason))
			}
		}
	}
	rep.Summary["sources"] = len(rep.Sources)
	if len(run) > 0 && worked == 0 && ctx.Err() == nil {
		rep.Problems = append(rep.Problems, "no source answered: passive results will be empty (check the network or a proxy)")
	}
	if n := rep.Summary["sources_needs_key"]; n > 0 {
		rep.Advice = append(rep.Advice, fmt.Sprintf("%s without a key cannot be used; many keys are free, see \"subzada sources\" and add them with \"subzada setup\"", count(n, "source")))
	}
}

// keyRefused reports whether a failure reads as a rejected credential.
func keyRefused(reason string) bool {
	r := strings.ToLower(reason)
	return strings.Contains(r, "http 401") || strings.Contains(r, "http 403") || strings.Contains(r, "access denied") ||
		strings.Contains(r, "invalid key") || strings.Contains(r, "unauthorized")
}

func (a *App) printDoctor(rep *doctorReport) {
	_, tty := terminal(a.Stdout)
	st := style{tty && colorAllowed()}
	w := a.Stdout
	settings := rep.Home
	if !rep.Writable {
		settings += " " + st.red("(not writable)")
	}
	cfg := "none, defaults in use"
	if rep.ConfigFile != "" {
		cfg = rep.ConfigFile
	}
	fmt.Fprintf(w, "%s  %s\n%s  %s\n\n", st.bold("Settings "), settings, st.bold("Config   "), cfg)

	fmt.Fprintf(w, "%s  %d of %d work\n", st.bold("Resolvers"), rep.Summary["resolvers_working"], rep.Summary["resolvers"])
	for _, r := range rep.Resolvers {
		mark, detail := st.green(pad("ok", 7)), ""
		switch {
		case r.Millis >= 1:
			detail = fmt.Sprintf("%.0f ms", r.Millis)
		case r.Millis > 0:
			detail = "under 1 ms"
		}
		if r.Lost > 0 {
			detail += fmt.Sprintf(", %d of %d queries lost", r.Lost, r.Asked)
		}
		if !r.Works {
			mark, detail = st.red(pad("fails", 7)), r.Problem
		}
		fmt.Fprintf(w, "  %s %-22s %s\n", mark, r.Server, strings.TrimPrefix(detail, ", "))
	}

	if len(rep.Sources) > 0 {
		fmt.Fprintf(w, "\n%s  %d answered for %s, %d only in part, %d failed, %d need a key\n", st.bold("Sources  "),
			rep.Summary["sources_ok"], rep.Domain, rep.Summary["sources_partial"], rep.Summary["sources_failed"], rep.Summary["sources_needs_key"])
		for _, d := range rep.Sources {
			// Show what needs attention and every source that has a key, so that
			// each key's result is visible.
			if d.State == "ok" && d.KeysSet == 0 || d.State == "needs key" || d.State == "not tested" {
				continue
			}
			mark := st.green(pad(d.State, 8))
			if d.State != "ok" {
				mark = st.red(pad(d.State, 8))
			}
			key := ""
			if d.KeysSet > 0 {
				key = fmt.Sprintf("key set (%d)", d.KeysSet)
			}
			detail := fmt.Sprintf("%d names %.1fs", d.Names, float64(d.Millis)/1000)
			if d.Reason != "" {
				detail = d.Reason
			}
			fmt.Fprintf(w, "  %s %-16s %-12s %s\n", mark, d.Name, key, detail)
		}
	}

	keys := "none set"
	if len(rep.Keys) > 0 {
		var l []string
		for _, n := range slices.Sorted(maps.Keys(rep.Keys)) {
			l = append(l, fmt.Sprintf("%s (%d)", n, rep.Keys[n]))
		}
		keys = "set for " + strings.Join(l, ", ")
	}
	fmt.Fprintf(w, "\n%s  %s\n", st.bold("Keys     "), keys)

	if len(rep.Problems) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold(st.red("Problems")))
		for _, p := range rep.Problems {
			fmt.Fprintf(w, "  - %s\n", p)
		}
	}
	if len(rep.Advice) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.bold("Worth knowing"))
		for _, p := range rep.Advice {
			fmt.Fprintf(w, "  - %s\n", p)
		}
	}
	if len(rep.Problems) == 0 {
		fmt.Fprintf(w, "\n%s\n", st.green("Ready to scan."))
	}
}
