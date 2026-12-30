// Package cli implements the subzada command line.
package cli

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/output"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/store"
)

// Exit codes.
const (
	exitOK          = 0
	exitFailure     = 1
	exitUsage       = 2
	exitNoSources   = 3 // the scan ended, but every source had failed
	exitInterrupted = 130
)

// App is one invocation of the program.
type App struct {
	Version   string
	Stdin     io.Reader
	Stdout    *os.File
	Stderr    *os.File
	Endpoints map[string]string // overrides source URLs in tests
	AXFRPort  string            // overrides the zone transfer port in tests

	noPageText bool // show nothing that the owner of a web page can phrase freely
	plainModes bool // the stages come from the flags only, not from the configuration
}

// Version returns v, or the module version when v was not set at build time.
func Version(v string) string {
	if v != "" {
		return v
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}

// Main runs the program and returns its exit code.
func (a *App) Main(ctx context.Context, args []string) int {
	var err error
	if len(args) > 0 {
		switch args[0] {
		case "help", "-h", "--help", "-help":
			fmt.Fprint(a.Stdout, usage)
			return exitOK
		case "version", "--version", "-version":
			fmt.Fprintln(a.Stdout, "subzada", a.Version)
			return exitOK
		case "sources":
			err = a.sources(ctx, args[1:])
		case "setup":
			err = a.setup(ctx, args[1:])
		case "doctor":
			err = a.doctor(ctx, args[1:])
		case "check":
			err = a.check(ctx, args[1:])
		case "export":
			err = a.export(args[1:])
		case "completion":
			err = a.completion(args[1:])
		case "__complete":
			a.complete(args[1:])
		case "history":
			err = a.history(args[1:])
		case "diff":
			err = a.diff(args[1:])
		case "explain":
			err = a.explain(args[1:])
		case "mcp":
			err = a.mcp(ctx, args[1:])
		case "report":
			err = a.aiReport(ctx, args[1:])
		case "ai":
			err = a.aiCommand(ctx, args[1:])
		case "config":
			err = a.config(args[1:])
		case "scan":
			err = a.scan(ctx, args[1:])
		default:
			err = a.scan(ctx, args)
		}
	} else if stdinTerminal(a.Stdin) {
		fmt.Fprint(a.Stdout, usage)
		return exitOK
	} else {
		err = a.scan(ctx, args)
	}
	var ue usageError
	switch {
	case err == nil:
		return exitOK
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(a.Stdout, usage)
		return exitOK
	case errors.Is(err, context.Canceled):
		return exitInterrupted
	case errors.Is(err, errNoSources):
		return exitNoSources // the scan has warned already
	case errors.As(err, &ue):
		fmt.Fprintf(a.Stderr, "subzada: %v\nRun \"subzada help\" for the options.\n", err)
		return exitUsage
	}
	fmt.Fprintf(a.Stderr, "subzada: %v\n", err)
	return exitFailure
}

func stdinTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

type usageError struct{ error }

func usagef(format string, a ...any) error { return usageError{fmt.Errorf(format, a...)} }

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		if name, ok := strings.CutPrefix(err.Error(), "flag provided but not defined: "); ok {
			var known []string
			fs.VisitAll(func(f *flag.Flag) {
				if len(f.Name) > 1 {
					known = append(known, f.Name)
				}
			})
			name = strings.TrimLeft(name, "-")
			if best := nearest(name, known); best != "" {
				return usagef("unknown option --%s: did you mean --%s?", name, best)
			}
			return usagef("unknown option --%s", name)
		}
		return usageError{err}
	}
	if fs.NArg() > 0 {
		return usagef("unexpected argument %q", fs.Arg(0))
	}
	return nil
}

// parseTargets is like parse, but takes arguments that are not options as
// domains, wherever they stand.
func parseTargets(fs *flag.FlagSet, args []string, domains *list) error {
	for {
		i := 0
		if err := fs.Parse(args); err != nil {
			return parse(fs, args)
		}
		for args = fs.Args(); i < len(args) && !strings.HasPrefix(args[i], "-"); i++ {
			if best := nearest(args[i], commands); best != "" && !strings.Contains(args[i], ".") {
				return usagef("unknown command %q: did you mean %s?", args[i], best)
			}
			if err := domains.Set(args[i]); err != nil {
				return err
			}
		}
		if args = args[i:]; len(args) == 0 {
			return nil
		}
	}
}

// list is a flag that takes comma-separated values and may be repeated.
type list []string

func (l *list) String() string { return strings.Join(*l, ",") }
func (l *list) Set(s string) error {
	for x := range strings.SplitSeq(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			*l = append(*l, x)
		}
	}
	return nil
}

// loadSources returns the built-in and plugin sources.
func (a *App) loadSources(home string) ([]source.Source, error) {
	plugins, err := source.LoadPlugins(filepath.Join(home, "plugins"))
	return append(source.Builtin(a.Endpoints), plugins...), err
}

func configPath(flagValue, home string) (path string, explicit bool) {
	if flagValue != "" {
		return flagValue, true
	}
	return filepath.Join(home, "config.yaml"), false
}

// ---- sources ----

type nullObserver struct{}

func (nullObserver) SourceStarted(string)            {}
func (nullObserver) SourceDone(r model.SourceReport) {}

func (a *App) sources(ctx context.Context, args []string) error {
	test, stats := len(args) > 0 && args[0] == "test", len(args) > 0 && args[0] == "stats"
	if test || stats {
		args = args[1:]
	}
	fs := newFlags("sources")
	cfgFlag := fs.String("config", "", "")
	domain := fs.String("d", "", "")
	fs.StringVar(domain, "domain", "", "")
	asJSON := false
	if stats {
		fs.BoolVar(&asJSON, "json", false, "")
	}
	var only list
	fs.Var(&only, "s", "")
	fs.Var(&only, "sources", "")
	if err := parse(fs, args); err != nil {
		return err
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
	srcs, err := a.loadSources(home)
	if err != nil {
		return err
	}
	keys := file.APIKeys(os.Environ())
	health := source.LoadHealth(filepath.Join(home, "health.json"))
	_, tty := terminal(a.Stdout)
	st := style{tty && colorAllowed()}

	if test {
		return a.testSources(ctx, cmp.Or(*domain, "example.com"), only, srcs, keys, file.Rates, st)
	}
	if stats {
		return a.sourceStats(*domain, only, srcs, asJSON, st)
	}
	if len(only) > 0 {
		srcs = slices.DeleteFunc(srcs, func(s source.Source) bool { return !slices.Contains(only, s.Info().Name) })
	}
	ready := 0
	fmt.Fprintf(a.Stdout, "%s\n", st.bold(fmt.Sprintf("%-16s %-8s %-9s %-13s %-15s %s", "SOURCE", "TYPE", "KEY", "STATE", "WORKED", "WEBSITE / KEY FORMAT")))
	for _, s := range source.Sorted(srcs) {
		in := s.Info()
		state, paint := "ready", st.green
		_, paused := health.PausedUntil(in.Name)
		switch {
		case in.Key == source.RequiredKey && len(keys[in.Name]) == 0:
			state, paint = "needs key", st.dim
		case paused:
			state, paint = "paused", st.yellow
		case in.Reserve:
			state = "reserve"
		}
		if state == "ready" || state == "reserve" {
			ready++
		}
		key := string(in.Key)
		if n := len(keys[in.Name]); n > 0 {
			key = fmt.Sprintf("set (%d)", n)
		}
		worked := "-"
		if e, ok := health.Entry(in.Name); ok && e.Runs > 0 {
			worked = fmt.Sprintf("%d/%d", e.Runs-e.Failures, e.Runs)
			if e.AvgMillis > 0 {
				worked += fmt.Sprintf(" %.1fs", float64(e.AvgMillis)/1000)
			}
		}
		info := in.Website
		if in.KeyFormat != "" {
			info += "  key: " + in.KeyFormat
		}
		fmt.Fprintf(a.Stdout, "%-16s %-8s %-9s %s %-15s %s\n", in.Name, in.Category, key, paint(pad(state, 13)), worked, info)
	}
	fmt.Fprintf(a.Stdout, "\n%d of %d sources can be used. WORKED counts past scans\nand the usual time. Add API keys with \"subzada setup\"\nand try every source with \"subzada sources test\".\n", ready, len(srcs))
	return nil
}

// testSources asks every usable source for one domain and shows what happens.
func (a *App) testSources(ctx context.Context, raw string, only []string, srcs []source.Source, keys map[string][]string, rates map[string]string, st style) error {
	domain, err := names.ParseRoot(raw)
	if err != nil {
		return usageError{err}
	}
	reports, err := a.askSources(ctx, domain, only, srcs, keys, rates)
	if err != nil {
		return err
	}
	failed := 0
	for _, p := range reports {
		mark := st.dim(pad(p.Status, 8))
		switch p.Status {
		case "ok":
			mark = st.green(pad(p.Status, 8))
		case "failed", "partial":
			mark = st.red(pad(p.Status, 8))
			failed++
		}
		fmt.Fprintf(a.Stdout, "%s %-16s %6d names %6.1fs  %s\n", mark, p.Name, p.Names, float64(p.Millis)/1000, clean(p.Reason))
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if failed > 0 {
		return fmt.Errorf("%s had problems", count(failed, "source"))
	}
	return nil
}

// askSources asks each of the sources in only, or every usable one, once for
// domain, as "subzada sources test" and "subzada doctor" do. The reports are
// sorted by name.
func (a *App) askSources(ctx context.Context, domain string, only []string, srcs []source.Source, keys map[string][]string, rates map[string]string) ([]model.SourceReport, error) {
	r, err := source.NewRunner(source.RunnerConfig{Sources: srcs, Only: only, Keys: keys, Rates: rates, All: true, Retries: 1, Agent: a.agent()})
	if err != nil {
		return nil, err
	}
	scope, _ := names.NewScope(domain, nil)
	reports := r.Run(ctx, domain, false, func(_, name string) bool {
		n, ok := names.Normalize(name)
		return ok && scope.Contains(n)
	}, nullObserver{})
	slices.SortFunc(reports, func(x, y model.SourceReport) int { return strings.Compare(x.Name, y.Name) })
	return reports, nil
}

func (a *App) agent() string { return "subzada/" + strings.TrimPrefix(a.Version, "v") }

// ---- history and diff ----

func (a *App) openStore() (*store.Store, error) {
	home, err := config.Home()
	if err != nil {
		return nil, err
	}
	s := store.Open(filepath.Join(home, "history"), 1)
	if a.noPageText {
		s.Loaded = withoutPageText
	}
	return s, nil
}

func (a *App) history(args []string) error {
	fs := newFlags("history")
	domain := fs.String("d", "", "")
	fs.StringVar(domain, "domain", "", "")
	host, asJSON := fs.String("host", "", ""), fs.Bool("json", false, "")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *asJSON && *host == "" {
		return usagef("history --json needs --host")
	}
	s, err := a.openStore()
	if err != nil {
		return err
	}
	if *host != "" {
		if *domain != "" {
			if *domain, err = names.ParseRoot(*domain); err != nil {
				return usageError{err}
			}
		}
		return a.timeline(s, *domain, *host, *asJSON)
	}
	domains := []string{*domain}
	if *domain == "" {
		if domains, err = s.Domains(); err != nil {
			return err
		}
	} else if domains[0], err = names.ParseRoot(*domain); err != nil {
		return usageError{err}
	}
	shown := false
	for _, d := range domains {
		ids, err := s.List(d)
		if err != nil {
			return err
		}
		for _, id := range ids {
			r, err := s.Load(d, id)
			if err != nil {
				fmt.Fprintf(a.Stdout, "%s  %-30s %v\n", id, d, err)
				continue
			}
			note := strings.Join(r.Modes, ",")
			if r.Partial {
				note += " (interrupted)"
			}
			fmt.Fprintf(a.Stdout, "%s  %-30s %5d hosts %5d live  %s\n", id, d, r.Stats.Reported, r.Stats.Live, note)
			shown = true
		}
	}
	if !shown {
		fmt.Fprintln(a.Stderr, "No scans are stored yet.")
	}
	return nil
}

func (a *App) diff(args []string) error {
	fs := newFlags("diff")
	domain := fs.String("d", "", "")
	fs.StringVar(domain, "domain", "", "")
	from, to := fs.String("from", "", ""), fs.String("to", "", "")
	asJSON := fs.Bool("json", false, "")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *domain == "" {
		return usagef("diff needs a domain (-d example.com)")
	}
	d, err := names.ParseRoot(*domain)
	if err != nil {
		return usageError{err}
	}
	s, err := a.openStore()
	if err != nil {
		return err
	}
	ids, err := s.List(d)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return fmt.Errorf("no stored scans of %s", d)
	}
	if *to == "" {
		*to = ids[len(ids)-1]
	}
	after, err := s.Load(d, *to)
	if err != nil {
		return err
	}
	changes, base := after.Changes, after.Baseline
	if *from != "" {
		before, err := s.Load(d, *from)
		if err != nil {
			return err
		}
		// Snapshots hold only hosts that exist, so a host is reported as
		// removed when the later scan, which rechecks known hosts, lost it.
		changes, base = store.CompareSnapshots(before, after), &before.Started
	}
	if base == nil {
		return fmt.Errorf("the scan %s had nothing to compare with: scan %s again, or use --from", *to, d)
	}
	if *asJSON {
		return output.WriteChanges(a.Stdout, d, *base, after.Started, changes)
	}
	_, tty := terminal(a.Stdout)
	u := &ui{st: style{tty && colorAllowed()}}
	fmt.Fprintf(a.Stdout, "%s: %d changes from %s to %s\n", d, len(changes), base.Local().Format(time.DateTime), after.Started.Local().Format(time.DateTime))
	for _, c := range changes {
		fmt.Fprintln(a.Stdout, " "+u.change(c))
	}
	return nil
}

// export writes a stored scan again, in any format, without scanning.
func (a *App) export(args []string) error {
	fs := newFlags("export")
	var in scanArgs
	domain, id := fs.String("d", "", ""), fs.String("scan", "", "")
	fs.StringVar(domain, "domain", "", "")
	fs.StringVar(&in.outFile, "o", "", "")
	fs.StringVar(&in.outFile, "output", "", "")
	fs.StringVar(&in.format, "f", "", "")
	fs.StringVar(&in.format, "format", "", "")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *domain == "" {
		return usagef("export needs a domain (-d example.com)")
	}
	d, err := names.ParseRoot(*domain)
	if err != nil {
		return usageError{err}
	}
	format, err := in.outputFormat()
	if err != nil {
		return err
	}
	if format == "" {
		format = "txt"
	}
	s, err := a.openStore()
	if err != nil {
		return err
	}
	if *id == "" {
		ids, err := s.List(d)
		if err != nil {
			return err
		}
		if len(ids) == 0 {
			return fmt.Errorf("no stored scans of %s", d)
		}
		*id = ids[len(ids)-1]
	}
	r, err := s.Load(d, *id)
	if err != nil {
		return err
	}
	if in.outFile == "" {
		return output.Write(a.Stdout, format, []*model.Result{r}, ".")
	}
	if err := writeFile(in.outFile, format, []*model.Result{r}); err != nil {
		return err
	}
	fmt.Fprintln(a.Stderr, "Wrote", in.outFile)
	return nil
}

// ---- config ----

func (a *App) config(args []string) error {
	action := ""
	if len(args) > 0 {
		action, args = args[0], args[1:]
	}
	fs := newFlags("config")
	cfgFlag := fs.String("config", "", "")
	if err := parse(fs, args); err != nil {
		return err
	}
	home, err := config.Home()
	if err != nil {
		return err
	}
	path, explicit := configPath(*cfgFlag, home)
	switch action {
	case "path":
		fmt.Fprintln(a.Stdout, path)
	case "init":
		if err := config.WriteTemplate(path, keyedSources()); err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%s already exists; it was not changed", path)
			}
			return err
		}
		fmt.Fprintln(a.Stdout, "Created", path)
	case "show":
		f, err := config.Load(path, explicit)
		if err != nil {
			return err
		}
		fmt.Fprintln(a.Stdout, "File:    ", path)
		fmt.Fprintln(a.Stdout, "Profiles:", strings.Join(f.ProfileNames(), ", "))
		keys := f.APIKeys(os.Environ())
		var set []string
		for n, l := range keys {
			set = append(set, fmt.Sprintf("%s (%d)", n, len(l)))
		}
		slices.Sort(set)
		if len(set) == 0 {
			set = []string{"none"}
		}
		fmt.Fprintln(a.Stdout, "Keys set:", strings.Join(set, ", "))
		fmt.Fprintln(a.Stdout, "Webhooks:", len(f.WebhookURLs(os.Getenv)))
	default:
		return usagef("use \"subzada config init\", \"config path\" or \"config show\"")
	}
	return nil
}

func count(n int, what string) string {
	if n != 1 {
		what += "s"
	}
	return fmt.Sprintf("%d %s", n, what)
}
