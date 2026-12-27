package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
)

// checkFlags are the options of a scan that also make sense for a check.
var checkFlags = []string{"--config", "--dns-rate", "--dns-retries", "--dns-timeout", "--dns-workers", "--domain", "--exclude", "--exclude-file",
	"--json", "--list", "--max-time", "--no-color", "--no-resolver-check", "--output", "--resolver-file", "--resolvers", "--silent", "--wildcard"}

// checked is one line of "subzada check --json".
type checked struct {
	Host       string       `json:"host"`
	Status     model.Status `json:"status"`
	A          []string     `json:"a,omitempty"`
	AAAA       []string     `json:"aaaa,omitempty"`
	CNAME      []string     `json:"cname,omitempty"`
	Confidence string       `json:"confidence,omitempty"`
	Reason     string       `json:"reason"`
}

// check tells which of the given names exist. Unlike a scan it asks no data
// source, looks for no other name and stores nothing.
func (a *App) check(ctx context.Context, args []string) error {
	home, err := config.Home()
	if err != nil {
		return err
	}
	var first scanArgs
	var given list
	tmp := config.Default()
	if err := parseTargets(scanFlags(&first, &tmp), args, &given); err != nil {
		return err
	}
	path, explicit := configPath(first.cfg, home)
	file, err := config.Load(path, explicit)
	if err != nil {
		return err
	}
	opts, err := file.Options("")
	if err != nil {
		return usageError{err}
	}
	opts.OnlyStages()
	opts.History = false
	var in scanArgs
	given = nil
	fs := scanFlags(&in, &opts)
	if err := parseTargets(fs, args, &given); err != nil {
		return err
	}
	fs.Visit(func(f *flag.Flag) {
		if len(f.Name) > 1 && !slices.Contains(checkFlags, "--"+f.Name) || len(f.Name) == 1 && !strings.Contains("dlro", f.Name) {
			err = errors.Join(err, usagef("check has no option %s; it takes: %s", f.Name, strings.Join(checkFlags, " ")))
		}
	})
	if err != nil {
		return err
	}
	if err := in.apply(&opts, fs); err != nil {
		return err
	}
	if err := opts.Validate(); err != nil {
		return usageError{err}
	}
	groups, skipped, err := a.checkList(&in, given, file.Exclude)
	if err != nil {
		return err
	}

	domains, total := []string{}, 0
	for d, l := range groups {
		domains = append(domains, d)
		total += len(l)
	}
	u := a.newUI(&in, "json", 1) // "json", because this command prints the names itself
	u.targets = domains
	u.start()
	defer u.end()
	if skipped != "" {
		u.line(u.st.yellow("[!] ") + skipped)
	}
	if total == 0 {
		return nil
	}

	var out io.Writer = a.Stdout
	var saved bytes.Buffer // a file is replaced only by a complete result
	if in.outFile != "" {
		out = &saved
	}
	w := bufio.NewWriter(out)
	e, cleanup, err := a.build(ctx, home, &in, &opts, file, nil, u)
	if err != nil {
		return err
	}
	defer cleanup()
	if opts.MaxTime > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.MaxTime)
		defer cancel()
	}
	u.Phase("", "checking names", total)
	var mu sync.Mutex
	verdicts := map[model.Status]int{}
	var failed error
	e.CheckNames(ctx, groups, func(h model.Host) {
		mu.Lock()
		defer mu.Unlock()
		verdicts[h.Status]++
		u.Tick("", 1)
		if h.Reportable() {
			u.mu.Lock()
			u.found++
			u.mu.Unlock()
		}
		var err error
		if in.json {
			err = json.NewEncoder(w).Encode(checked{h.Name, h.Status, h.A, h.AAAA, h.CNAME, h.Confidence, h.Basis})
		} else if h.Reportable() {
			_, err = fmt.Fprintln(w, h.Name)
		}
		// The next program in a pipe can start at once.
		failed = errors.Join(failed, err, w.Flush())
	})
	if failed != nil {
		return failed
	}
	if in.outFile != "" && ctx.Err() == nil {
		if err := os.WriteFile(in.outFile, saved.Bytes(), 0o600); err != nil {
			return err
		}
		u.info("wrote " + in.outFile)
	}
	var parts []string
	done := 0
	for _, s := range []struct {
		status model.Status
		word   string
	}{{model.Live, "live"}, {model.Dangling, "dangling"}, {model.NoAddress, "without an address"}, {model.Wildcard, "only a wildcard answers"},
		{model.Dead, "dead"}, {model.Failed, "unanswered"}} {
		if n := verdicts[s.status]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, s.word))
			done += n
		}
	}
	if done < total {
		parts = append(parts, fmt.Sprintf("%d not checked", total-done))
	}
	q, _ := e.Pool.Counters()
	u.info(fmt.Sprintf("%s: %s; %d DNS queries", count(total, "name"), strings.Join(parts, ", "), q))
	return ctx.Err()
}

// checkList collects the names, sorted by the domain that they belong to.
// skipped says what was left out. With -d, only names of those domains count.
func (a *App) checkList(in *scanArgs, given, exclude []string) (groups map[string][]string, skipped string, err error) {
	raw := slices.Clone(given)
	switch {
	case in.listFile != "" && in.listFile != "-":
		l, err := readLines(in.listFile)
		if err != nil {
			return nil, "", err
		}
		raw = append(raw, l...)
	case in.listFile == "-" || len(raw) == 0 && a.Stdin != nil && !stdinTerminal(a.Stdin):
		b, err := io.ReadAll(a.Stdin)
		if err != nil {
			return nil, "", err
		}
		l, err := lines(bytes.NewReader(b))
		if err != nil {
			return nil, "", err
		}
		raw = append(raw, l...)
	}
	if len(raw) == 0 {
		return nil, "", usagef("no names: use -l names.txt, or a pipe such as \"subfinder -d example.com | subzada check\"")
	}
	if in.excludeFile != "" {
		l, err := readLines(in.excludeFile)
		if err != nil {
			return nil, "", err
		}
		exclude = append(slices.Clone(exclude), l...)
	}
	exclude = append(slices.Clone(exclude), in.exclude...)
	var roots []string
	for _, d := range in.domains {
		r, err := names.ParseRoot(d)
		if err != nil {
			return nil, "", usageError{err}
		}
		roots = append(roots, r)
	}
	scopes := map[string]*names.Scope{}
	seen := map[string]bool{}
	groups = map[string][]string{}
	invalid, outside := 0, 0
	for _, l := range raw {
		n, ok := names.Normalize(strings.Fields(l)[0])
		if !ok {
			invalid++
			continue
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		root, ok := names.Domain(n)
		if len(roots) > 0 {
			i := slices.IndexFunc(roots, func(r string) bool { return n == r || names.Under(n, r) })
			if i < 0 {
				outside++
				continue
			}
			root, ok = roots[i], true
		}
		if !ok {
			invalid++
			continue
		}
		sc := scopes[root]
		if sc == nil {
			if sc, err = names.NewScope(root, exclude); err != nil {
				return nil, "", usageError{err}
			}
			scopes[root] = sc
		}
		if !sc.Contains(n) {
			outside++
			continue
		}
		groups[root] = append(groups[root], n)
	}
	var parts []string
	if invalid > 0 {
		parts = append(parts, count(invalid, "line")+" without a host name")
	}
	if outside > 0 {
		parts = append(parts, count(outside, "name")+" out of scope")
	}
	if len(parts) > 0 {
		skipped = "left out: " + strings.Join(parts, ", ")
	}
	return groups, skipped, nil
}
