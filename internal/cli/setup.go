package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/source"
)

// setup asks for API keys one at a time, tries them and stores them.
func (a *App) setup(ctx context.Context, args []string) error {
	fl := newFlags("setup")
	cfgFlag := fl.String("config", "", "")
	if err := parse(fl, args); err != nil {
		return err
	}
	home, err := config.Home()
	if err != nil {
		return err
	}
	path, _ := configPath(*cfgFlag, home)
	srcs, err := a.loadSources(home)
	if err != nil {
		return err
	}
	if err := config.WriteTemplate(path, keyedSources()); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	file, err := config.Load(path, true)
	if err != nil {
		return err
	}
	keys := file.APIKeys(os.Environ())
	_, tty := terminal(a.Stdout)
	st := style{tty && colorAllowed()}
	in := bufio.NewReader(a.Stdin)
	ask := func(q string) (string, error) {
		fmt.Fprint(a.Stdout, st.bold(q))
		s, err := in.ReadString('\n')
		if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
			return "", err
		}
		return strings.TrimSpace(s), ctx.Err()
	}

	var names []string
	byName := map[string]source.Info{}
	for _, s := range source.Sorted(srcs) {
		if i := s.Info(); i.Key != source.NoKey {
			names = append(names, i.Name)
			byName[i.Name] = i
		}
	}
	list := func() {
		for _, n := range names {
			state := st.dim("no key ")
			if len(keys[n]) > 0 {
				state = st.green("key set")
			}
			fmt.Fprintf(a.Stdout, "  %-16s %s  %s\n", n, state, byName[n].Website)
		}
	}
	fmt.Fprintf(a.Stdout, "%s\n\nKeys are optional: %d sources work without one, and every key adds another.\nThey are stored in %s, which only you can read.\n\n",
		st.bold("Subzada setup"), len(srcs)-required(srcs), path)
	list()
	added := 0
	for {
		fmt.Fprintln(a.Stdout)
		name, err := ask("Source to add a key for (Enter to finish): ")
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if name = strings.ToLower(name); name == "" {
			break
		}
		if name == "?" || name == "list" {
			list()
			continue
		}
		info, ok := byName[name]
		if !ok {
			switch why, gone := source.Retired[name]; {
			case gone:
				fmt.Fprintln(a.Stdout, "  "+why+".")
			case nearest(name, names) != "":
				fmt.Fprintf(a.Stdout, "  Unknown source. Did you mean %s?\n", nearest(name, names))
			default:
				fmt.Fprintln(a.Stdout, "  Unknown source. Type ? for the list.")
			}
			continue
		}
		fmt.Fprintln(a.Stdout, "  Get a key at "+info.Website)
		if info.KeyFormat != "" {
			fmt.Fprintln(a.Stdout, "  Enter it as  "+info.KeyFormat)
		}
		restore := a.hideInput()
		key, err := ask("  Key (not shown): ")
		restore()
		fmt.Fprintln(a.Stdout)
		if err != nil {
			return err
		}
		if key == "" {
			continue
		}
		yes, err := ask("  Try it now? This uses a little of your quota. [Y/n] ")
		if err != nil {
			return err
		}
		if yes == "" || strings.EqualFold(yes, "y") || strings.EqualFold(yes, "yes") {
			if err := a.tryKey(ctx, name, key, srcs, file.Rates); err != nil {
				fmt.Fprintln(a.Stdout, "  "+st.red("It did not work: ")+clean(err.Error()))
				if yes, err = ask("  Store it anyway? [y/N] "); err != nil {
					return err
				}
				if !strings.EqualFold(yes, "y") && !strings.EqualFold(yes, "yes") {
					continue
				}
			} else {
				fmt.Fprintln(a.Stdout, "  "+st.green("It works."))
			}
		}
		add := false
		if len(file.Keys[name]) > 0 {
			if yes, err = ask("  There is a key already. Keep both and switch when one runs out? [Y/n] "); err != nil {
				return err
			}
			add = yes == "" || strings.EqualFold(yes, "y") || strings.EqualFold(yes, "yes")
		}
		if err := config.SetKey(path, name, key, add); err != nil {
			return err
		}
		if file, err = config.Load(path, true); err != nil {
			return err
		}
		keys = file.APIKeys(os.Environ())
		added++
		fmt.Fprintln(a.Stdout, "  Stored.")
	}
	fmt.Fprintf(a.Stdout, "\n%s added. Try it: subzada -d example.com\n", count(added, "key"))
	return nil
}

// tryKey runs one source against a domain that every database knows.
func (a *App) tryKey(ctx context.Context, name, key string, srcs []source.Source, rates map[string]string) error {
	r, err := source.NewRunner(source.RunnerConfig{
		Sources: srcs, Only: []string{name}, Keys: map[string][]string{name: {key}}, Rates: rates, Retries: 1, Agent: a.agent(),
	})
	if err != nil {
		return err
	}
	for _, p := range r.Run(ctx, "example.com", false, func(string, string) bool { return true }, nullObserver{}) {
		if p.Status != "ok" {
			return errors.New(p.Reason)
		}
	}
	return ctx.Err()
}

// hideInput turns off the echo of the terminal until the result is called.
func (a *App) hideInput() func() {
	if f, ok := a.Stdin.(*os.File); ok {
		return hideEcho(f)
	}
	return func() {}
}

func required(srcs []source.Source) int {
	n := 0
	for _, s := range srcs {
		if s.Info().Key == source.RequiredKey {
			n++
		}
	}
	return n
}

// keyedSources describes the sources that take a key, for the configuration
// template.
func keyedSources() [][2]string {
	var out [][2]string
	for _, s := range source.Sorted(source.Builtin(nil)) {
		in := s.Info()
		if in.Key == source.NoKey {
			continue
		}
		note := in.Website
		if in.KeyFormat != "" {
			note += "  format: " + in.KeyFormat
		}
		if in.Key == source.OptionalKey {
			note += "  (optional)"
		}
		out = append(out, [2]string{in.Name, note})
	}
	return out
}
