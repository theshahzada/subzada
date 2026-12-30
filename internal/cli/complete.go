package cli

import (
	"flag"
	"fmt"
	"slices"
	"strings"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/output"
	"github.com/theshahzada/subzada/internal/source"
)

var commands = []string{"scan", "check", "sources", "setup", "doctor", "history", "diff", "explain", "report", "ai", "mcp", "export", "config", "completion", "version", "help"}

// The scripts only pass on the words typed so far. All the knowledge is in
// candidates, so they never go out of date.
var completions = map[string]string{
	"bash": `_subzada() {
  local line
  COMPREPLY=()
  while IFS= read -r line; do COMPREPLY+=("$line"); done < <("${COMP_WORDS[0]}" __complete "${COMP_WORDS[@]:1:COMP_CWORD}" 2>/dev/null)
}
complete -o default -F _subzada subzada
`,
	"zsh": `#compdef subzada
_subzada() {
  local -a found
  found=("${(@f)$("${words[1]}" __complete "${(@)words[2,CURRENT]}" 2>/dev/null)}")
  if [[ -n "${found[1]}" ]]; then compadd -- "${found[@]}"; else _files; fi
}
compdef _subzada subzada
`,
	"fish": `complete -c subzada -f -n 'test -n "$(subzada __complete (commandline -opc)[2..] (commandline -ct))"' -a '(subzada __complete (commandline -opc)[2..] (commandline -ct))'
`,
	"powershell": `Register-ArgumentCompleter -Native -CommandName subzada -ScriptBlock {
  param($word, $ast, $cursor)
  $words = @($ast.CommandElements | Select-Object -Skip 1 | Where-Object { $_.Extent.EndOffset -lt $cursor } | ForEach-Object { $_.ToString() })
  & $ast.CommandElements[0].ToString() __complete @words "$word=" 2>$null | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
`,
}

func (a *App) completion(args []string) error {
	shells := []string{"bash", "zsh", "fish", "powershell"}
	if len(args) != 1 || !slices.Contains(shells, args[0]) {
		return usagef("use \"subzada completion\" with one of %s", strings.Join(shells, ", "))
	}
	fmt.Fprint(a.Stdout, completions[args[0]])
	return nil
}

// complete prints the candidates for the last word. PowerShell cannot pass an
// empty argument to a program, so its script marks the last word with "=".
func (a *App) complete(words []string) {
	if len(words) == 0 {
		words = []string{""}
	}
	last := len(words) - 1
	words[last] = strings.TrimSuffix(words[last], "=")
	home, _ := config.Home()
	srcs, _ := a.loadSources(home)
	path, _ := configPath("", home)
	file, err := config.Load(path, false)
	if err != nil {
		file = &config.File{}
	}
	var names []string
	for _, s := range source.Sorted(srcs) {
		names = append(names, s.Info().Name)
	}
	for _, c := range candidates(words, names, file.ProfileNames()) {
		fmt.Fprintln(a.Stdout, c)
	}
}

func candidates(words, sources, profiles []string) []string {
	word, before := words[len(words)-1], ""
	if len(words) > 1 {
		before = words[len(words)-2]
	}
	match := func(prefix string, l []string) []string {
		var out []string
		for _, x := range l {
			if strings.HasPrefix(x, word[len(prefix):]) {
				out = append(out, prefix+x)
			}
		}
		return out
	}
	if name := strings.TrimLeft(before, "-"); name != before {
		switch name {
		case "s", "sources", "exclude-sources":
			return match(word[:strings.LastIndex(word, ",")+1], sources)
		case "profile":
			return match("", profiles)
		case "f", "format":
			return match("", output.Formats)
		case "wildcard":
			return match("", []string{"smart", "strict", "off"})
		}
		var s scanArgs
		o := config.Default()
		if f := scanFlags(&s, &o).Lookup(name); f != nil && !isBool(f) {
			return nil // a value that cannot be guessed: let the shell offer files
		}
	}
	switch {
	case strings.HasPrefix(word, "-"):
		return match("", flagNames(words[0]))
	case len(words) == 1:
		return match("", commands)
	case len(words) == 2:
		return match("", map[string][]string{
			"sources": {"test", "stats"}, "config": {"init", "path", "show"}, "completion": {"bash", "zsh", "fish", "powershell"},
		}[words[0]])
	}
	return nil
}

func isBool(f *flag.Flag) bool {
	b, ok := f.Value.(interface{ IsBoolFlag() bool })
	return ok && b.IsBoolFlag()
}

// flagNames lists the flags of a command, or of a scan.
func flagNames(command string) []string {
	switch command {
	case "check":
		return checkFlags
	case "sources":
		return []string{"--config", "--domain", "--json", "--sources"}
	case "mcp":
		return []string{"--allow", "--allow-active", "--exclude", "--no-page-text"}
	case "history":
		return []string{"--domain", "--host", "--json"}
	case "diff":
		return []string{"--domain", "--from", "--json", "--to"}
	case "export":
		return []string{"--domain", "--format", "--output", "--scan"}
	case "config", "setup":
		return []string{"--config"}
	case "doctor":
		return []string{"--config", "--domain", "--json", "--no-sources", "--resolvers", "--sources", "--timeout"}
	}
	var s scanArgs
	o := config.Default()
	var out []string
	scanFlags(&s, &o).VisitAll(func(f *flag.Flag) {
		if len(f.Name) > 1 {
			out = append(out, "--"+f.Name)
		}
	})
	return out
}

// nearest returns the entry of l that word is most likely a misspelling of, or
// "" if none is close.
func nearest(word string, l []string) string {
	best, limit := "", max(1, len(word)/3)+1
	for _, x := range l {
		if d := distance(word, x); d < limit {
			best, limit = x, d
		}
	}
	return best
}

// distance is the number of single-character edits between a and b, where
// swapping two neighbours counts as one. Only the last three rows of the table
// matter: for a[:i], the cost of reaching every prefix of b.
func distance(a, b string) int {
	var before []int // the row for a[:i-1]
	last := make([]int, len(b)+1)
	for j := range last {
		last[j] = j
	}
	for i := range len(a) {
		row := []int{i + 1}
		for j := range len(b) {
			best := 1 + min(last[j], last[j+1], row[j])
			if a[i] == b[j] {
				best = min(best, last[j])
			}
			if i > 0 && j > 0 && a[i] == b[j-1] && a[i-1] == b[j] {
				best = min(best, before[j-1]+1)
			}
			row = append(row, best)
		}
		before, last = last, row
	}
	return last[len(b)]
}
