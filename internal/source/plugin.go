package source

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/theshahzada/subzada/internal/rate"
)

// Plugin is a source declared in a YAML file. It either requests a URL or
// runs a local command. See docs/plugins.md.
type Plugin struct {
	Name     string            `yaml:"name"`
	Website  string            `yaml:"website"`
	Category Category          `yaml:"category"`
	Key      KeyPolicy         `yaml:"key"`
	Reserve  bool              `yaml:"reserve"`
	Subzones bool              `yaml:"subzones"`
	Rate     string            `yaml:"rate"`
	Timeout  time.Duration     `yaml:"timeout"`
	URL      string            `yaml:"url"`
	Method   string            `yaml:"method"`
	Headers  map[string]string `yaml:"headers"`
	Body     string            `yaml:"body"`
	Command  []string          `yaml:"command"`
	Extract  string            `yaml:"extract"`  // text (default), json, regex
	Path     string            `yaml:"path"`     // for json, such as "results.*.host"
	Pattern  string            `yaml:"pattern"`  // for regex, with one group
	Relative bool              `yaml:"relative"` // values are labels to join with the domain
}

var pluginName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)

// LoadPlugins reads every .yaml and .yml file in dir. A missing directory is
// not an error.
func LoadPlugins(dir string) ([]Source, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Source
	for _, e := range entries {
		if ext := filepath.Ext(e.Name()); e.IsDir() || ext != ".yaml" && ext != ".yml" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		s, err := ParsePlugin(b)
		if err != nil {
			return nil, fmt.Errorf("plugin %s: %w", path, err)
		}
		out = append(out, s)
	}
	return out, nil
}

// ParsePlugin validates one plugin definition and turns it into a Source.
func ParsePlugin(b []byte) (Source, error) {
	var p Plugin
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	if !pluginName.MatchString(p.Name) {
		return nil, errors.New("name must be 2 to 32 characters: a-z, 0-9, - or _")
	}
	if (p.URL == "") == (len(p.Command) == 0) {
		return nil, errors.New("set exactly one of url and command")
	}
	if p.URL != "" && !strings.HasPrefix(p.URL, "https://") && !strings.HasPrefix(p.URL, "http://") {
		return nil, errors.New("url must start with https:// or http://")
	}
	info := Info{Name: p.Name, Website: p.Website, Category: p.Category, Key: p.Key,
		Reserve: p.Reserve, Subzones: p.Subzones, Timeout: p.Timeout}
	if info.Category == "" {
		info.Category = Custom
	}
	switch info.Key {
	case "", NoKey, OptionalKey, RequiredKey:
	default:
		return nil, fmt.Errorf("key must be none, optional or required, not %q", info.Key)
	}
	if p.Rate != "" {
		var err error
		if info.Rate, info.Per, err = rate.Parse(p.Rate); err != nil {
			return nil, err
		}
	}
	var re *regexp.Regexp
	switch p.Extract {
	case "", "text":
	case "json":
		if p.Path == "" {
			return nil, errors.New("extract: json needs a path")
		}
	case "regex":
		var err error
		if re, err = regexp.Compile(p.Pattern); err != nil {
			return nil, err
		}
		if re.NumSubexp() < 1 {
			return nil, errors.New("pattern needs one capture group")
		}
	default:
		return nil, fmt.Errorf("extract must be text, json or regex, not %q", p.Extract)
	}
	return New(info, func(ctx context.Context, q *Query) error { return p.fetch(ctx, q, re) }), nil
}

func (p *Plugin) fetch(ctx context.Context, q *Query, re *regexp.Regexp) error {
	fill := func(s, key string) string {
		return strings.NewReplacer("{{domain}}", q.Domain, "{{key}}", key).Replace(s)
	}
	emit := q.Emit
	if p.Relative {
		emit = func(s string) { emitRelative(q, s) }
	}
	if len(p.Command) > 0 {
		args := make([]string, len(p.Command))
		for i, a := range p.Command {
			args[i] = fill(a, "")
		}
		// There is no shell, and the domain is a validated host name.
		cmd := exec.CommandContext(ctx, args[0], args[1:]...)
		cmd.WaitDelay = 2 * time.Second
		out, err := cmd.StdoutPipe()
		if err != nil {
			return err
		}
		if err := cmd.Start(); err != nil {
			return err
		}
		scanErr := scanLines(out, func(l string) bool {
			if re != nil {
				for _, m := range re.FindAllStringSubmatch(l, -1) {
					emit(m[1])
				}
			} else {
				q.EmitText(l)
			}
			return true
		})
		return errors.Join(scanErr, cmd.Wait())
	}
	build := func(k string) Request {
		h := make(map[string]string, len(p.Headers))
		for name, v := range p.Headers {
			h[name] = fill(v, k)
		}
		return Request{Method: p.Method, URL: fill(p.URL, k), Header: h, Body: fill(p.Body, k)}
	}
	if p.Extract == "json" {
		var v any
		if err := q.JSON(ctx, build, &v); err != nil {
			return err
		}
		walk(v, strings.Split(p.Path, "."), emit)
		return nil
	}
	body, err := q.Text(ctx, build)
	if err != nil {
		return err
	}
	if re == nil {
		q.EmitText(body)
		return nil
	}
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		emit(m[1])
	}
	return nil
}

// walk follows path through decoded JSON. "*" matches every array element or
// object value.
func walk(v any, path []string, emit func(string)) {
	if len(path) == 0 || path[0] == "" {
		switch x := v.(type) {
		case string:
			emit(x)
		case []any:
			for _, e := range x {
				walk(e, nil, emit)
			}
		}
		return
	}
	switch x := v.(type) {
	case map[string]any:
		if path[0] == "*" {
			for _, e := range x {
				walk(e, path[1:], emit)
			}
		} else if e, ok := x[path[0]]; ok {
			walk(e, path[1:], emit)
		}
	case []any:
		if path[0] == "*" {
			for _, e := range x {
				walk(e, path[1:], emit)
			}
		}
	}
}
