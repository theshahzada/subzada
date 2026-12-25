// Package config loads settings from defaults, a YAML file, a profile and the
// environment, in that order. Command-line flags are applied last by the cli
// package.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/theshahzada/subzada/internal/ai"
)

// Options are the settings of a scan. The yaml names are the keys used in the
// defaults and profiles sections of the configuration file.
type Options struct {
	Resolve    bool `yaml:"resolve"`
	Brute      bool `yaml:"brute"`
	Permute    bool `yaml:"permute"`
	ZoneChecks bool `yaml:"zone_checks"`
	Recursive  bool `yaml:"recursive"`
	Probe      bool `yaml:"probe"`
	Records    bool `yaml:"records"`
	Network    bool `yaml:"network"` // routing data and reverse DNS of the addresses
	VHosts     bool `yaml:"vhosts"`
	Scripts    bool `yaml:"scripts"` // read JavaScript files for names
	Cloud      bool `yaml:"cloud"`   // ask providers about the storage that is used
	Auto       bool `yaml:"auto"`    // choose the stages while scanning

	Sources        []string      `yaml:"sources"`
	ExcludeSources []string      `yaml:"exclude_sources"`
	AllSources     bool          `yaml:"all_sources"`
	SourceTimeout  time.Duration `yaml:"source_timeout"`
	SourceRetries  int           `yaml:"source_retries"`

	Resolvers     []string      `yaml:"resolvers"`
	CheckResolver bool          `yaml:"check_resolvers"`
	DNSRate       int           `yaml:"dns_rate"`
	DNSWorkers    int           `yaml:"dns_workers"`
	DNSTimeout    time.Duration `yaml:"dns_timeout"`
	DNSRetries    int           `yaml:"dns_retries"`
	WildcardMode  string        `yaml:"wildcard"` // smart, strict, off

	Wordlist       string `yaml:"wordlist"`
	Depth          int    `yaml:"depth"`
	RecursiveZones int    `yaml:"recursive_zones"`
	Permutations   int    `yaml:"permutations"`
	Learn          bool   `yaml:"learn"`         // guesses from the learned naming patterns
	LearnGuesses   int    `yaml:"learn_guesses"` // limit for them
	AIGuesses      int    `yaml:"ai_guesses"`    // guesses from a language model; 0 is off

	Ports        []int             `yaml:"ports"`
	ProbeRate    int               `yaml:"probe_rate"`
	ProbeWorkers int               `yaml:"probe_workers"`
	ProbeTimeout time.Duration     `yaml:"probe_timeout"`
	Redirects    int               `yaml:"redirects"`
	ProbePrivate bool              `yaml:"probe_private"`
	Favicon      bool              `yaml:"favicon"`
	Headers      map[string]string `yaml:"headers"`
	UserAgent    string            `yaml:"user_agent"`
	Screenshots  string            `yaml:"screenshots"` // directory; empty means off
	Browser      string            `yaml:"browser"`

	Proxy       string        `yaml:"proxy"`
	Domains     int           `yaml:"parallel_domains"`
	MaxTime     time.Duration `yaml:"max_time"`
	History     bool          `yaml:"history"`
	HistoryKeep int           `yaml:"history_keep"`

	// Off names the stages that the user switched off explicitly, by their
	// flags. The automatic mode leaves them alone.
	Off map[string]bool `yaml:"-"`
}

// Default returns the standard settings: passive sources, DNS validation and
// no guessing.
func Default() Options {
	return Options{
		Resolve: true, SourceRetries: 2, CheckResolver: true,
		DNSRate: 300, DNSWorkers: 150, DNSTimeout: 2 * time.Second, DNSRetries: 3, WildcardMode: "smart",
		Depth: 2, RecursiveZones: 5, Permutations: 5000, LearnGuesses: 2000,
		Ports: []int{443, 80}, ProbeRate: 40, ProbeWorkers: 30, ProbeTimeout: 10 * time.Second, Redirects: 5, Favicon: true,
		Domains: 2, History: true, HistoryKeep: 30,
	}
}

// OnlyStages puts the choice of stages back to the standard, so that the
// caller's mode means the same for everybody. Limits, resolvers, sources and
// the like stay as the user set them.
func (o *Options) OnlyStages() {
	d := Default()
	o.Resolve, o.WildcardMode = true, d.WildcardMode
	for _, p := range []*bool{&o.Brute, &o.Permute, &o.ZoneChecks, &o.Recursive, &o.Probe, &o.Records, &o.Network,
		&o.VHosts, &o.Scripts, &o.Cloud, &o.Auto, &o.Learn} {
		*p = false
	}
	o.AIGuesses, o.Screenshots = 0, ""
}

// builtinProfiles are written as YAML so that they double as examples.
var builtinProfiles = map[string]string{
	"passive":  "resolve: false",
	"standard": "{}",
	"gentle":   "{dns_rate: 30, dns_workers: 20, probe_rate: 3, probe_workers: 3, parallel_domains: 1}",
	"deep": "{brute: true, permute: true, zone_checks: true, recursive: true, probe: true, network: true, vhosts: true, scripts: true, cloud: true, all_sources: true, " +
		"depth: 3, recursive_zones: 10, permutations: 20000, learn: true, ports: [443, 80, 8443, 8080]}",
}

// File is the configuration file.
type File struct {
	Defaults yaml.Node            `yaml:"defaults"`
	Keys     map[string]Strings   `yaml:"keys"`
	Rates    map[string]string    `yaml:"rates"`
	Profiles map[string]yaml.Node `yaml:"profiles"`
	Webhooks Strings              `yaml:"webhooks"`
	Exclude  Strings              `yaml:"exclude"` // hosts that no scan may touch
	AI       ai.Config            `yaml:"ai"`      // optional language model
}

// WebhookURLs returns the addresses that --notify posts to. The variable
// SUBZADA_WEBHOOK, which may hold several separated by commas, wins.
func (f *File) WebhookURLs(getenv func(string) string) []string {
	if v := getenv("SUBZADA_WEBHOOK"); v != "" {
		return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	}
	return f.Webhooks
}

// Strings accepts one string or a list.
type Strings []string

// UnmarshalYAML implements yaml.Unmarshaler.
func (s *Strings) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*s = nil
		if n.Tag != "!!null" && n.Value != "" {
			*s = Strings{n.Value}
		}
		return nil
	}
	var l []string
	if err := n.Decode(&l); err != nil {
		return err
	}
	*s = l
	return nil
}

// Home returns the directory for the configuration, plugins and history.
func Home() (string, error) {
	if h := os.Getenv("SUBZADA_HOME"); h != "" {
		return h, nil
	}
	d, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("no configuration directory: %w (set SUBZADA_HOME)", err)
	}
	return filepath.Join(d, "subzada"), nil
}

// Load reads a configuration file. A missing file is an error only when
// required is set.
func Load(path string, required bool) (*File, error) {
	f := &File{}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) && !required {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// Options applies the file's defaults and then the named profile.
func (f *File) Options(profile string) (Options, error) {
	o := Default()
	if err := overlay(&o, f.Defaults); err != nil {
		return o, fmt.Errorf("defaults: %w", err)
	}
	if profile == "" {
		return o, nil
	}
	if n, ok := f.Profiles[profile]; ok {
		if err := overlay(&o, n); err != nil {
			return o, fmt.Errorf("profile %s: %w", profile, err)
		}
		return o, nil
	}
	src, ok := builtinProfiles[profile]
	if !ok {
		return o, fmt.Errorf("unknown profile %q: available are %s", profile, strings.Join(f.ProfileNames(), ", "))
	}
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(src), &n); err != nil {
		return o, err
	}
	return o, overlay(&o, n)
}

// overlay sets only the fields that n mentions, and rejects unknown ones.
func overlay(o *Options, n yaml.Node) error {
	if n.IsZero() {
		return nil
	}
	b, err := yaml.Marshal(&n)
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode(o)
}

// ProfileNames lists built-in and user profiles.
func (f *File) ProfileNames() []string {
	var out []string
	for n := range builtinProfiles {
		out = append(out, n)
	}
	for n := range f.Profiles {
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// APIKeys merges keys from the file with SUBZADA_KEY_<SOURCE> variables, which
// win. A variable may hold several keys separated by commas.
func (f *File) APIKeys(environ []string) map[string][]string {
	out := map[string][]string{}
	for name, l := range f.Keys {
		for _, k := range l {
			if k = strings.TrimSpace(k); k != "" {
				out[strings.ToLower(name)] = append(out[strings.ToLower(name)], k)
			}
		}
	}
	for _, e := range environ {
		k, v, _ := strings.Cut(e, "=")
		name, ok := strings.CutPrefix(k, "SUBZADA_KEY_")
		if !ok || strings.TrimSpace(v) == "" {
			continue
		}
		var l []string
		for x := range strings.SplitSeq(v, ",") {
			if x = strings.TrimSpace(x); x != "" {
				l = append(l, x)
			}
		}
		out[strings.ToLower(name)] = l
	}
	return out
}

// Exposed reports whether other users can read the file at path. Windows
// protects the profile directory with access lists instead.
func Exposed(path string) bool {
	st, err := os.Stat(path)
	return err == nil && runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0
}

// Validate reports the first setting that makes no sense.
func (o *Options) Validate() error {
	switch {
	case o.DNSWorkers < 1 || o.DNSWorkers > 5000:
		return errors.New("DNS workers must be between 1 and 5000")
	case o.ProbeWorkers < 1 || o.ProbeWorkers > 1000:
		return errors.New("probe workers must be between 1 and 1000")
	case o.Domains < 1 || o.Domains > 50:
		return errors.New("parallel domains must be between 1 and 50")
	case o.DNSRate < 0 || o.ProbeRate < 0:
		return errors.New("rates cannot be negative (0 means unlimited)")
	case o.DNSRetries < 0 || o.SourceRetries < 0 || o.Redirects < 0 || o.Permutations < 0 || o.RecursiveZones < 0 || o.LearnGuesses < 0 || o.AIGuesses < 0:
		return errors.New("retries, redirects, permutations, recursive zones and guess limits cannot be negative")
	case o.AIGuesses > 5000:
		return errors.New("AI guesses are limited to 5000")
	case o.Depth < 1 || o.Depth > 10:
		return errors.New("depth must be between 1 and 10")
	case !slices.Contains([]string{"smart", "strict", "off"}, o.WildcardMode):
		return fmt.Errorf("wildcard mode must be smart, strict or off, not %q", o.WildcardMode)
	case !o.Resolve && (o.Brute || o.Permute || o.ZoneChecks || o.Probe || o.Records || o.Network || o.VHosts || o.Scripts || o.Cloud || o.Auto || o.Screenshots != "" || o.Learn || o.AIGuesses > 0):
		return errors.New("passive mode sends nothing to the target, so it cannot be combined with active options, record collection or probing")
	case (o.VHosts || o.Scripts || o.Cloud) && !o.Probe && !o.Auto:
		return errors.New("virtual hosts, scripts and cloud storage need HTTP probing (--probe)")
	case o.Screenshots != "" && !o.Probe && !o.Auto:
		return errors.New("screenshots need HTTP probing (--probe)")
	}
	for _, p := range o.Ports {
		if p < 1 || p > 65535 {
			return fmt.Errorf("invalid port %d", p)
		}
	}
	return nil
}
