// Package store keeps scan snapshots on disk and compares them.
package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

const idFormat = "20060102T150405Z"

// Store reads and writes snapshots below a directory.
type Store struct {
	dir  string
	keep int

	// Loaded, if set, may change every snapshot that is read.
	Loaded func(*model.Result)
}

// Open returns a store that keeps the newest keep snapshots of each domain.
// Nothing is written until Save.
func Open(dir string, keep int) *Store { return &Store{dir: dir, keep: max(keep, 1)} }

// Save writes a snapshot and removes the oldest ones beyond the limit.
func (s *Store) Save(r *model.Result) (id string, err error) {
	dir := filepath.Join(s.dir, r.Domain)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	started := r.Started.UTC()
	for id = started.Format(idFormat); ; id = started.Format(idFormat) {
		if _, err := os.Stat(filepath.Join(dir, id+".json")); err != nil {
			break
		}
		started = started.Add(time.Second) // two scans in one second are both kept
	}
	path := filepath.Join(dir, id+".json")
	f, err := os.OpenFile(path+".tmp", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	w := bufio.NewWriter(f)
	if err := errors.Join(r.WriteJSON(w, "", "", true), w.Flush(), f.Close()); err != nil {
		_ = os.Remove(path + ".tmp")
		return "", err
	}
	if err := os.Rename(path+".tmp", path); err != nil {
		return "", err
	}
	ids, err := s.List(r.Domain)
	if err != nil {
		return id, err
	}
	if len(ids) <= s.keep {
		return id, nil
	}
	// Interrupted and passive scans must not push out the one that later scans
	// are compared with.
	base := s.newestBaseline(r.Domain, ids)
	for _, old := range ids[:len(ids)-s.keep] {
		if old == base {
			continue
		}
		if err := os.Remove(filepath.Join(dir, old+".json")); err != nil {
			return id, err
		}
	}
	return id, nil
}

func (s *Store) newestBaseline(domain string, ids []string) string {
	for _, id := range slices.Backward(ids) {
		if r, err := s.Load(domain, id); err == nil && !r.Partial && r.HasMode("resolve") {
			return id
		}
	}
	return ""
}

// List returns the snapshot ids of domain, oldest first.
func (s *Store) List(domain string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(s.dir, domain))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var ids []string
	for _, e := range entries {
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if _, perr := time.Parse(idFormat, id); ok && perr == nil {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids, err
}

// Domains returns every domain that has snapshots.
func (s *Store) Domains() ([]string, error) {
	entries, err := os.ReadDir(s.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, err
}

// Load reads one snapshot.
func (s *Store) Load(domain, id string) (*model.Result, error) {
	if _, err := time.Parse(idFormat, id); err != nil {
		return nil, fmt.Errorf("invalid scan id %q", id)
	}
	b, err := os.ReadFile(filepath.Join(s.dir, domain, id+".json"))
	if err != nil {
		return nil, err
	}
	var r model.Result
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("snapshot %s of %s is damaged: %w", id, domain, err)
	}
	if s.Loaded != nil {
		s.Loaded(&r)
	}
	return &r, nil
}

// Baseline returns the newest snapshot worth comparing with: complete and, for
// a scan that resolves names, itself resolved. It returns nil if there is none.
func (s *Store) Baseline(domain string, resolved bool) (*model.Result, error) {
	ids, err := s.List(domain)
	if err != nil {
		return nil, err
	}
	for _, id := range slices.Backward(ids) {
		r, err := s.Load(domain, id)
		if err != nil {
			continue // a damaged snapshot must not block scanning
		}
		if !r.Partial && (!resolved || r.HasMode("resolve")) {
			return r, nil
		}
	}
	return nil, nil
}

// Compare lists the differences from before to after. The hosts of after must
// include the ones that turned out not to exist.
//
// A host counts as removed only if the later scan asked DNS and was told that
// it does not exist. A name that is merely absent because a source was offline
// is not a removal.
func Compare(before, after *model.Result) []model.Change {
	old := map[string]*model.Host{}
	for _, h := range before.Known() {
		old[h.Name] = h
	}
	var out []model.Change
	now := map[string]*model.Host{}
	for _, h := range after.Hosts {
		now[h.Name] = h
		o := old[h.Name]
		switch {
		case h.Reportable() && (o == nil || !o.Reportable()):
			out = append(out, model.Change{Kind: "new", Host: h.Name, After: describe(h)})
		case o != nil && o.Status.Exists() && (h.Status == model.Dead || h.Status == model.Wildcard):
			out = append(out, model.Change{Kind: "removed", Host: h.Name, Before: describe(o)})
		case o != nil && o.Status.Exists() && h.Status.Exists():
			out = append(out, changes(o, h)...)
		}
	}
	slices.SortStableFunc(out, func(a, b model.Change) int {
		rank := map[string]int{"new": 0, "removed": 1, "changed": 2}
		if d := rank[a.Kind] - rank[b.Kind]; d != 0 {
			return d
		}
		return strings.Compare(a.Host, b.Host)
	})
	return out
}

// CompareSnapshots compares two stored scans. Snapshots hold only hosts that
// exist, so a host missing from after counts as removed, provided that after
// resolved names and ran to its end: such a scan rechecks every host of its own
// baseline.
func CompareSnapshots(before, after *model.Result) []model.Change {
	full := *after
	if after.HasMode("resolve") && !after.Partial {
		have := map[string]bool{}
		for _, h := range after.Known() {
			have[h.Name] = true
		}
		full.Hosts = slices.Clone(after.Hosts)
		for _, h := range before.Known() {
			if !have[h.Name] {
				full.Hosts = append(full.Hosts, &model.Host{Name: h.Name, Status: model.Dead})
			}
		}
	}
	return Compare(before, &full)
}

func describe(h *model.Host) string {
	if len(h.CNAME) > 0 {
		return h.CNAME[0]
	}
	return strings.Join(append(slices.Clone(h.A), h.AAAA...), ", ")
}

func changes(o, h *model.Host) []model.Change {
	var out []model.Change
	add := func(field, a, b string) {
		if a != b {
			out = append(out, model.Change{Kind: "changed", Host: h.Name, Field: field, Before: a, After: b})
		}
	}
	add("status", string(o.Status), string(h.Status))
	first := func(l []string) string {
		if len(l) == 0 {
			return ""
		}
		return l[0]
	}
	add("cname", first(o.CNAME), first(h.CNAME))
	// Load balancers rotate addresses, so only a complete change counts, and
	// an alias already identifies the service.
	if len(h.CNAME) == 0 && len(o.CNAME) == 0 && len(o.A) > 0 && len(h.A) > 0 &&
		!slices.ContainsFunc(h.A, func(ip string) bool { return slices.Contains(o.A, ip) }) {
		add("a", strings.Join(o.A, ", "), strings.Join(h.A, ", "))
	}
	if len(o.HTTP) == 0 || len(h.HTTP) == 0 {
		return out // one of the scans did not probe, or the service is down
	}
	was := map[string]model.HTTP{}
	for _, p := range o.HTTP {
		was[p.URL] = p
	}
	for _, p := range h.HTTP {
		w, ok := was[p.URL]
		if !ok {
			add("service", "", p.URL)
			continue
		}
		add("http_status "+p.URL, strconv.Itoa(w.StatusCode), strconv.Itoa(p.StatusCode))
		add("unclaimed "+p.URL, w.Unclaimed, p.Unclaimed)
		add("title "+p.URL, w.Title, p.Title)
		add("server "+p.URL, w.Server, p.Server)
	}
	return out
}
