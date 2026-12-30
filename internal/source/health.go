package source

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

// pauseAfter is how many scans in a row a source may fail before automatic
// mode stops asking it for a while.
const pauseAfter = 3

// Health remembers across scans how each source behaved, so that a service
// that is down does not delay every scan. A nil *Health remembers nothing.
type Health struct {
	mu    sync.Mutex
	path  string
	now   func() time.Time
	State map[string]*HealthEntry `json:"sources"`
}

// HealthEntry is the record of one source.
type HealthEntry struct {
	Runs        int       `json:"runs"`
	Failures    int       `json:"failures"`
	Streak      int       `json:"failure_streak"`
	LastFailure time.Time `json:"last_failure"`
	LastSuccess time.Time `json:"last_success"`
	AvgMillis   int64     `json:"avg_ms"`
	// FailedFor holds a short hash for each domain of the present streak.
	FailedFor []string `json:"failed_for,omitempty"`
}

// LoadHealth reads path. A missing or damaged file yields an empty record,
// because the data is only an optimization.
func LoadHealth(path string) *Health {
	h := &Health{path: path, now: time.Now, State: map[string]*HealthEntry{}}
	if b, err := os.ReadFile(path); err == nil {
		if json.Unmarshal(b, h) != nil || h.State == nil {
			h.State = map[string]*HealthEntry{}
		}
	}
	return h
}

// Record stores the outcome of one run.
func (h *Health) Record(name string, ok bool, took time.Duration) { h.record(name, "", ok, took) }

// downFor is the number of domains in a row that a source must have failed for
// before a pause applies to other domains as well. Some services fail for one
// large domain and answer for all others.
const downFor = 3

func (h *Health) record(name, domain string, ok bool, took time.Duration) {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.State[name]
	if e == nil {
		e = &HealthEntry{}
		h.State[name] = e
	}
	e.Runs++
	if ok {
		e.Streak, e.FailedFor = 0, nil
		e.LastSuccess = h.now().UTC()
		if e.AvgMillis == 0 {
			e.AvgMillis = took.Milliseconds()
		} else {
			e.AvgMillis = (e.AvgMillis*3 + took.Milliseconds()) / 4
		}
		return
	}
	e.Failures++
	e.Streak++
	e.LastFailure = h.now().UTC()
	if id := domainID(domain); domain != "" && len(e.FailedFor) < downFor && !slices.Contains(e.FailedFor, id) {
		e.FailedFor = append(e.FailedFor, id)
	}
}

func domainID(domain string) string {
	sum := sha256.Sum256([]byte(domain))
	return hex.EncodeToString(sum[:4])
}

// PausedFor reports whether name is paused for domain: it failed for this one,
// or for so many that it is probably down.
func (h *Health) PausedFor(name, domain string) (time.Time, bool) {
	until, paused := h.PausedUntil(name)
	if !paused {
		return until, false
	}
	e, _ := h.Entry(name)
	n := len(e.FailedFor) // 0 in a record of an older version
	return until, n == 0 || n >= downFor || slices.Contains(e.FailedFor, domainID(domain))
}

// PausedUntil reports whether name is paused. The pause starts at one hour
// and doubles with each further failure, up to a day.
func (h *Health) PausedUntil(name string) (time.Time, bool) {
	if h == nil {
		return time.Time{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.State[name]
	if e == nil || e.Streak < pauseAfter {
		return time.Time{}, false
	}
	until := e.LastFailure.Add(min(time.Hour<<min(e.Streak-pauseAfter, 5), 24*time.Hour))
	return until, h.now().Before(until)
}

// Failing reports whether the last run of name failed.
func (h *Health) Failing(name string) bool {
	e, _ := h.Entry(name)
	return e.Streak > 0
}

// patience shortens the wait for a source that usually answers fast: one that
// needs a second is stuck after ten. Three times the usual time allows for a bad day.
func (h *Health) patience(name string, longest time.Duration) time.Duration {
	e, ok := h.Entry(name)
	if !ok || e.AvgMillis == 0 {
		return longest
	}
	usual := time.Duration(e.AvgMillis) * time.Millisecond
	return min(max(3*usual, longest/4), longest)
}

// Entry returns a copy of the record for name.
func (h *Health) Entry(name string) (HealthEntry, bool) {
	if h == nil {
		return HealthEntry{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := h.State[name]; e != nil {
		return *e, true
	}
	return HealthEntry{}, false
}

// Save writes the record atomically.
func (h *Health) Save() error {
	if h == nil || h.path == "" {
		return nil
	}
	h.mu.Lock()
	b, err := json.MarshalIndent(h, "", "  ")
	h.mu.Unlock()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(h.path), 0o700); err != nil {
		return err
	}
	tmp := h.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.path)
}
