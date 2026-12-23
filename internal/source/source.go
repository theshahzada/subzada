// Package source defines passive data sources and runs them concurrently.
//
// A source is a value with an Info and a Fetch method. Fetch only builds
// requests and emits raw names; the shared Query supplies rate limiting,
// retries, API key rotation, body limits, secret redaction and accounting, so
// a new source is usually about ten lines long.
package source

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Category groups sources that hold the same kind of data. Sources in one
// category can stand in for each other when one is unavailable.
type Category string

// Source categories.
const (
	CT      Category = "ct"      // Certificate Transparency
	PDNS    Category = "pdns"    // passive DNS and subdomain datasets
	Archive Category = "archive" // web archives
	Scan    Category = "scan"    // internet scanners
	Search  Category = "search"  // search engines
	Code    Category = "code"    // public source code
	Custom  Category = "custom"  // user-defined
)

// KeyPolicy states whether a source needs an API key.
type KeyPolicy string

// Key policies.
const (
	NoKey       KeyPolicy = "none"
	OptionalKey KeyPolicy = "optional"
	RequiredKey KeyPolicy = "required"
)

// Info describes a source.
type Info struct {
	Name     string
	Website  string
	Category Category
	Key      KeyPolicy
	// KeyFormat describes credentials that are more than a plain key.
	KeyFormat string
	// Reserve sources are slow or noisy. In automatic mode they run only
	// when a primary source of their category fails, a category has no
	// usable primary, or the primaries found little.
	Reserve bool
	// Subzones is set when asking for a.example.com can return names that
	// asking for example.com did not.
	Subzones bool
	Rate     int
	Per      time.Duration
	Timeout  time.Duration // budget for one whole run
}

// Source is a provider of subdomain names.
type Source interface {
	Info() Info
	// Fetch emits every candidate name for q.Domain. Names may be raw: the
	// caller normalizes, scopes and deduplicates them. Names emitted before
	// an error are kept.
	Fetch(ctx context.Context, q *Query) error
}

type funcSource struct {
	info  Info
	fetch func(context.Context, *Query) error
}

func (s funcSource) Info() Info                                { return s.info }
func (s funcSource) Fetch(ctx context.Context, q *Query) error { return s.fetch(ctx, q) }

// New builds a Source from a function and fills in defaults.
func New(info Info, fetch func(context.Context, *Query) error) Source {
	if info.Rate == 0 {
		info.Rate, info.Per = 1, time.Second
	}
	if info.Per == 0 {
		info.Per = time.Second
	}
	if info.Timeout == 0 {
		info.Timeout = 45 * time.Second
	}
	if info.Key == "" {
		info.Key = NoKey
	}
	return funcSource{info, fetch}
}

// Sorted returns the sources ordered by name.
func Sorted(s []Source) []Source {
	out := append([]Source(nil), s...)
	sort.Slice(out, func(i, j int) bool { return out[i].Info().Name < out[j].Info().Name })
	return out
}

// StatusError is a response with an unexpected HTTP status.
type StatusError struct{ Code int }

func (e *StatusError) Error() string {
	switch e.Code {
	case 401, 403:
		return fmt.Sprintf("access denied (HTTP %d)", e.Code)
	case 429:
		return "rate limited (HTTP 429)"
	}
	return fmt.Sprintf("unexpected HTTP status %d", e.Code)
}

// Reason turns an error into a short message for people.
func Reason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.DeadlineExceeded):
		return "timed out"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	return err.Error()
}

// Retired lists services that other tools still mention but that no longer
// exist, with the reason, so that a leftover key gets a useful message.
var Retired = map[string]string{
	"binaryedge":   "BinaryEdge shut down on March 31, 2025",
	"passivetotal": "PassiveTotal was merged into Microsoft Defender and its API is offline",
	"facebook":     "Meta removed the Certificate Transparency API in October 2025",
}
