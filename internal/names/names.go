// Package names normalizes, validates and scopes DNS host names.
//
// Every name that enters Subzada, whatever its origin, passes through
// Normalize and Scope.Contains, so the rest of the code can assume clean,
// lower-case, in-scope names.
package names

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

// escapeArtifact matches the remains of an escaped "<", ">", "&", quote or
// slash glued to the front of a name by careless scrapers, as in
// "u003ewww.example.com". Several public datasets contain these.
var escapeArtifact = regexp.MustCompile(`^(?:u00(?:3c|3e|26|22|27|2f|3d))+`)

// Normalize cleans raw and reports whether the result is a valid host name.
// It accepts URLs, host:port pairs, wildcard entries and names with a
// trailing dot.
func Normalize(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	for {
		t := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(s, "*"), "%"), ".")
		if t == s {
			break
		}
		s = t
	}
	s = strings.TrimSuffix(s, ".")
	s = escapeArtifact.ReplaceAllString(s, "")
	if !isASCII(s) {
		a, err := idna.Lookup.ToASCII(s)
		if err != nil {
			return "", false
		}
		s = a
	}
	if !Valid(s) {
		return "", false
	}
	return s, true
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Valid reports whether s is a syntactically valid lower-case host name with
// at least two labels. Underscores are allowed because service names such as
// "_dmarc" are legitimate DNS owners.
func Valid(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	labels, start := 0, 0
	for i := 0; i <= len(s); i++ {
		if i < len(s) && s[i] != '.' {
			c := s[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
			continue
		}
		n := i - start
		if n == 0 || n > 63 || s[start] == '-' || s[i-1] == '-' {
			return false
		}
		labels++
		start = i + 1
	}
	return labels >= 2
}

// ParseRoot validates a target domain given by the user.
func ParseRoot(raw string) (string, error) {
	d, ok := Normalize(raw)
	if !ok {
		return "", fmt.Errorf("%q is not a valid domain name", strings.TrimSpace(raw))
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", fmt.Errorf("%q is an address; a scan needs a domain name", d)
	}
	if suffix, icann := publicsuffix.PublicSuffix(d); suffix == d && icann {
		return "", fmt.Errorf("%q is a public suffix, not a registrable domain", d)
	}
	return d, nil
}

// Domain returns the domain that somebody registered for host. For names below
// the suffix of a hosting service, such as github.io, that is the domain of the
// service: its wildcard answers for them.
func Domain(host string) (string, bool) {
	suffix, icann := publicsuffix.PublicSuffix(host)
	for !icann && strings.Contains(suffix, ".") {
		suffix, icann = publicsuffix.PublicSuffix(Parent(suffix))
	}
	if !Under(host, suffix) {
		return "", false
	}
	above := strings.TrimSuffix(host, "."+suffix)
	return above[strings.LastIndexByte(above, '.')+1:] + "." + suffix, true
}

// Parent returns the zone directly above host ("a.b.c" gives "b.c").
func Parent(host string) string {
	_, p, _ := strings.Cut(host, ".")
	return p
}

// Under reports whether host is a strict subdomain of domain.
func Under(host, domain string) bool {
	return len(host) > len(domain)+1 && strings.HasSuffix(host, domain) && host[len(host)-len(domain)-1] == '.'
}

// Scope decides which names belong to a scan.
type Scope struct {
	Root    string
	exclude []string
}

// NewScope returns a scope for root. An exclusion is a host name, which
// excludes just that host, or "*.name", which excludes everything below name.
func NewScope(root string, exclude []string) (*Scope, error) {
	s := &Scope{Root: root}
	for _, e := range exclude {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" || strings.HasPrefix(e, "#") {
			continue
		}
		h, ok := Normalize(e)
		if !ok {
			return nil, fmt.Errorf("invalid exclusion %q", e)
		}
		if strings.HasPrefix(e, "*.") {
			h = "*." + h
		}
		s.exclude = append(s.exclude, h)
	}
	return s, nil
}

// Contains reports whether host is the root or below it and not excluded.
func (s *Scope) Contains(host string) bool {
	if host != s.Root && !Under(host, s.Root) {
		return false
	}
	return !s.Excluded(host)
}

// Excluded reports whether an exclusion rule matches host.
func (s *Scope) Excluded(host string) bool {
	for _, e := range s.exclude {
		if z, ok := strings.CutPrefix(e, "*."); ok {
			if Under(host, z) {
				return true
			}
		} else if e == host {
			return true
		}
	}
	return false
}

var extractors sync.Map // domain -> *regexp.Regexp

// colour matches the terminal codes that other tools put around names.
var colour = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)

// Extract returns the names under domain that occur in free text. A match
// that merely prefixes a longer host, such as "a.example.com.evil.org", is
// skipped.
func Extract(text, domain string) []string {
	if strings.Contains(text, "\x1b[") { // or "ESC[31mwww" would read as the name "31mwww"
		text = colour.ReplaceAllString(text, " ")
	}
	v, ok := extractors.Load(domain)
	if !ok {
		v, _ = extractors.LoadOrStore(domain, regexp.MustCompile(`(?i)[a-z0-9_*][a-z0-9_.*-]*\.`+regexp.QuoteMeta(domain)))
	}
	var out []string
	for _, m := range v.(*regexp.Regexp).FindAllStringIndex(text, -1) {
		if continues(text, m[1]) {
			continue
		}
		if h, ok := Normalize(text[m[0]:m[1]]); ok && Under(h, domain) {
			out = append(out, h)
		}
	}
	return out
}

func continues(s string, i int) bool {
	if i < len(s) && s[i] == '.' {
		i++
	} else if i < len(s) && (s[i] == '-' || s[i] == '_') {
		return true
	}
	if i >= len(s) {
		return false
	}
	c := s[i] | 0x20
	return c >= 'a' && c <= 'z' || s[i] >= '0' && s[i] <= '9'
}
