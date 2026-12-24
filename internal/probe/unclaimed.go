package probe

import (
	"bytes"
	"slices"
	"strings"
)

// hosting is a service on which customers register addresses themselves. An
// alias to an address that nobody registered may let a stranger do so.
type hosting struct {
	name    string
	targets []string // endings of the alias target
	marks   []string // lower-case text that the service sends for unused addresses
}

// hostings lists only services whose text is specific. Pages that merely say
// "not found" are common on healthy sites and would raise false alarms. The
// texts are what the services sent for unused names on 2026-12-24.
var hostings = []hosting{
	{"GitHub Pages", []string{".github.io"}, []string{"there isn't a github pages site here"}},
	{"Amazon S3", []string{".amazonaws.com"}, []string{"<code>nosuchbucket</code>", "code: nosuchbucket"}},
	{"Heroku", []string{".herokuapp.com", ".herokudns.com"}, []string{"<title>no such app</title>"}},
	{"Surge", []string{".surge.sh"}, []string{"project not found"}},
	{"Pantheon", []string{".pantheonsite.io"}, []string{"<title>404 - unknown site</title>"}},
	{"Bitbucket", []string{".bitbucket.io"}, []string{"repository not found"}},
	{"Ghost", []string{".ghost.io"}, []string{"failed to resolve dns path for this host"}},
	{"Canny", []string{".canny.io"}, []string{"no canny workspace at this address"}},
}

// unclaimed returns the service that reports the host as unused, or "". It needs
// both an alias to the service and the service's own text, and it only reads the
// answer that probing received anyway.
func unclaimed(status int, body []byte, cname []string) string {
	if status < 400 || status > 499 || len(cname) == 0 {
		return ""
	}
	text := bytes.ReplaceAll(bytes.ToLower(body), []byte("&#x27;"), []byte("'"))
	for _, h := range hostings {
		to := func(target string) bool {
			return slices.ContainsFunc(h.targets, func(end string) bool {
				return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(target, ".")), end)
			})
		}
		if slices.ContainsFunc(cname, to) && slices.ContainsFunc(h.marks, func(m string) bool { return bytes.Contains(text, []byte(m)) }) {
			return h.name
		}
	}
	return ""
}
