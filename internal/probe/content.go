package probe

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/theshahzada/subzada/internal/model"
)

// Limits for reading scripts. Bundles are large, and most hosts have few.
const (
	maxScripts      = 10
	scriptBodyLimit = 5 << 20
)

// plain undoes the escapes that hide addresses in scripts and JSON.
var plain = strings.NewReplacer(`\/`, "/", `\u002f`, "/", `\x2f`, "/", "%2f", "/", "%3a", ":", `\u002d`, "-", `\u002e`, ".",
	`\n`, " ", `\r`, " ", `\t`, " ", `\u0022`, " ", `\u0026`, " ", `\u003c`, " ", `\u003e`, " ", `\"`, " ", `\'`, " ")

var hostPattern = regexp.MustCompile(`(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]`)

// mentioned returns the names in scope that text contains.
func (p *Prober) mentioned(text string) []string {
	if p.cfg.InScope == nil {
		return nil
	}
	set := map[string]bool{}
	for _, h := range hostPattern.FindAllString(text, -1) {
		if !set[h] && p.cfg.InScope(h) {
			set[h] = true
		}
	}
	return sorted(set)
}

func sorted(set map[string]bool) []string {
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// textual reports whether a response can contain readable addresses.
func textual(contentType string) bool {
	ct := strings.ToLower(contentType)
	return ct == "" || slices.ContainsFunc([]string{"text", "script", "json", "xml"}, func(s string) bool { return strings.Contains(ct, s) })
}

// page collects what the content of a response refers to.
func (p *Prober) page(at *url.URL, body []byte, contentType string, doc document) model.Page {
	var g model.Page
	if !textual(contentType) {
		return g
	}
	text := plain.Replace(strings.ToLower(string(body)))
	g.Hosts, g.Storage = p.mentioned(text), FindStorage(text)
	for _, src := range doc.sources {
		// Scripts of others are not read: they say nothing about the target.
		if u, err := at.Parse(src); err == nil && p.follow(at, u) {
			u.Fragment = ""
			g.Scripts = append(g.Scripts, u.String())
		}
	}
	return g
}

// readScripts reads the scripts of the services of one host, each once.
func (p *Prober) readScripts(ctx context.Context, found []model.HTTP) {
	seen := map[string]bool{}
	for i := range found {
		g := &found[i].Page
		for _, s := range g.Scripts {
			_, key, _ := strings.Cut(s, "://") // http and https deliver the same file
			if seen[key] || len(seen) >= maxScripts || ctx.Err() != nil {
				continue
			}
			seen[key] = true
			var scratch model.HTTP
			resp, body, err := p.fetch(ctx, s, &scratch, scriptBodyLimit)
			if err != nil || resp.StatusCode != http.StatusOK || !textual(resp.Header.Get("Content-Type")) {
				continue
			}
			text := plain.Replace(strings.ToLower(string(body)))
			g.ScriptHosts = append(g.ScriptHosts, p.mentioned(text)...)
			g.Storage = append(g.Storage, FindStorage(text)...)
		}
	}
}
