package output

import (
	"crypto/sha256"
	_ "embed" // for the report template
	"encoding/base64"
	"fmt"
	"html/template"
	"io"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

var (
	//go:embed report.html
	reportHTML string
	//go:embed report.css
	reportCSS string
	//go:embed report.js
	reportJS string
)

// Titles, headers and records in a report were written by strangers.
// html/template escapes them for their context, and the content security policy
// allows only the script of the report itself, so a hostile page title cannot
// run code in the browser of the person who opens the report.
var report = template.Must(template.New("report").Funcs(template.FuncMap{
	"join":    strings.Join,
	"detail":  ChangeDetail,
	"date":    func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
	"day":     func(t time.Time) string { return t.UTC().Format(time.DateOnly) },
	"seconds": func(ms int64) string { return fmt.Sprintf("%.1fs", float64(ms)/1000) },
}).Parse(reportHTML))

type htmlScan struct {
	*model.Result
	New, High, Medium, Used, Troubled int
	Resolved, Probed                  bool
	Rows                              []htmlRow
	Bars                              []htmlBar
	Unused                            []string
}

type htmlRow struct {
	*model.Host
	Search, Address, URL, Title string
	Code                        int
	Tech                        []string
	Addresses                   []string
	IsDangling                  bool
	Services                    []htmlService
}

type htmlService struct {
	model.HTTP
	Shot template.URL
}

type htmlBar struct {
	model.SourceReport
	Percent int
}

// writeHTML writes a report that needs no other file, except for screenshots,
// which are linked relative to dir.
func writeHTML(w io.Writer, results []*model.Result, dir string) error {
	sum := sha256.Sum256([]byte(reportJS))
	data := struct {
		Title, ScriptHash string
		CSS               template.CSS
		JS                template.JS
		Scans             []htmlScan
	}{"Subzada report", "sha256-" + base64.StdEncoding.EncodeToString(sum[:]), template.CSS(reportCSS), template.JS(reportJS), nil}
	if len(results) == 1 {
		data.Title = results[0].Domain + " - Subzada report"
	}
	for _, r := range results {
		data.Scans = append(data.Scans, newHTMLScan(r, dir))
	}
	return report.Execute(w, data)
}

func newHTMLScan(r *model.Result, dir string) htmlScan {
	s := htmlScan{Result: r, Resolved: r.HasMode("resolve"), Probed: r.HasMode("probe")}
	for _, c := range r.Changes {
		if c.Kind == "new" {
			s.New++
		}
	}
	for _, h := range r.Hosts {
		switch h.Priority {
		case "high":
			s.High++
		case "medium":
			s.Medium++
		}
		row := htmlRow{Host: h, Addresses: slices.Concat(h.A, h.AAAA), IsDangling: h.Status == model.Dangling}
		switch {
		case len(h.CNAME) > 0:
			row.Address = h.CNAME[len(h.CNAME)-1]
		case len(row.Addresses) > 0:
			row.Address = row.Addresses[0]
		}
		words := slices.Concat([]string{h.Name}, h.CNAME, row.Addresses, h.Sources, h.Reasons, []string{h.Hosting, h.Confidence})
		for _, n := range h.Networks {
			words = append(words, n.Name, fmt.Sprintf("AS%d", n.ASN))
		}
		for _, p := range h.HTTP {
			words = append(words, p.Title, p.Server, p.CDN)
			words = append(words, p.Tech...)
			row.Services = append(row.Services, htmlService{p, imageURL(p.Screenshot, dir)})
		}
		if p := Primary(h); p != nil {
			row.URL, row.Title, row.Code, row.Tech = p.URL, p.Title, p.StatusCode, p.Tech
		}
		row.Search = strings.ToLower(strings.Join(words, " "))
		s.Rows = append(s.Rows, row)
	}
	most := 0
	for _, x := range r.Sources {
		most = max(most, x.Names)
	}
	for _, x := range r.Sources {
		switch x.Status {
		case "skipped":
			s.Unused = append(s.Unused, x.Name)
			continue
		case "failed", "partial":
			s.Troubled++
		}
		s.Used++
		b := htmlBar{SourceReport: x}
		if most > 0 {
			b.Percent = 100 * x.Names / most
		}
		s.Bars = append(s.Bars, b)
	}
	slices.SortStableFunc(s.Bars, func(a, b htmlBar) int { return b.Names - a.Names })
	return s
}

// imageURL links a local screenshot. The path comes from Subzada itself.
func imageURL(path, dir string) template.URL {
	if path == "" {
		return ""
	}
	if abs, err := filepath.Abs(dir); err == nil {
		if rel, err := filepath.Rel(abs, path); err == nil {
			return template.URL((&url.URL{Path: "./" + filepath.ToSlash(rel)}).EscapedPath())
		}
	}
	return template.URL((&url.URL{Scheme: "file", Path: "/" + strings.TrimPrefix(filepath.ToSlash(path), "/")}).String())
}
