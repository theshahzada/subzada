// Package output renders scan results.
package output

import (
	"cmp"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

// Formats lists the supported format names.
var Formats = []string{"txt", "json", "jsonl", "csv", "md", "html", "urls"}

// Extension maps a file extension to a format, or returns "".
func Extension(ext string) string {
	switch ext = strings.ToLower(strings.TrimPrefix(ext, ".")); ext {
	case "ndjson":
		return "jsonl"
	case "markdown":
		return "md"
	case "htm":
		return "html"
	default:
		if slices.Contains(Formats, ext) {
			return ext
		}
	}
	return ""
}

// Write renders results to w. Only reportable hosts are included. dir is the
// directory that the output will be stored in; links to screenshots are
// relative to it.
func Write(w io.Writer, format string, results []*model.Result, dir string) error {
	switch format {
	case "txt":
		return lines(w, results, func(h *model.Host) []string { return []string{h.Name} })
	case "urls":
		return lines(w, results, func(h *model.Host) []string {
			var l []string
			for _, p := range h.HTTP {
				l = append(l, strings.TrimSuffix(p.URL, "/"))
			}
			return l
		})
	case "json":
		return writeJSON(w, results)
	case "jsonl":
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		for _, r := range results {
			for _, h := range r.Hosts {
				if err := enc.Encode(struct {
					Domain string `json:"domain"`
					*model.Host
				}{r.Domain, h}); err != nil {
					return err
				}
			}
		}
		return nil
	case "csv":
		return writeCSV(w, results)
	case "md":
		return writeMarkdown(w, results)
	case "html":
		return writeHTML(w, results, dir)
	}
	return fmt.Errorf("unknown format %q: use one of %s", format, strings.Join(Formats, ", "))
}

// writeJSON writes one object, scan by scan and host by host.
func writeJSON(w io.Writer, results []*model.Result) error {
	end := "\n  ]"
	if len(results) == 0 {
		end = "]"
	}
	if _, err := fmt.Fprintf(w, "{\n  \"schema\": %d,\n  \"scans\": [", model.SchemaVersion); err != nil {
		return err
	}
	for i, r := range results {
		sep := "\n    "
		if i > 0 {
			sep = ",\n    "
		}
		if _, err := io.WriteString(w, sep); err != nil {
			return err
		}
		if err := r.WriteJSON(w, "    ", "  ", false); err != nil {
			return err
		}
	}
	_, err := io.WriteString(w, end+"\n}\n")
	return err
}

func lines(w io.Writer, results []*model.Result, f func(*model.Host) []string) error {
	for _, r := range results {
		for _, h := range r.Hosts {
			for _, l := range f(h) {
				if _, err := fmt.Fprintln(w, l); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// Primary returns the most telling probe result of a host: an HTTPS service if
// there is one, otherwise the first.
func Primary(h *model.Host) *model.HTTP {
	for i := range h.HTTP {
		if strings.HasPrefix(h.HTTP[i].URL, "https://") {
			return &h.HTTP[i]
		}
	}
	if len(h.HTTP) > 0 {
		return &h.HTTP[0]
	}
	return nil
}

func writeCSV(w io.Writer, results []*model.Result) error {
	c := csv.NewWriter(w)
	_ = c.Write([]string{"domain", "host", "status", "priority", "score", "new", "a", "aaaa", "cname", "url", "status_code",
		"title", "server", "tech", "cdn", "tls_issuer", "tls_not_after", "sources", "reasons", "hosting", "asn", "confidence", "confidence_reason"})
	for _, r := range results {
		for _, h := range r.Hosts {
			row := []string{r.Domain, h.Name, string(h.Status), h.Priority, strconv.Itoa(h.Score), strconv.FormatBool(h.New),
				strings.Join(h.A, " "), strings.Join(h.AAAA, " "), strings.Join(h.CNAME, " "), "", "", "", "", "", "", "", "",
				strings.Join(h.Sources, " "), strings.Join(h.Reasons, "; "), h.Hosting, asns(h), h.Confidence, h.Basis}
			if p := Primary(h); p != nil {
				copy(row[9:], []string{p.URL, strconv.Itoa(p.StatusCode), p.Title, p.Server, strings.Join(p.Tech, "; "), p.CDN})
				if p.TLS != nil {
					row[15], row[16] = p.TLS.Issuer, p.TLS.NotAfter.Format(time.DateOnly)
				}
			}
			for i, v := range row {
				row[i] = defuse(v)
			}
			_ = c.Write(row)
		}
	}
	c.Flush()
	return c.Error()
}

func asns(h *model.Host) string {
	var l []string
	for _, n := range h.Networks {
		if a := "AS" + strconv.Itoa(n.ASN); !slices.Contains(l, a) {
			l = append(l, a)
		}
	}
	return strings.Join(l, " ")
}

// defuse stops spreadsheet programs from running a cell as a formula. Titles
// and headers are controlled by the scanned hosts.
func defuse(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func writeMarkdown(w io.Writer, results []*model.Result) error {
	var b strings.Builder
	cell := strings.NewReplacer("|", `\|`, "\n", " ", "<", "&lt;", "`", "'", "[", `\[`)
	for _, r := range results {
		s := r.Stats
		live, web := "DNS not checked", "web services not checked"
		if r.HasMode("resolve") {
			live = fmt.Sprintf("%d live", s.Live)
		}
		if r.HasMode("probe") {
			web = fmt.Sprintf("%d with a web service", s.HTTPLive)
		}
		fmt.Fprintf(&b, "# %s\n\nScanned %s with %s. %d hosts reported, %s, %s.\n\n",
			r.Domain, r.Started.UTC().Format("2006-01-02 15:04 UTC"), r.Tool, s.Reported, live, web)
		if c := r.Coverage; c != nil {
			fmt.Fprintf(&b, "Data sources named %d existing hosts. Their overlap suggests at least %d in total.\n\n", c.Observed, c.Estimated)
		}
		if r.Partial {
			b.WriteString("**This scan was interrupted, so the results are incomplete.**\n\n")
		}
		if len(r.Changes) > 0 {
			fmt.Fprintf(&b, "## Changes since %s\n\n| Change | Host | Detail |\n|---|---|---|\n", r.Baseline.UTC().Format("2006-01-02 15:04 UTC"))
			for _, c := range r.Changes {
				fmt.Fprintf(&b, "| %s | %s | %s |\n", c.Kind, c.Host, cell.Replace(ChangeDetail(c)))
			}
			b.WriteString("\n")
		}
		if len(r.Insights) > 0 {
			b.WriteString("## Worth a look\n\n")
			for _, x := range r.Insights {
				fmt.Fprintf(&b, "- %s: %s\n", strings.Join(x.Hosts, ", "), cell.Replace(x.Text))
			}
			b.WriteString("\n")
		}
		if len(r.VHosts) > 0 {
			b.WriteString("## Sites without DNS\n\n| Name | Server | Web | Title |\n|---|---|---|---|\n")
			for _, v := range r.VHosts {
				fmt.Fprintf(&b, "| %s | %s | %d | %s |\n", v.URL, v.IP, v.StatusCode, cell.Replace(v.Title))
			}
			b.WriteString("\n")
		}
		if len(r.Storage) > 0 {
			b.WriteString("## Cloud storage in use\n\n| Provider | Name | Access | Used by |\n|---|---|---|---|\n")
			for _, x := range r.Storage {
				fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", x.Provider, x.Name, cmp.Or(x.Access, "not checked"), strings.Join(x.Hosts, ", "))
			}
			b.WriteString("\n")
		}
		if len(r.Related) > 0 {
			b.WriteString("## Other domains on the same certificates\n\nNot scanned. A shared certificate suggests the same owner, but does not prove it.\n\n")
			for _, x := range r.Related {
				fmt.Fprintf(&b, "- %s (%s)\n", x.Domain, strings.Join(x.Hosts, ", "))
			}
			b.WriteString("\n")
		}
		b.WriteString("## Hosts\n\n| Priority | Host | Address | Web | Title | Technology | Why |\n|---|---|---|---|---|---|---|\n")
		for _, h := range r.Hosts {
			addr := strings.Join(h.A, " ")
			if len(h.CNAME) > 0 {
				addr = h.CNAME[len(h.CNAME)-1]
			}
			web, title, tech := "", "", ""
			if p := Primary(h); p != nil {
				web, title, tech = strconv.Itoa(p.StatusCode), p.Title, strings.Join(p.Tech, ", ")
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n", h.Priority, h.Name, addr, web,
				cell.Replace(title), cell.Replace(tech), cell.Replace(strings.Join(h.Reasons, "; ")))
		}
		b.WriteString("\n## Sources\n\n| Source | Result | Names | Only here | Live | Time |\n|---|---|---|---|---|---|\n")
		for _, x := range r.Sources {
			res := x.Status
			if x.Reason != "" {
				res += ": " + x.Reason
			}
			fmt.Fprintf(&b, "| %s | %s | %d | %d | %d | %.1fs |\n", x.Name, cell.Replace(res), x.Names, x.Unique, x.Live, float64(x.Millis)/1000)
		}
		b.WriteString("\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// ChangeDetail describes a change on one line.
func ChangeDetail(c model.Change) string {
	switch c.Kind {
	case "new":
		return c.After
	case "removed":
		return "was " + c.Before
	}
	show := func(s string) string {
		if s == "" {
			return "(none)"
		}
		return s
	}
	return c.Field + ": " + show(c.Before) + " -> " + show(c.After)
}

// WriteChanges writes the differences between two scans as JSON.
func WriteChanges(w io.Writer, domain string, from, to time.Time, changes []model.Change) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if changes == nil {
		changes = []model.Change{}
	}
	return enc.Encode(struct {
		Domain  string         `json:"domain"`
		From    time.Time      `json:"from"`
		To      time.Time      `json:"to"`
		Changes []model.Change `json:"changes"`
	}{domain, from, to, changes})
}
