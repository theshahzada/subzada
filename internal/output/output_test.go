package output

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/html"

	"github.com/theshahzada/subzada/internal/model"
)

const hostile = `<script>alert(1)</script>"><img src=x onerror=alert(2)>`

// reportDir is an absolute path in the style of the system.
var reportDir, _ = filepath.Abs("out")

func sample() []*model.Result {
	at := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	icon := int32(-5)
	return []*model.Result{{
		Schema: 1, Tool: "subzada test", Domain: "example.com", Started: at, Modes: []string{"passive", "resolve", "probe"}, Baseline: &at,
		Stats: model.Stats{Reported: 3, Live: 2, Dangling: 1, HTTPLive: 1, DurationMS: 1500},
		Hosts: []*model.Host{
			{Name: "admin.example.com", Status: model.Live, A: []string{"192.0.2.1"}, Sources: []string{"crtsh"}, Score: 60, Priority: "high",
				Reasons: []string{"administration name"}, New: true, FirstSeen: at,
				HTTP: []model.HTTP{
					{URL: "http://admin.example.com/", StatusCode: 301},
					{URL: "https://admin.example.com/", StatusCode: 200, Title: hostile, Server: "=cmd|calc", Tech: []string{"nginx"}, FaviconHash: &icon,
						Screenshot: filepath.Join(reportDir, "shots", "a b.png"), TLS: &model.TLS{Issuer: "R3", NotAfter: at, Expired: true}}}},
			{Name: "old.example.com", Status: model.Dangling, CNAME: []string{"gone.example.net"}, Sources: []string{"wayback"}, Score: 50, Priority: "high", FirstSeen: at},
			{Name: "www.example.com", Status: model.Live, A: []string{"192.0.2.2"}, Sources: []string{"crtsh", "wayback"}, Priority: "low", FirstSeen: at},
		},
		Sources: []model.SourceReport{{Name: "crtsh", Status: "ok", Names: 2, Unique: 1, Live: 2, Millis: 900}, {Name: "wayback", Status: "failed", Reason: "a|b"},
			{Name: "shodan", Status: "skipped", Reason: "no API key"}},
		Changes: []model.Change{{Kind: "new", Host: "admin.example.com", After: "192.0.2.1"}, {Kind: "changed", Host: "www.example.com", Field: "title", Before: "", After: hostile}},
	}}
}

func render(t *testing.T, format string) string {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, format, sample(), reportDir); err != nil {
		t.Fatalf("%s: %v", format, err)
	}
	return b.String()
}

func TestTextFormats(t *testing.T) {
	if got := render(t, "txt"); got != "admin.example.com\nold.example.com\nwww.example.com\n" {
		t.Errorf("txt: %q", got)
	}
	if got := render(t, "urls"); got != "http://admin.example.com\nhttps://admin.example.com\n" {
		t.Errorf("urls: %q", got)
	}
}

func TestJSONFormats(t *testing.T) {
	var doc struct {
		Schema int
		Scans  []model.Result
	}
	if err := json.Unmarshal([]byte(render(t, "json")), &doc); err != nil || doc.Schema != 1 || len(doc.Scans[0].Hosts) != 3 {
		t.Errorf("%+v, %v", doc, err)
	}
	lines := strings.Split(strings.TrimSpace(render(t, "jsonl")), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines", len(lines))
	}
	var h struct{ Domain, Host, Status string }
	if err := json.Unmarshal([]byte(lines[1]), &h); err != nil || h.Domain != "example.com" || h.Host != "old.example.com" || h.Status != "dangling" {
		t.Errorf("%+v, %v", h, err)
	}
}

func TestCSV(t *testing.T) {
	rows, err := csv.NewReader(strings.NewReader(render(t, "csv"))).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	col := func(row int, name string) string { return rows[row][slices.Index(rows[0], name)] }
	if col(1, "url") != "https://admin.example.com/" || col(1, "status_code") != "200" || col(1, "title") != hostile {
		t.Errorf("%q", rows[1])
	}
	if got := col(1, "server"); got != "'=cmd|calc" {
		t.Errorf("a formula was not defused: %q", got)
	}
	if col(2, "cname") != "gone.example.net" || col(2, "url") != "" {
		t.Errorf("%q", rows[2])
	}
}

func TestMarkdown(t *testing.T) {
	got := render(t, "md")
	if strings.Contains(got, "<script") || strings.Contains(got, "<img") {
		t.Error("markup from a page title was not escaped")
	}
	if !strings.Contains(got, `failed: a\|b`) || !strings.Contains(got, "| high | old.example.com | gone.example.net |") {
		t.Errorf("%s", got)
	}
}

func TestHTMLReport(t *testing.T) {
	got := render(t, "html")
	doc, err := html.Parse(strings.NewReader(got))
	if err != nil {
		t.Fatal(err)
	}
	count := map[string]int{}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			count[n.Data]++
			for _, a := range n.Attr {
				if strings.HasPrefix(a.Key, "on") {
					t.Errorf("<%s> has the event handler %s", n.Data, a.Key)
				}
				if (a.Key == "src" || a.Key == "href") && n.Data != "a" && strings.Contains(a.Val, "//") {
					t.Errorf("the report loads %s", a.Val)
				}
				if n.Data == "img" && a.Key == "src" && a.Val != "./shots/a%20b.png" {
					t.Errorf("the screenshot is linked as %s", a.Val)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if count["script"] != 1 || count["img"] != 1 {
		t.Errorf("%d scripts and %d images; want one of each", count["script"], count["img"])
	}
	for _, want := range []string{"Changes since", "dangling alias", "1 new since", "Not used: shodan", "sha256-", "<strong>expired</strong>"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing", want)
		}
	}
	if strings.Contains(got, "ZgotmplZ") {
		t.Error("the template engine rejected a value")
	}
	var b bytes.Buffer
	if err := Write(&b, "html", []*model.Result{{Domain: "empty.example"}}, "."); err != nil || !strings.Contains(b.String(), "No hosts were found") {
		t.Errorf("empty result: %v", err)
	}
}

func TestExtensionAndUnknownFormat(t *testing.T) {
	for in, want := range map[string]string{".JSON": "json", "ndjson": "jsonl", ".markdown": "md", ".htm": "html", ".exe": "", "": ""} {
		if got := Extension(in); got != want {
			t.Errorf("Extension(%q) = %q", in, got)
		}
	}
	if err := Write(&bytes.Buffer{}, "xml", nil, "."); err == nil {
		t.Error("an unknown format was accepted")
	}
}

func TestStorageAndRelatedDomains(t *testing.T) {
	r := &model.Result{Domain: "example.com",
		Storage: []model.Storage{{Provider: "Amazon S3", Name: "acme-img", Access: "missing", Hosts: []string{"www.example.com"}}, {Provider: "Amazon S3", Name: "acme-two"}},
		Related: []model.Related{{Domain: "example.net", Hosts: []string{"www.example.com"}}}}
	for _, f := range []string{"md", "html", "json"} {
		var b strings.Builder
		if err := Write(&b, f, []*model.Result{r}, ""); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"acme-img", "missing", "example.net"} {
			if !strings.Contains(b.String(), want) {
				t.Errorf("%s lacks %s", f, want)
			}
		}
		if f != "json" && !strings.Contains(b.String(), "not checked") {
			t.Errorf("%s does not say what was not checked", f)
		}
	}
}

func TestJSONIsWhatTheEncoderWrites(t *testing.T) {
	a := &model.Result{Domain: "example.com", Hosts: []*model.Host{{Name: "a.example.com"}, {Name: "b.example.com"}}}
	b := &model.Result{Domain: "example.org", Hosts: []*model.Host{}}
	for _, l := range [][]*model.Result{{a, b}, {a}, {}} {
		var got, want bytes.Buffer
		if err := Write(&got, "json", l, "."); err != nil {
			t.Fatal(err)
		}
		enc := json.NewEncoder(&want)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(struct {
			Schema int             `json:"schema"`
			Scans  []*model.Result `json:"scans"`
		}{model.SchemaVersion, l}); err != nil {
			t.Fatal(err)
		}
		if got.String() != want.String() {
			t.Errorf("%s\nwant\n%s", got.String(), want.String())
		}
	}
}
