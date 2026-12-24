package probe

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
)

func TestPagesAndScripts(t *testing.T) {
	reads := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads[r.URL.Path]++
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<a href="https://Blog.example.com/x">x</a> <a href="https://www.example.org">y</a>
				<script src="/App.js#x"></script><script src="/App.js"></script><script src="https://cdn.example.net/lib.js"></script>
				<img src="https://acme-img.s3.eu-west-1.amazonaws.com/a.png">`)
		case "/App.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `a="https:\/\/api-internal.example.com\/v1";b="https:\u002F\u002Fpay.example.com";c="line\nwss.example.com";
				d="https%3A%2F%2Fsso.example.com%2Flogin";e="notexample.com";f="https:\/\/storage.googleapis.com\/acme-up\/x"`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	port := portOf(t, srv.URL)
	in := func(h string) bool { return h == "example.com" || names.Under(h, "example.com") }
	p := New(Config{Ports: []int{port}, Private: true, Scripts: true, InScope: in, Timeout: 2 * time.Second})
	defer p.Close()
	got := p.Host(t.Context(), "www.example.com", []string{"127.0.0.1"}, nil)
	if len(got) != 1 {
		t.Fatal(got)
	}
	g := got[0].Page
	if !slices.Equal(g.Hosts, []string{"blog.example.com"}) {
		t.Errorf("page: %v", g.Hosts)
	}
	if want := []string{"api-internal.example.com", "pay.example.com", "sso.example.com", "wss.example.com"}; !slices.Equal(g.ScriptHosts, want) {
		t.Errorf("scripts: %v", g.ScriptHosts)
	}
	if reads["/App.js"] != 1 || len(g.Storage) != 2 {
		t.Errorf("read %v, storage %+v", reads, g.Storage)
	}
	p2 := New(Config{Ports: []int{port}, Private: true, InScope: in})
	defer p2.Close()
	p2.Host(t.Context(), "www.example.com", []string{"127.0.0.1"}, nil)
	if reads["/App.js"] != 1 {
		t.Error("scripts were read without being asked for")
	}
}

func TestFindStorage(t *testing.T) {
	for text, want := range map[string]string{
		"https://acme.s3.amazonaws.com/x":                         "Amazon S3 acme https://s3.amazonaws.com/acme",
		"my.acme.s3-website.us-east-2.amazonaws.com":              "Amazon S3 my.acme https://s3.amazonaws.com/my.acme",
		"//acme.s3-website-us-east-1.amazonaws.com":               "Amazon S3 acme https://s3.amazonaws.com/acme",
		"//acme.s3.dualstack.eu-west-1.amazonaws.com":             "Amazon S3 acme https://s3.amazonaws.com/acme",
		"//s3.eu-west-1.amazonaws.com/acme/file":                  "Amazon S3 acme https://s3.amazonaws.com/acme",
		"//s3-us-west-2.amazonaws.com/acme":                       "Amazon S3 acme https://s3.amazonaws.com/acme",
		"//storage.googleapis.com/acme_1/x":                       "Google Cloud Storage acme_1 https://storage.googleapis.com/acme_1",
		"//acme.storage.googleapis.com/x":                         "Google Cloud Storage acme https://storage.googleapis.com/acme",
		"//acme1.blob.core.windows.net/files/a.pdf":               "Azure Blob Storage acme1/files https://acme1.blob.core.windows.net/files",
		"acme1.blob.core.windows.net":                             "Azure Blob Storage acme1 https://acme1.blob.core.windows.net",
		"//acme.fra1.cdn.digitaloceanspaces.com":                  "DigitalOcean Spaces acme https://acme.fra1.digitaloceanspaces.com",
		"//storage.googleapis.com/storage/v1/b":                   "",
		"ec2-1-2-3-4.compute.amazonaws.com and s3.amazonaws.com ": "",
	} {
		got := ""
		for _, s := range FindStorage(text) {
			got += s.Provider + " " + s.Name + " " + s.URL
		}
		if got != want {
			t.Errorf("%s: %q", text, got)
		}
	}
}

type answers func(*http.Request) (int, string, string)

func (f answers) RoundTrip(r *http.Request) (*http.Response, error) {
	code, body, region := f(r)
	h := http.Header{}
	h.Set("X-Amz-Bucket-Region", region)
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestStorageAccess(t *testing.T) {
	p := New(Config{Headers: map[string]string{"Authorization": "secret"}})
	s3 := FindStorage("acme.s3.amazonaws.com")[0]
	az := FindStorage("acme1.blob.core.windows.net/files/")[0]
	for _, c := range []struct {
		s    model.Storage
		code int
		body string
		want string
	}{
		{s3, 200, `<ListBucketResult xmlns="x">`, "listable"}, {s3, 200, "<html>welcome", "unknown"},
		{s3, 403, "<Code>AccessDenied</Code>", "private"}, {s3, 404, "<Code>NoSuchBucket</Code>", "missing"},
		{s3, 404, "gone", "unknown"}, {s3, 503, "", "unknown"},
		{az, 200, `<EnumerationResults>`, "listable"}, {az, 404, "<Code>ResourceNotFound</Code>", "unknown"},
	} {
		p.cloud.Transport = answers(func(r *http.Request) (int, string, string) {
			if r.Header.Get("Authorization") != "" {
				t.Error("the user's headers were sent to a provider")
			}
			return c.code, c.body, ""
		})
		if got := p.Access(t.Context(), c.s); got != c.want {
			t.Errorf("%s %d %s: %s, want %s", c.s.Provider, c.code, c.body, got, c.want)
		}
	}
	var asked []string
	region := "eu-west-1"
	p.cloud.Transport = answers(func(r *http.Request) (int, string, string) {
		asked = append(asked, r.URL.Host)
		if len(asked) == 1 {
			return 301, "<Code>PermanentRedirect</Code>", region
		}
		return 403, "", ""
	})
	if got := p.Access(t.Context(), s3); got != "private" || !slices.Equal(asked, []string{"s3.amazonaws.com", "s3.eu-west-1.amazonaws.com"}) {
		t.Errorf("another region: %s, asked %v", got, asked)
	}
	asked, region = nil, "evil.example/x?"
	if got := p.Access(t.Context(), s3); got != "unknown" || len(asked) != 1 {
		t.Errorf("a region that is no region was used: %s, %v", got, asked)
	}
}

// TestRealProviders checks what the providers really send. It uses public
// research data and names that nobody has. Run it with SUBZADA_LIVE=1.
func TestRealProviders(t *testing.T) {
	if os.Getenv("SUBZADA_LIVE") == "" {
		t.Skip("needs the internet")
	}
	p := New(Config{Agent: "subzada-test", Timeout: 15 * time.Second})
	defer p.Close()
	for ref, want := range map[string]string{
		"noaa-ghcn-pds.s3.amazonaws.com":                        "listable",
		"sentinel-cogs.s3.us-west-2.amazonaws.com":              "listable",
		"zq7-nobody-has-this-81723.s3.amazonaws.com":            "missing",
		"storage.googleapis.com/gcp-public-data-landsat":        "listable",
		"storage.googleapis.com/zq7-nobody-has-this-81723":      "missing",
		"zq7nobodyhasthis81723.blob.core.windows.net":           "missing",
		"zq7-nobody-has-this-81723.fra1.digitaloceanspaces.com": "missing",
	} {
		if got := p.Access(t.Context(), FindStorage(ref)[0]); got != want {
			t.Errorf("%s: %s, want %s", ref, got, want)
		}
	}
}
