package probe

import "testing"

func TestUnclaimed(t *testing.T) {
	const github = "<p><strong>There isn't a GitHub Pages site here.</strong></p>"
	for _, c := range []struct {
		why    string
		status int
		body   string
		cname  []string
		want   string
	}{
		{"unused address", 404, github, []string{"someone.github.io."}, "GitHub Pages"},
		{"alias chain", 404, "<Error><Code>NoSuchBucket</Code>", []string{"files.example.com", "files.example.com.s3.amazonaws.com"}, "Amazon S3"},
		{"escaped quote", 404, "There&#x27;s no Canny workspace at this address.", []string{"x.canny.io"}, "Canny"},
		{"the text without the alias", 404, github, []string{"www.example.net"}, ""},
		{"no alias at all", 404, github, nil, ""},
		{"a site that quotes the text", 200, github, []string{"someone.github.io"}, ""},
		{"an ordinary missing page", 404, "<title>Page not found</title>", []string{"someone.github.io"}, ""},
		{"a look-alike target", 404, github, []string{"evilgithub.io"}, ""},
	} {
		if got := unclaimed(c.status, []byte(c.body), c.cname); got != c.want {
			t.Errorf("%s: got %q, want %q", c.why, got, c.want)
		}
	}
}
