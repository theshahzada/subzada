package probe

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Pages are written by strangers.
func FuzzPage(f *testing.F) {
	f.Add([]byte("<title>a</title><script src=/x.js></script><link rel=icon href=//x/y>"), "text/html")
	f.Add([]byte("<svg><title>no</title></svg><title>\x00\xff"), "text/html; charset=utf-16")
	f.Add([]byte("<base href='http://[::1'><script>var a='https://b.example.com'</script>"), "")
	f.Fuzz(func(t *testing.T, body []byte, contentType string) {
		d := parseHTML(body, contentType)
		if !utf8.ValidString(d.title) {
			t.Errorf("the title %q is not valid text", d.title)
		}
		if strings.ContainsAny(d.title, "\n\r") {
			t.Errorf("the title %q has several lines", d.title)
		}
	})
}
