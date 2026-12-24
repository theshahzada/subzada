package source

import (
	"net/http"
	"testing"
)

// Requests carry API keys, which must stay with the service and encrypted.
func TestRedirectsThatCouldLeakKeys(t *testing.T) {
	check := NewHTTPClient(nil).CheckRedirect
	req := func(u string) *http.Request { r, _ := http.NewRequest(http.MethodGet, u, nil); return r }
	from := []*http.Request{req("https://api.example.com/a")}
	for u, follow := range map[string]bool{"https://api.example.com/b": true, "https://www.api.example.com/b": true,
		"http://api.example.com/b": false, "https://evil.example.net/": false, "https://api.example.com.evil.example/": false} {
		if err := check(req(u), from); (err == nil) != follow {
			t.Errorf("%s: %v", u, err)
		}
	}
}
