package source

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestInternetDB(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/192.0.2.1":
			fmt.Fprint(w, `{"ip":"192.0.2.1","hostnames":["a.example.com","other.net"],"ports":[443]}`)
		case "/192.0.2.2":
			http.Error(w, `{"detail":"No information available"}`, http.StatusNotFound)
		default:
			http.Error(w, "slow down", http.StatusTooManyRequests)
		}
	}))
	defer srv.Close()
	ask := InternetDB(srv.Client(), srv.URL, "test")
	if got, err := ask(t.Context(), "192.0.2.1"); err != nil || !slices.Equal(got, []string{"a.example.com", "other.net"}) {
		t.Errorf("%v %v", got, err)
	}
	if got, err := ask(t.Context(), "192.0.2.2"); err != nil || got != nil {
		t.Errorf("unknown address: %v %v", got, err)
	}
	if _, err := ask(t.Context(), "192.0.2.3"); err == nil {
		t.Error("a refusal must be an error")
	}
	if _, err := ask(t.Context(), "not-an-ip/../x"); err == nil {
		t.Error("only addresses may be asked for")
	}
}
