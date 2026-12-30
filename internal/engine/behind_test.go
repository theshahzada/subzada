package engine

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/probe"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/testdns"
)

// Behind a wildcard, only the web server knows which names are real.
func TestSiteOfItsOwnTellsAHostFromTheWildcard(t *testing.T) {
	const zone = zoneText + "*.apps.example.com. A 127.0.0.1\n"

	for _, random := range []bool{false, true} {
		web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host, _, _ := strings.Cut(r.Host, ":")
			switch {
			case random:

				fmt.Fprintf(w, "<title>%d</title>", time.Now().UnixNano())
			case host == "billing.apps.example.com":
				fmt.Fprint(w, "<title>Billing</title>log in here")
			default:
				w.WriteHeader(http.StatusNotFound)
				fmt.Fprintf(w, "<title>No such app</title>%s", host)
			}
		}))
		defer web.Close()
		_, port, _ := net.SplitHostPort(web.Listener.Addr().String())
		n, _ := strconv.Atoi(port)
		for _, probing := range []bool{true, false} {
			e := newEngine(t, func(o *config.Options) { o.Probe = probing }, src("one", source.PDNS, "billing.apps.example.com", "old.apps.example.com"))
			e.ask(t, testdns.Start(t, zone), testdns.Start(t, zone))
			e.Prober = probe.New(probe.Config{Private: true, Ports: []int{n}, Timeout: 2 * time.Second})
			defer e.Prober.Close()
			r := e.scan(t)
			h := find(r, "billing.apps.example.com")
			if got, want := h != nil, probing && !random; got != want {
				t.Errorf("probing %v, random %v: reported %v, want %v", probing, random, got, want)
			}
			if h != nil && (h.Confidence != model.Likely || !strings.Contains(h.Basis, "site of its own")) {
				t.Errorf("%s: %s", h.Confidence, h.Basis)
			}
			if find(r, "old.apps.example.com") != nil {
				t.Error("a name that nobody serves was reported")
			}
		}
	}

}
