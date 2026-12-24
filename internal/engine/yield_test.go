package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/testdns"
)

// inventedKnown are the names that a data source reports in TestGuessingYield.
var inventedKnown = []string{
	"web03", "mail", "api-dev", "shop", "db02.corp", "vpn", "node7.k8s", "portal-eu", "img1", "cache",
}

// inventedHidden exist in DNS only. The zone was written down before the
// guessing was tuned; several names can only be reached through others.
var inventedHidden = []string{
	"web", "web01", "web02", "web04", "web1", "mail2", "mail02", "api", "api-prod", "api-staging",
	"shop-dev", "shop-staging", "shop1", "db01.corp", "db.corp", "db03.corp", "vpn2", "vpn-eu",
	"node6.k8s", "node8.k8s", "node11.k8s", "node15.k8s", "portal", "portal-us", "portal-asia", "img", "img2", "img3",
	"cache01", "cache02", "cache-dev", "mail.lab-staging", "web.lab-staging", "vpn.lab-staging",
	"lab-staging", "lab", "zeppelin", "quokka-77", "x9f3",
}

// TestGuessingYield reports how many hidden names of an invented zone are found
// and what that costs. It guards against changes that make guessing worse.
func TestGuessingYield(t *testing.T) {
	var zone strings.Builder
	zone.WriteString("example.com. SOA ns1.example.com. a.example.com. 1 60 60 60 60\nexample.com. A 192.0.2.1\n")
	var known []string
	for i, n := range append(append([]string{}, inventedKnown...), inventedHidden...) {
		fmt.Fprintf(&zone, "%s.example.com. A 192.0.2.%d\n", n, i+2)
	}
	for _, n := range inventedKnown {
		known = append(known, n+".example.com")
	}
	e := newEngine(t, func(o *config.Options) { o.Brute, o.Permute, o.Recursive = true, true, true }, src("one", source.PDNS, known...))
	e.Words = []string{"www", "mail", "web", "vpn", "lab", "test", "ftp"}
	d := testdns.Start(t, zone.String())
	p, err := resolve.NewPool(resolve.Config{Servers: []string{d.Addr}, Timeout: e.Options.DNSTimeout, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Close)
	e.Pool = p
	r := e.scan(t)
	var missed []string
	for _, n := range inventedHidden {
		if find(r, n+".example.com") == nil {
			missed = append(missed, n)
		}
	}
	found := len(inventedHidden) - len(missed)
	t.Logf("found %d of %d hidden names with %d queries; missed %v", found, len(inventedHidden), r.Stats.DNSQueries, missed)
	if found < minYield {
		t.Errorf("found %d hidden names, want at least %d", found, minYield)
	}
}

const minYield = 30

// A zone that only guessing reveals is searched as well.
func TestRecursionIntoGuessedZones(t *testing.T) {
	e := newEngine(t, func(o *config.Options) { o.Brute, o.Recursive = true, true }, src("one", source.PDNS, "www.example.com"))
	e.Words = []string{"corp", "mail"} // corp itself has no address
	if find(e.scan(t), "mail.corp.example.com") == nil {
		t.Error("mail.corp.example.com was not found")
	}
}

func TestKnownNames(t *testing.T) {
	e := newEngine(t, func(o *config.Options) { o.Permute = true }, src("one", source.PDNS, "www.example.com"))
	e.Known = `{"host":"api-dev.example.com"} dead.example.com, www.example.com x.notexample.com`
	r := e.scan(t)
	if h := find(r, "api-dev.example.com"); h == nil || strings.Join(h.Sources, " ") != srcKnown {
		t.Errorf("imported name: %+v", h)
	}
	if find(r, "api-staging.example.com") == nil {
		t.Error("imported names were not used for guessing")
	}
	if find(r, "dead.example.com") != nil || find(r, "x.notexample.com") != nil {
		t.Error("an imported name was not checked")
	}
}
