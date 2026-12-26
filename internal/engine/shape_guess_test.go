package engine

import (
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/testdns"
)

const shapeZoneText = `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
example.com. A 127.0.0.1
unit9.example.com. A 127.0.0.1
login.unit9.example.com. A 127.0.0.1
www.cust-q7.example.com. A 127.0.0.1
cust-q7.example.com. A 127.0.0.1
`

func TestLevelsAndWWWOfKnownHosts(t *testing.T) {
	o := config.Default()
	o.DNSRate, o.DNSWorkers, o.DNSTimeout = 0, 20, 300*time.Millisecond
	o.Brute, o.Permute = true, true
	known := src("ct", "ct", "login.unit9.example.com", "cust-q7.example.com")
	r, err := source.NewRunner(source.RunnerConfig{Sources: []source.Source{known}, All: true})
	if err != nil {
		t.Fatal(err)
	}
	d := testdns.Start(t, shapeZoneText)
	pool, err := resolve.NewPool(resolve.Config{Servers: []string{d.Addr}, Timeout: o.DNSTimeout, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	e := &Engine{Version: "test", Options: o, Runner: r, Observer: &recorder{}, Pool: pool,
		Words: []string{"nothing"}}
	res, err := e.Scan(t.Context(), "example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"unit9.example.com", "www.cust-q7.example.com"} {
		if h := find(res, want); h == nil || !h.Status.Exists() {
			t.Errorf("%s not found: %v", want, hostNames(res))
		}
	}
}
