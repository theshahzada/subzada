package resolve

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/testdns"
)

func TestMailPolicy(t *testing.T) {
	d := testdns.Start(t, `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
example.com. TXT "v=spf1 include:_spf.example.com include:_spf.google.com -all"
example.com. TXT "google-site-verification=abc"
_spf.example.com. TXT "v=spf1 a:out1.example.com redirect=_spf2.example.com"
_spf2.example.com. TXT "v=spf1 mx:out2.example.com include:_spf.example.com ~all"
_dmarc.example.com. TXT "v=DMARC1; p=reject; rua=mailto:d@reports.example.com"
_mta-sts.example.com. TXT "v=STSv1; id=20261225"
`)
	p, err := NewPool(Config{Servers: []string{d.Addr}, Timeout: time.Second, Retries: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	texts, hosts := p.MailPolicy(t.Context(), "example.com")
	var found []string
	for _, x := range texts {
		found = append(found, names.Extract(x, "example.com")...)
	}
	for _, want := range []string{"out1.example.com", "out2.example.com", "reports.example.com"} {
		if !slices.Contains(found, want) {
			t.Errorf("%s missing from %v", want, found)
		}
	}
	if !slices.Equal(hosts, []string{"mta-sts.example.com"}) {
		t.Errorf("policy host: %v", hosts)
	}
	for _, x := range texts {
		if strings.Contains(x, "site-verification") {
			t.Errorf("not a mail policy: %q", x)
		}
	}
	// The include loop ends, and outside includes are not followed.
	if n := d.Queries.Load(); n > 12 {
		t.Errorf("%d queries", n)
	}
}
