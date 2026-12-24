package insight

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

func web(title string, change ...func(*model.HTTP)) []model.HTTP {
	p := model.HTTP{StatusCode: 200, Title: title}
	for _, c := range change {
		c(&p)
	}
	return []model.HTTP{p}
}

func hosts(l []model.Insight, kind string) string {
	var out []string
	for _, x := range l {
		if x.Kind == kind {
			out = append(out, strings.Join(x.Hosts, " "))
		}
	}
	return strings.Join(out, " / ")
}

func TestAnalyze(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	icon := int32(7)
	until := func(days int) func(*model.HTTP) {
		return func(p *model.HTTP) { p.TLS = &model.TLS{NotAfter: now.AddDate(0, 0, days)} }
	}
	withIcon := func(p *model.HTTP) { p.FaviconHash = &icon }
	h := func(name string, http []model.HTTP) *model.Host {
		return &model.Host{Name: name + ".example.com", Status: model.Live, A: []string{"192.0.2.1"}, HTTP: http}
	}
	r := &model.Result{Domain: "example.com", Started: now, Baseline: &now, Hosts: []*model.Host{
		h("www", web("Example shop", until(200))), h("dev", web("Example shop", until(-1))), h("staging-pay", web("Payments", until(3))), h("pay", web("Payments")),
		h("test", web("Something else")), h("beta", nil),
		h("n1", web("Node", withIcon)), h("n2", web("Node", withIcon)), h("n3", web("Node", withIcon)), h("n4", web("Other", withIcon)),
		{Name: "old.example.com", Status: model.Dangling, CNAME: []string{"gone.example.net"}},
		{Name: "db.example.com", Status: model.Live, A: []string{"10.0.0.1"}},
	}, VHosts: []model.VHost{{Name: "x.example.com"}, {Name: "x.example.com"}}}
	r.Hosts[4].New, r.Hosts[5].New = true, true
	got := Analyze(r)
	for kind, want := range map[string]string{
		"takeover": "old.example.com", "copy": "dev.example.com staging-pay.example.com", "certificate": "dev.example.com / staging-pay.example.com",
		"internal-address": "db.example.com", "hidden-site": "x.example.com", "new-service": "test.example.com",
		"same-application": "n1.example.com n2.example.com n3.example.com", "outlier": "",
	} {
		if g := hosts(got, kind); g != want {
			t.Errorf("%s: got %q, want %q", kind, g, want)
		}
	}
	if len(Analyze(&model.Result{Domain: "example.com"})) != 0 {
		t.Error("an empty scan has conclusions")
	}
}

func TestOutliers(t *testing.T) {
	r := &model.Result{Domain: "example.com"}
	add := func(asn int, name string) {
		r.Hosts = append(r.Hosts, &model.Host{Name: fmt.Sprintf("h%d.example.com", len(r.Hosts)), Networks: []model.Network{{ASN: asn, Name: name}}})
	}
	for range 6 {
		add(1, "USUAL")
	}
	add(2, "OTHER")
	if g := hosts(Analyze(r), "outlier"); g != "" {
		t.Errorf("too few hosts, but %q", g)
	}
	add(1, "USUAL")
	if g := hosts(Analyze(r), "outlier"); g != "h6.example.com" {
		t.Errorf("got %q", g)
	}
	add(2, "OTHER")
	add(3, "THIRD")
	if g := hosts(Analyze(r), "outlier"); g != "" {
		t.Errorf("there is no usual network, but %q", g)
	}
}

func TestHosting(t *testing.T) {
	for want, h := range map[string]*model.Host{
		"AWS load balancer": {CNAME: []string{"x.eu-west-1.elb.amazonaws.com"}, Networks: []model.Network{{ASN: 13335}}},
		"Cloudflare":        {CNAME: []string{"other.example.net"}, Networks: []model.Network{{ASN: 13335}}},
		"":                  {CNAME: []string{"notcloudfront.net"}, Networks: []model.Network{{ASN: 64500}}},
	} {
		if g := Hosting(h); g != want {
			t.Errorf("got %q, want %q", g, want)
		}
	}
	for i, s := range services { // a longer ending has to come first
		if slices.ContainsFunc(services[:i], func(e struct{ suffix, name string }) bool { return strings.HasSuffix(s.suffix, "."+e.suffix) }) {
			t.Errorf("%s is never reached", s.suffix)
		}
	}
}
