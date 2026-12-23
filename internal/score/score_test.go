package score

import (
	"slices"
	"testing"

	"github.com/theshahzada/subzada/internal/model"
)

func TestApply(t *testing.T) {
	cases := []struct {
		h        model.Host
		priority string
		reason   string
	}{
		{model.Host{Name: "www.example.com", Status: model.Live}, "low", ""},
		{model.Host{Name: "administer.example.com", Status: model.Live}, "low", ""}, // whole words only
		{model.Host{Name: "jenkins.dev.example.com", Status: model.Live}, "medium", "development tooling name"},
		{model.Host{Name: "admin2.example.com", Status: model.Live}, "medium", "administration name"},
		{model.Host{Name: "x.example.com", Status: model.Live, A: []string{"10.0.0.5"}}, "low", "internal address in public DNS (10.0.0.5)"},
		{model.Host{Name: "shop.example.com", Status: model.Dangling, CNAME: []string{"gone.example.net"}}, "high",
			"alias to a missing host (gone.example.net): check for takeover"},
		{model.Host{Name: "x.example.com", Status: model.Live, HTTP: []model.HTTP{{URL: "https://x.example.com/", StatusCode: 403,
			Tech: []string{"Kibana"}, TLS: &model.TLS{Expired: true}, Title: "Sign in"}}}, "high", "runs Kibana"},
	}
	for _, c := range cases {
		Apply(&c.h, "example.com")
		if c.h.Priority != c.priority || c.reason != "" && !slices.Contains(c.h.Reasons, c.reason) || c.reason == "" && len(c.h.Reasons) > 0 {
			t.Errorf("%s: %d %s %q; want %s with %q", c.h.Name, c.h.Score, c.h.Priority, c.h.Reasons, c.priority, c.reason)
		}
	}
	// The words of the root itself say nothing about a host.
	h := model.Host{Name: "www.backup-corp.com", Status: model.Live}
	if Apply(&h, "backup-corp.com"); h.Score != 0 {
		t.Errorf("the root domain was scored: %v", h.Reasons)
	}
	before := h.Score
	if Apply(&h, "backup-corp.com"); h.Score != before {
		t.Error("applying twice changes the score")
	}
}
