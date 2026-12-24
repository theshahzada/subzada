package insight

import (
	"fmt"
	"testing"

	"github.com/theshahzada/subzada/internal/model"
)

func TestRelated(t *testing.T) {
	host := func(name, cdn string, sans ...string) *model.Host {
		return &model.Host{Name: name, HTTP: []model.HTTP{{CDN: cdn, TLS: &model.TLS{SANs: sans}}}}
	}
	many := []string{"many.example.com"}
	for i := range maxShared + 1 {
		many = append(many, fmt.Sprintf("customer%d.com", i))
	}
	r := &model.Result{Domain: "example.com", Hosts: []*model.Host{
		host("www.example.com", "", "www.example.com", "*.example.net", "shop.example.co.uk"),
		host("b.example.com", "", "example.com", "example.net"),
		host("c.example.com", "Cloudflare", "example.com", "neighbour.com"),
		host("d.example.com", "", "default.hoster.com"), // no name of ours: someone else's server
		host("many.example.com", "", many...),
	}}
	got := fmt.Sprint(Related(r))
	if want := "[{example.co.uk [www.example.com]} {example.net [b.example.com www.example.com]}]"; got != want {
		t.Errorf("got %s", got)
	}
}
