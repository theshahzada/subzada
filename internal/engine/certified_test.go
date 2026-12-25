package engine

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/probe"
)

func TestCertificateTellsARealHostFromTheWildcard(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name  string
		cert  func(asked string) string
		probe bool
		want  bool
	}{
		{"own certificate", func(asked string) string {
			if asked == "shop.edge.example.com" {
				return asked
			}
			return "*.edge.example.com"
		}, true, true},
		{"one certificate for all", func(string) string { return "*.edge.example.com" }, true, false},
		{"a certificate made for any name", func(asked string) string { return asked }, true, false},
		{"not without probing", func(asked string) string { return asked }, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var asked []string
			web := httptest.NewUnstartedServer(http.NotFoundHandler())
			web.TLS = &tls.Config{GetCertificate: func(c *tls.ClientHelloInfo) (*tls.Certificate, error) {
				mu.Lock()
				asked = append(asked, c.ServerName)
				mu.Unlock()
				x := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{tt.cert(c.ServerName)}, NotAfter: time.Now().Add(time.Hour)}
				der, err := x509.CreateCertificate(rand.Reader, x, x, &key.PublicKey, key)
				return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
			}}
			web.StartTLS()
			defer web.Close()
			_, port, _ := net.SplitHostPort(web.Listener.Addr().String())
			n, _ := strconv.Atoi(port)

			e := newEngine(t, func(o *config.Options) { o.Probe = tt.probe }, src("list", "archive", "shop.edge.example.com", "gone.edge.example.com"))
			e.Prober = probe.New(probe.Config{Private: true, Ports: []int{n}, Timeout: time.Second})
			defer e.Prober.Close()
			for _, d := range e.dns {
				d.SetHook(func(w dns.ResponseWriter, r *dns.Msg) bool {
					q := r.Question[0]
					if !strings.HasSuffix(q.Name, ".edge.example.com.") {
						return false
					}
					m := new(dns.Msg).SetReply(r)
					if q.Qtype == dns.TypeA {
						m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(127, 0, 0, 1)}}
					}
					_ = w.WriteMsg(m)
					return true
				})
			}
			r := e.scan(t)
			h := find(r, "shop.edge.example.com")
			if got := h != nil && h.Status == model.Live; got != tt.want {
				t.Errorf("reported: %v, want %v", got, tt.want)
			}
			if h != nil && h.Confidence != model.Likely {
				t.Errorf("confidence %q", h.Confidence)
			}
			if h := find(r, "gone.edge.example.com"); h != nil {
				t.Errorf("a name without evidence was reported: %+v", h)
			}
			mu.Lock()
			defer mu.Unlock()
			if !tt.probe && len(asked) > 0 {
				t.Errorf("the web server was contacted without --probe: %v", asked)
			}
		})
	}
}
