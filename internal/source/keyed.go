package source

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/rate"
)

// keyed returns the sources that work only with an API key and are not tied to
// a category of their own in builtin.go.
func keyed(base func(name, def string) string) []Source {
	return []Source{
		bufferOver(base("bufferover", "https://tls.bufferover.run")),
		builtWith(base("builtwith", "https://api.builtwith.com")),
		c99(base("c99", "https://api.c99.nl")),
		censys(base("censys", "https://api.platform.censys.io")),
		chinaz(base("chinaz", "https://apidatav2.chinaz.com")),
		dnsdb(base("dnsdb", "https://api.dnsdb.info")),
		dnsDumpster(base("dnsdumpster", "https://api.dnsdumpster.com")),
		dnsRepo(base("dnsrepo", "https://dnsarchive.net")),
		driftnet(base("driftnet", "https://api.driftnet.io")),
		fofa(base("fofa", "https://fofa.info")),
		hunter(base("hunter", "https://hunter.qianxin.com")),
		intelx(base("intelx", "")),
		odin(base("odin", "https://api.odin.io")),
		onyphe(base("onyphe", "https://www.onyphe.io")),
		profundis(base("profundis", "https://api.profundis.io")),
		quake(base("quake", "https://quake.360.net")),
		robtex(base("robtex", "https://proapi.robtex.com")),
		threatBook(base("threatbook", "https://api.threatbook.cn")),
		validin(base("validin", "https://app.validin.com")),
		whoisFreaks(base("whoisfreaks", "https://api.whoisfreaks.com")),
		whoisXML(base("whoisxmlapi", "https://subdomains.whoisxmlapi.com")),
		zoomEye(base("zoomeye", "")),
	}
}

// jsonBody encodes a request body. The values are plain strings and numbers,
// which always encode.
func jsonBody(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

var jsonHeader = map[string]string{"Content-Type": "application/json"}

func with(h map[string]string, k, v string) map[string]string {
	out := map[string]string{k: v}
	for a, b := range h {
		out[a] = b
	}
	return out
}

// apiError turns an error message inside a successful response into an error.
func apiError(msg string) error {
	if msg = strings.TrimSpace(msg); msg == "" {
		msg = "the service reported an error"
	}
	if strings.Contains(msg, "限制") { // Chinese services answer in Chinese
		msg = "its query limit is reached"
	}
	return errors.New(clip(msg, 120))
}

func bufferOver(base string) Source {
	return New(Info{Name: "bufferover", Website: "https://tls.bufferover.run", Category: CT, Key: RequiredKey, Subzones: true},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Meta struct {
					Errors []string `json:"Errors"`
				} `json:"Meta"`
				FDNS    []string `json:"FDNS_A"`
				RDNS    []string `json:"RDNS"`
				Results []string `json:"Results"`
			}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/dns?q=." + q.Domain, Header: map[string]string{"x-api-key": k}}
			}, &r); err != nil {
				return err
			}
			for _, l := range [][]string{r.FDNS, r.RDNS, r.Results} {
				for _, line := range l { // comma-separated fields, the name among them
					q.EmitText(line)
				}
			}
			if len(r.Meta.Errors) > 0 {
				return apiError(strings.Join(r.Meta.Errors, ", "))
			}
			return nil
		})
}

func builtWith(base string) Source {
	return New(Info{Name: "builtwith", Website: "https://api.builtwith.com/domain-api", Category: Scan, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Results []struct {
					Result struct {
						Paths []struct{ Domain, SubDomain string }
					}
				}
				Errors []struct{ Message string }
			}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/v21/api.json?KEY=" + url.QueryEscape(k) +
					"&HIDETEXT=yes&HIDEDL=yes&NOLIVE=yes&NOMETA=yes&NOPII=yes&NOATTR=yes&LOOKUP=" + q.Domain}
			}, &r); err != nil {
				return err
			}
			for _, x := range r.Results {
				for _, p := range x.Result.Paths {
					if p.SubDomain != "" && p.Domain != "" {
						q.Emit(p.SubDomain + "." + p.Domain)
					}
				}
			}
			if len(r.Errors) > 0 {
				return apiError(r.Errors[0].Message)
			}
			return nil
		})
}

func c99(base string) Source {
	return New(Info{Name: "c99", Website: "https://api.c99.nl", Category: PDNS, Key: RequiredKey, Timeout: 90 * time.Second},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Subdomains []struct {
					Subdomain string `json:"subdomain"`
				} `json:"subdomains"`
				Error string `json:"error"`
			}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/subdomainfinder?key=" + url.QueryEscape(k) + "&domain=" + q.Domain + "&json"}
			}, &r); err != nil {
				return err
			}
			for _, s := range r.Subdomains {
				q.Emit(s.Subdomain)
			}
			if r.Error != "" {
				return apiError(r.Error)
			}
			return nil
		})
}

func censys(base string) Source {
	return New(Info{Name: "censys", Website: "https://platform.censys.io", Category: CT, Key: RequiredKey,
		KeyFormat: "TOKEN or TOKEN:ORGANIZATION_ID"},
		func(ctx context.Context, q *Query) error {
			cursor := ""
			for range 10 {
				body := map[string]any{"query": "cert.names: " + q.Domain, "fields": []string{"cert.names"}, "page_size": 100}
				if cursor != "" {
					body["cursor"] = cursor
				}
				var r struct {
					Result struct {
						Hits []struct {
							Certificate struct {
								Resource struct {
									Names []string `json:"names"`
								} `json:"resource"`
							} `json:"certificate_v1"`
						} `json:"hits"`
						Next string `json:"next_page_token"`
					} `json:"result"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					token, org, _ := strings.Cut(k, ":")
					return Request{Method: "POST", URL: base + "/v3/global/search/query", Body: jsonBody(body),
						Header: with(with(jsonHeader, "Authorization", bearer(token)), "X-Organization-ID", org)}
				}, &r); err != nil {
					return err
				}
				for _, h := range r.Result.Hits {
					for _, n := range h.Certificate.Resource.Names {
						q.Emit(n)
					}
				}
				if cursor = r.Result.Next; cursor == "" {
					return nil
				}
			}
			return errPages
		})
}

func chinaz(base string) Source {
	return New(Info{Name: "chinaz", Website: "http://my.chinaz.com/ChinazAPI/DataCenter/MyDataApi", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				StateCode int
				Reason    string
				Result    *struct {
					ContributingSubdomainList []struct{ DataUrl string }
				}
			}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/single/alexa?key=" + url.QueryEscape(k) + "&domain=" + q.Domain}
			}, &r); err != nil {
				return err
			}
			if r.Result == nil {
				return apiError(r.Reason)
			}
			for _, s := range r.Result.ContributingSubdomainList {
				q.Emit(s.DataUrl)
			}
			return nil
		})
}

func dnsdb(base string) Source {
	return New(Info{Name: "dnsdb", Website: "https://api.dnsdb.info", Category: PDNS, Key: RequiredKey, Subzones: true, Timeout: 2 * time.Minute},
		func(ctx context.Context, q *Query) error {
			// The answer is a stream of JSON lines (the SAF format) whose last
			// line says whether it is complete.
			for offset, page := 0, 0; page < 10; page++ {
				u := fmt.Sprintf("%s/dnsdb/v2/lookup/rrset/name/%s?limit=0&offset=%d&swclient=subzada", base, url.PathEscape("*."+q.Domain), offset)
				cond, msg, rows := "", "", 0
				if err := q.Lines(ctx, func(k string) Request {
					return Request{URL: u, Header: map[string]string{"X-API-Key": k, "Accept": "application/x-ndjson"}}
				}, func(line string) bool {
					var l struct {
						Cond string `json:"cond"`
						Msg  string `json:"msg"`
						Obj  struct {
							Name string `json:"rrname"`
						} `json:"obj"`
					}
					if json.Unmarshal([]byte(line), &l) != nil {
						return true
					}
					if l.Obj.Name != "" {
						rows++
						q.Emit(l.Obj.Name)
					}
					cond, msg = l.Cond, l.Msg
					return true
				}); err != nil {
					return err
				}
				switch {
				case cond == "limited" && rows > 0:
					offset += rows
				case cond == "failed":
					return apiError(msg)
				default:
					return nil
				}
			}
			return errPages
		})
}

func dnsRepo(base string) Source {
	return New(Info{Name: "dnsrepo", Website: "https://dnsrepo.noc.org", Category: PDNS, Key: RequiredKey, KeyFormat: "TOKEN:APIKEY"},
		func(ctx context.Context, q *Query) error {
			var raw json.RawMessage
			if err := q.JSON(ctx, func(k string) Request {
				token, key, _ := strings.Cut(k, ":")
				return Request{URL: base + "/api/?apikey=" + url.QueryEscape(key) + "&search=" + q.Domain,
					Header: map[string]string{"X-API-Access": token}}
			}, &raw); err != nil {
				return err
			}
			var rows []struct {
				Domain string `json:"domain"`
			}
			if json.Unmarshal(raw, &rows) != nil {
				var e struct {
					Reason string `json:"reason"`
				}
				_ = json.Unmarshal(raw, &e)
				return apiError(e.Reason)
			}
			for _, r := range rows {
				q.Emit(r.Domain)
			}
			return nil
		})
}

func fofa(base string) Source {
	return New(Info{Name: "fofa", Website: "https://fofa.info/api", Category: Scan, Key: RequiredKey, KeyFormat: "EMAIL:KEY"},
		func(ctx context.Context, q *Query) error {
			search := base64.StdEncoding.EncodeToString([]byte(`domain="` + q.Domain + `"`))
			var r struct {
				Error   bool     `json:"error"`
				Message string   `json:"errmsg"`
				Results []string `json:"results"`
			}
			if err := q.JSON(ctx, func(k string) Request {
				email, key, ok := strings.Cut(k, ":")
				if !ok {
					email, key = "", k
				}
				v := url.Values{"full": {"true"}, "fields": {"host"}, "page": {"1"}, "size": {"10000"}, "key": {key}, "qbase64": {search}}
				if email != "" {
					v.Set("email", email)
				}
				return Request{URL: base + "/api/v1/search/all?" + v.Encode()}
			}, &r); err != nil {
				return err
			}
			if r.Error {
				return apiError(r.Message)
			}
			for _, h := range r.Results {
				q.Emit(h)
			}
			return nil
		})
}

func hunter(base string) Source {
	return New(Info{Name: "hunter", Website: "https://hunter.qianxin.com", Category: Scan, Key: RequiredKey, Timeout: 90 * time.Second},
		func(ctx context.Context, q *Query) error {
			search := base64.URLEncoding.EncodeToString([]byte(`domain="` + q.Domain + `"`))
			for page := 1; page <= 10; page++ {
				var r struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
					Data    struct {
						Total int `json:"total"`
						Rows  []struct {
							Domain string `json:"domain"`
						} `json:"arr"`
					} `json:"data"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: fmt.Sprintf("%s/openApi/search?api-key=%s&search=%s&page=%d&page_size=100&is_web=3",
						base, url.QueryEscape(k), search, page)}
				}, &r); err != nil {
					return err
				}
				for _, x := range r.Data.Rows {
					q.Emit(x.Domain)
				}
				if r.Code != 200 && len(r.Data.Rows) == 0 {
					return apiError(r.Message)
				}
				if len(r.Data.Rows) == 0 || page*100 >= r.Data.Total {
					return nil
				}
			}
			return errPages
		})
}

// hostKey splits a "HOST:KEY" credential. The host must belong to the service,
// so that a typing mistake cannot send the key to a stranger.
func hostKey(k, defHost string, domains ...string) (host, key string, err error) {
	host, key, ok := strings.Cut(k, ":")
	if !ok {
		return defHost, k, nil
	}
	for _, d := range domains {
		if host == d || strings.HasSuffix(host, "."+d) {
			return host, key, nil
		}
	}
	return "", "", fmt.Errorf("the host in the API key must be one of %s", strings.Join(domains, ", "))
}

func intelx(override string) Source {
	return New(Info{Name: "intelx", Website: "https://intelx.io", Category: Search, Key: RequiredKey,
		KeyFormat: "HOST:KEY, for example 2.intelx.io:KEY", Timeout: 90 * time.Second},
		func(ctx context.Context, q *Query) error {
			var bad error
			// The search and its results belong to one account, so both use the
			// key that Do settles on.
			endpoint := func(k, path string) string {
				host, key, err := hostKey(k, "2.intelx.io", "intelx.io")
				bad = err
				base := "https://" + host
				if override != "" {
					base = override
				}
				return base + path + "k=" + url.QueryEscape(key)
			}
			if len(q.keys) > 0 {
				if endpoint(q.keys[0], ""); bad != nil {
					return bad
				}
			}
			var s struct {
				ID     string `json:"id"`
				Status int    `json:"status"`
			}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{Method: "POST", URL: endpoint(k, "/phonebook/search?"), Header: jsonHeader,
					Body: jsonBody(map[string]any{"term": q.Domain, "maxresults": 100000, "media": 0, "target": 1, "timeout": 20})}
			}, &s); err != nil {
				return err
			}
			if s.ID == "" {
				return errors.New("the search was not accepted")
			}
			for {
				var r struct {
					Selectors []struct {
						Value string `json:"selectorvalue"`
					} `json:"selectors"`
					Status int `json:"status"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: endpoint(k, "/phonebook/search/result?limit=10000&id="+url.QueryEscape(s.ID)+"&")}
				}, &r); err != nil {
					return err
				}
				for _, x := range r.Selectors {
					q.Emit(x.Value)
				}
				// 0: more results now, 3: none yet; anything else ends the search.
				if r.Status != 0 && r.Status != 3 {
					return nil
				}
				if r.Status == 3 {
					if err := rate.Sleep(ctx, time.Second); err != nil {
						return err
					}
				}
			}
		})
}

func profundis(base string) Source {
	return New(Info{Name: "profundis", Website: "https://docs.profundis.io/api/subdomain-enumeration/", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			return q.Lines(ctx, func(k string) Request {
				return Request{Method: "POST", URL: base + "/api/v2/common/data/subdomains", Body: jsonBody(map[string]string{"domain": q.Domain}),
					Header: with(with(jsonHeader, "X-API-KEY", k), "Accept", "text/event-stream")}
			}, func(l string) bool { q.EmitText(l); return true })
		})
}

func quake(base string) Source {
	return New(Info{Name: "quake", Website: "https://quake.360.net", Category: Scan, Key: RequiredKey, Timeout: 90 * time.Second},
		func(ctx context.Context, q *Query) error {
			const size = 500
			for start := 0; start < 10*size; start += size {
				var r struct {
					Code    any    `json:"code"` // 0, or a text code for an error
					Message string `json:"message"`
					Data    json.RawMessage
					Meta    struct {
						Pagination struct {
							Total int `json:"total"`
						} `json:"pagination"`
					} `json:"meta"`
				}
				body := jsonBody(map[string]any{"query": "domain: " + q.Domain, "include": []string{"service.http.host"},
					"latest": true, "size": size, "start": start})
				if err := q.JSON(ctx, func(k string) Request {
					return Request{Method: "POST", URL: base + "/api/v3/search/quake_service", Body: body, Header: with(jsonHeader, "X-QuakeToken", k)}
				}, &r); err != nil {
					return err
				}
				if c, ok := r.Code.(float64); !ok || c != 0 {
					return apiError(r.Message)
				}
				var rows []struct {
					Service struct {
						HTTP struct {
							Host string `json:"host"`
						} `json:"http"`
					} `json:"service"`
				}
				if err := json.Unmarshal(r.Data, &rows); err != nil {
					return fmt.Errorf("unexpected response format: %w", err)
				}
				for _, x := range rows {
					q.Emit(x.Service.HTTP.Host)
				}
				if len(rows) == 0 || start+size >= r.Meta.Pagination.Total {
					return nil
				}
			}
			return nil
		})
}

func robtex(base string) Source {
	return New(Info{Name: "robtex", Website: "https://www.robtex.com/api/", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			lookup := func(kind, what string, row func(typ, data string)) error {
				return q.Lines(ctx, func(k string) Request {
					return Request{URL: base + "/pdns/" + kind + "/" + url.PathEscape(what) + "?key=" + url.QueryEscape(k)}
				}, func(l string) bool {
					var r struct {
						Type string `json:"rrtype"`
						Data string `json:"rrdata"`
					}
					if json.Unmarshal([]byte(l), &r) == nil {
						row(r.Type, r.Data)
					}
					return true
				})
			}
			var ips []string
			if err := lookup("forward", q.Domain, func(typ, data string) {
				if typ == "A" || typ == "AAAA" {
					ips = append(ips, data)
				} else {
					q.EmitText(data)
				}
			}); err != nil {
				return err
			}
			// Names that share an address with the domain often belong to it.
			for _, ip := range ips[:min(len(ips), 10)] {
				if err := lookup("reverse", ip, func(_, data string) { q.Emit(data) }); err != nil {
					return err
				}
			}
			return nil
		})
}

func threatBook(base string) Source {
	return New(Info{Name: "threatbook", Website: "https://x.threatbook.cn/en", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Code    int    `json:"response_code"`
				Message string `json:"verbose_msg"`
				Data    struct {
					Sub struct {
						Data []string `json:"data"`
					} `json:"sub_domains"`
				} `json:"data"`
			}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/v3/domain/sub_domains?apikey=" + url.QueryEscape(k) + "&resource=" + q.Domain}
			}, &r); err != nil {
				return err
			}
			if r.Code != 0 {
				return apiError(r.Message)
			}
			for _, n := range r.Data.Sub.Data {
				q.Emit(n)
			}
			return nil
		})
}

func whoisXML(base string) Source {
	return New(Info{Name: "whoisxmlapi", Website: "https://whoisxmlapi.com", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Result struct {
					Records []struct {
						Domain string `json:"domain"`
					} `json:"records"`
				} `json:"result"`
			}
			err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/api/v1?apiKey=" + url.QueryEscape(k) + "&domainName=" + q.Domain}
			}, &r)
			for _, x := range r.Result.Records {
				q.Emit(x.Domain)
			}
			return err
		})
}

func zoomEye(override string) Source {
	return New(Info{Name: "zoomeye", Website: "https://www.zoomeye.ai", Category: Scan, Key: RequiredKey,
		KeyFormat: "zoomeye.ai:KEY (worldwide) or zoomeye.org:KEY (China)", Timeout: 90 * time.Second},
		func(ctx context.Context, q *Query) error {
			const size = 1000
			for _, k := range q.keys {
				if _, _, err := hostKey(k, "zoomeye.ai", "zoomeye.ai", "zoomeye.org"); err != nil {
					return err
				}
			}
			search := base64.StdEncoding.EncodeToString([]byte("domain=" + strconv.Quote(q.Domain)))
			for page := 1; page <= 10; page++ {
				var r struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
					Total   int    `json:"total"`
					Data    []struct {
						Domain string `json:"domain"`
					} `json:"data"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					host, key, _ := hostKey(k, "zoomeye.ai", "zoomeye.ai", "zoomeye.org")
					base := "https://api." + strings.TrimPrefix(host, "api.")
					if override != "" {
						base = override
					}
					return Request{Method: "POST", URL: base + "/v2/search", Header: with(jsonHeader, "API-KEY", key),
						Body: jsonBody(map[string]any{"qbase64": search, "page": page, "pagesize": size, "fields": "domain", "sub_type": "web"})}
				}, &r); err != nil {
					return err
				}
				if r.Code != 60000 {
					return apiError(r.Message)
				}
				for _, x := range r.Data {
					q.Emit(x.Domain)
				}
				if len(r.Data) == 0 || page*size >= r.Total {
					return nil
				}
			}
			return errPages
		})
}

// dnsDumpster asks for one page: a free account gets 50 records for a domain,
// and only paid ones have more pages. The limit is one request in 2 seconds.
func dnsDumpster(base string) Source {
	return New(Info{Name: "dnsdumpster", Website: "https://dnsdumpster.com/developer/", Category: PDNS, Key: RequiredKey, Rate: 1, Per: 2 * time.Second},
		func(ctx context.Context, q *Query) error {
			type hosts []struct {
				Host string `json:"host"`
			}
			var r struct {
				Error string `json:"error"`
				A     hosts  `json:"a"`
				CNAME hosts  `json:"cname"`
				MX    hosts  `json:"mx"`
				NS    hosts  `json:"ns"`
				Total int    `json:"total_a_recs"`
			}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/domain/" + q.Domain, Header: map[string]string{"X-API-Key": k}}
			}, &r); err != nil {
				return err
			}
			if r.Error != "" {
				return apiError(r.Error)
			}
			for _, l := range []hosts{r.A, r.CNAME, r.MX, r.NS} {
				for _, h := range l {
					q.Emit(h.Host)
				}
			}
			if len(r.A) < r.Total {
				return errPages
			}
			return nil
		})
}

// whoisFreaks reads at most ten pages of 100 names. Each page costs two of the
// 500 credits of a free account. It lists nested names too, so sub-zones are
// not asked for again.
func whoisFreaks(base string) Source {
	return New(Info{Name: "whoisfreaks", Website: "https://whoisfreaks.com/products/subdomains-api", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			for page := 1; page <= 10; page++ {
				var r struct {
					Pages      int `json:"total_pages"`
					Subdomains []struct {
						Name string `json:"subdomain"`
					} `json:"subdomains"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: fmt.Sprintf("%s/v1.0/subdomains?apiKey=%s&domain=%s&page=%d", base, url.QueryEscape(k), q.Domain, page)}
				}, &r); err != nil {
					return err
				}
				for _, x := range r.Subdomains {
					q.Emit(x.Name)
				}
				if len(r.Subdomains) == 0 || page >= r.Pages {
					return nil
				}
			}
			return errPages
		})
}

// driftnet asks for a summary of the names in forward DNS lookups, so that one
// request is enough instead of one for every hundred lookups.
func driftnet(base string) Source {
	return New(Info{Name: "driftnet", Website: "https://driftnet.io/api-docs", Category: Scan, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Summary struct {
					Other  int            `json:"other"`
					Values map[string]int `json:"values"`
				} `json:"summary"`
			}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/v1/domain/fdns?host=" + q.Domain + "&summarize=host&summary_limit=10000",
					Header: map[string]string{"Authorization": "Bearer " + k}}
			}, &r); err != nil {
				return err
			}
			for n := range r.Summary.Values {
				q.Emit(n)
			}
			if r.Summary.Other > 0 {
				return errPages
			}
			return nil
		})
}

func odin(base string) Source {
	return New(Info{Name: "odin", Website: "https://docs.odin.io", Category: Scan, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			const size = 100
			body := map[string]any{"domain": q.Domain, "limit": size}
			for seen, page := 0, 0; page < 20; page++ {
				var r struct {
					Data       []string `json:"data"`
					Pagination struct {
						Last  []any `json:"last"`
						Total int   `json:"total"`
					} `json:"pagination"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{Method: "POST", URL: base + "/v1/domain/subdomain/search", Header: with(jsonHeader, "X-API-Key", k), Body: jsonBody(body)}
				}, &r); err != nil {
					return err
				}
				for _, n := range r.Data {
					q.Emit(n)
				}
				seen += len(r.Data)
				if len(r.Data) == 0 || len(r.Pagination.Last) == 0 || seen >= r.Pagination.Total {
					return nil
				}
				body["start"] = r.Pagination.Last
			}
			return errPages
		})
}

// onyphe reads the host names of the services scanned in the last 30 days.
func onyphe(base string) Source {
	return New(Info{Name: "onyphe", Website: "https://search.onyphe.io/docs", Category: Scan, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			for page := 1; page <= 20; page++ {
				var r struct {
					Error   int    `json:"error"`
					Text    string `json:"text"`
					MaxPage int    `json:"max_page"`
					Results []struct {
						Hostname oneOrMore `json:"hostname"`
					} `json:"results"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: fmt.Sprintf("%s/api/v2/search/?q=category:datascan+domain:%s&size=100&page=%d", base, q.Domain, page),
						Header: with(jsonHeader, "Authorization", "bearer "+k)}
				}, &r); err != nil {
					return err
				}
				if r.Error != 0 {
					return apiError(r.Text)
				}
				for _, x := range r.Results {
					for _, n := range x.Hostname {
						q.Emit(n)
					}
				}
				if len(r.Results) == 0 || page >= r.MaxPage {
					return nil
				}
			}
			return errPages
		})
}

// oneOrMore reads a field that holds either one text or a list of them.
type oneOrMore []string

func (o *oneOrMore) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*o = oneOrMore{one}
		return nil
	}
	return json.Unmarshal(b, (*[]string)(o))
}

func validin(base string) Source {
	return New(Info{Name: "validin", Website: "https://docs.validin.com", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Error   string `json:"error"`
				Limited bool   `json:"limited"`
				Records struct {
					Subdomains []struct {
						Value string `json:"value"`
					} `json:"subdomains"`
				} `json:"records"`
			}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/api/axon/domain/subdomains/" + q.Domain + "?wildcard=true&limit=20000",
					Header: map[string]string{"Authorization": "Bearer " + k}}
			}, &r); err != nil {
				return err
			}
			if r.Error != "" {
				return apiError(r.Error)
			}
			for _, x := range r.Records.Subdomains {
				q.Emit(x.Value)
			}
			if r.Limited {
				return errPages
			}
			return nil
		})
}
