package source

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// Builtin returns every built-in source. endpoints overrides the base URL of
// sources by name, which the tests use to point them at a local server.
func Builtin(endpoints map[string]string) []Source {
	base := func(name, def string) string {
		if v, ok := endpoints[name]; ok {
			return v
		}
		return def
	}
	return append([]Source{
		crtsh(base("crtsh", "https://crt.sh")),
		crtName(base("crtname", "https://crt.name")),
		certspotter(base("certspotter", "https://api.certspotter.com")),
		merklemap(base("merklemap", "https://api.merklemap.com")),
		racent(base("racent", "https://face.racent.com")),
		netlas(base("netlas", "https://app.netlas.io")),
		mySSL(base("myssl", "https://myssl.com")),
		hackertarget(base("hackertarget", "https://api.hackertarget.com")),
		rapiddns(base("rapiddns", "https://rapiddns.io")),
		anubis(base("anubis", "https://anubisdb.com")),
		thc(base("thc", "https://ip.thc.org")),
		subdomainCenter(base("subdomaincenter", "https://api.subdomain.center")),
		subdomainApp(base("subdomainapp", "https://api.subdomain.app")),
		siteDossier(base("sitedossier", "http://www.sitedossier.com")),
		alienVault(base("alienvault", "https://otx.alienvault.com")),
		virusTotal(base("virustotal", "https://www.virustotal.com")),
		securityTrails(base("securitytrails", "https://api.securitytrails.com")),
		chaos(base("chaos", "https://dns.projectdiscovery.io")),
		bevigil(base("bevigil", "https://osint.bevigil.com")),
		wayback(base("wayback", "https://web.archive.org")),
		commonCrawl(base("commoncrawl", "https://index.commoncrawl.org")),
		urlscan(base("urlscan", "https://urlscan.io")),
		shodan(base("shodan", "https://api.shodan.io")),
		leakix(base("leakix", "https://leakix.net")),
		fullhunt(base("fullhunt", "https://fullhunt.io")),
		brave(base("brave", "https://api.search.brave.com")),
		github(base("github", "https://api.github.com")),
	}, keyed(base)...)
}

func bearer(k string) string {
	if k == "" {
		return ""
	}
	return "Bearer " + k
}

func emitRelative(q *Query, label string) {
	if label = strings.Trim(label, "."); label != "" && label != "*" && label != "@" {
		q.Emit(label + "." + q.Domain)
	}
}

// ---- Certificate Transparency ----

func crtsh(base string) Source {
	return New(Info{Name: "crtsh", Website: "https://crt.sh", Category: CT, Subzones: true, Unsteady: true, Timeout: 90 * time.Second},
		func(ctx context.Context, q *Query) error {
			var rows []struct {
				Names string `json:"name_value"`
				CN    string `json:"common_name"`
			}
			// For a domain without certificates crt.sh returns an empty list. A 404
			// comes from an overloaded server.
			q.temporary = []int{http.StatusNotFound}
			if err := q.JSON(ctx, Get(base+"/?q="+url.QueryEscape("%."+q.Domain)+"&output=json", nil), &rows); err != nil {
				return err
			}
			for _, r := range rows {
				q.Emit(r.CN)
				for n := range strings.SplitSeq(r.Names, "\n") {
					q.Emit(n)
				}
			}
			return nil
		})
}

// crtName reads an index of names from certificates and other public sources.
// It answers for registered domains only, so a scan of a subdomain asks for the
// registered one, and the caller drops the names outside its domain.
// It is no CT source: some names were discovered by guessing, and below a
// wildcard those are not evidence of a host.
func crtName(base string) Source {
	return New(Info{Name: "crtname", Website: "https://crt.name", Category: PDNS},
		func(ctx context.Context, q *Query) error {
			apex, err := publicsuffix.EffectiveTLDPlusOne(q.Domain)
			if err != nil {
				return err
			}
			var failed error
			err = q.Lines(ctx, Get(base+"/v1/search?apex="+url.QueryEscape(apex), nil), func(l string) bool {
				if l = strings.TrimSpace(l); strings.Contains(l, " ") { // a message instead of names
					failed = apiError(l)
					return false
				}
				q.Emit(l)
				return true
			})
			return errors.Join(err, failed)
		})
}

func certspotter(base string) Source {
	return New(Info{Name: "certspotter", Website: "https://sslmate.com/certspotter", Category: CT, Key: OptionalKey, Subzones: true},
		func(ctx context.Context, q *Query) error {
			pages := 3 // the anonymous quota is small and shared per address
			if q.HasKey() {
				pages = 100
			}
			after := ""
			for range pages {
				u := base + "/v1/issuances?domain=" + q.Domain + "&include_subdomains=true&expand=dns_names"
				if after != "" {
					u += "&after=" + url.QueryEscape(after)
				}
				var page []struct {
					ID    string   `json:"id"`
					Names []string `json:"dns_names"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: u, Header: map[string]string{"Authorization": bearer(k)}}
				}, &page); err != nil {
					return err
				}
				if len(page) == 0 {
					return nil
				}
				for _, c := range page {
					for _, n := range c.Names {
						q.Emit(n)
					}
				}
				after = page[len(page)-1].ID
			}
			return nil
		})
}

// racent searches certificate logs independently of crt.sh and stands in for it.
func racent(base string) Source {
	return New(Info{Name: "racent", Website: "https://www.racent.com", Category: CT, Reserve: true, Subzones: true},
		func(ctx context.Context, q *Query) error {
			for page := 1; page <= 20; page++ {
				var r struct {
					Code    int             `json:"code"`
					Message string          `json:"message"`
					Data    json.RawMessage `json:"data"` // an empty list when nothing matches
				}
				var data struct {
					Pages int `json:"total_pages"`
					List  []struct {
						CN    string   `json:"subjectcn"`
						Names []string `json:"dnsnames"`
					} `json:"list"`
				}
				u := fmt.Sprintf("%s/tool/query_ctlog?keyword=%s&page=%d", base, q.Domain, page)
				if err := q.JSON(ctx, Get(u, nil), &r); err != nil {
					return err
				}
				if r.Code != 0 {
					return apiError(r.Message)
				}
				if strings.HasPrefix(string(r.Data), "[") {
					return nil
				}
				if err := json.Unmarshal(r.Data, &data); err != nil {
					return err
				}
				for _, c := range data.List {
					q.Emit(c.CN)
					for _, n := range c.Names {
						q.Emit(n)
					}
				}
				if page >= data.Pages || len(data.List) == 0 {
					return nil
				}
			}
			return errPages
		})
}

func merklemap(base string) Source {
	return New(Info{Name: "merklemap", Website: "https://www.merklemap.com", Category: CT, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			for page, seen := 0, 0; page < 100; page++ {
				u := fmt.Sprintf("%s/v1/search?query=%s&page=%d", base, url.QueryEscape("*."+q.Domain), page)
				var r struct {
					Count   int `json:"count"`
					Results []struct {
						Hostname string `json:"hostname"`
					} `json:"results"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: u, Header: map[string]string{"Authorization": bearer(k)}}
				}, &r); err != nil {
					return err
				}
				for _, x := range r.Results {
					q.Emit(x.Hostname)
				}
				if seen += len(r.Results); len(r.Results) == 0 || seen >= r.Count {
					return nil
				}
			}
			return errPages
		})
}

// ---- Passive DNS and datasets ----

func hackertarget(base string) Source {
	return New(Info{Name: "hackertarget", Website: "https://hackertarget.com", Category: PDNS, Key: OptionalKey, Subzones: true},
		func(ctx context.Context, q *Query) error {
			var apiErr error
			first := true
			err := q.Lines(ctx, func(k string) Request {
				u := base + "/hostsearch/?q=" + q.Domain
				if k != "" {
					u += "&apikey=" + url.QueryEscape(k)
				}
				return Request{URL: u}
			}, func(line string) bool {
				host, _, ok := strings.Cut(line, ",")
				// Errors arrive as plain text with status 200.
				if first && !ok {
					if !strings.Contains(strings.ToLower(line), "no records") {
						apiErr = errors.New(clip(line, 100))
					}
					return false
				}
				first = false
				q.Emit(host)
				return true
			})
			return errors.Join(apiErr, err)
		})
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

var rapidPage = regexp.MustCompile(`[?&]page=(\d+)`)

func rapiddns(base string) Source {
	return New(Info{Name: "rapiddns", Website: "https://rapiddns.io", Category: PDNS, Subzones: true, Unsteady: true},
		func(ctx context.Context, q *Query) error {
			last := 1
			for page := 1; page <= min(last, 10); page++ {
				body, err := q.Text(ctx, Get(fmt.Sprintf("%s/subdomain/%s?page=%d&full=1", base, q.Domain, page), nil))
				q.EmitText(body) // also the part before an error
				if err != nil {
					return err
				}
				for _, m := range rapidPage.FindAllStringSubmatch(body, -1) {
					if n, err := strconv.Atoi(m[1]); err == nil {
						last = max(last, n)
					}
				}
			}
			if last > 10 {
				return errPages
			}
			return nil
		})
}

func anubis(base string) Source {
	return New(Info{Name: "anubis", Website: "https://anubisdb.com", Category: PDNS},
		func(ctx context.Context, q *Query) error {
			var l []string
			err := q.JSON(ctx, Get(base+"/anubis/subdomains/"+q.Domain, nil), &l)
			var se *StatusError
			if errors.As(err, &se) && se.Code == 404 {
				return nil // unknown domain
			}
			for _, n := range l {
				q.Emit(n)
			}
			return err
		})
}

func thc(base string) Source {
	return New(Info{Name: "thc", Website: "https://ip.thc.org", Category: PDNS, Subzones: true},
		func(ctx context.Context, q *Query) error {
			state := ""
			for range 50 {
				var r struct {
					Domains []struct {
						Domain string `json:"domain"`
					} `json:"domains"`
					Next string `json:"next_page_state"`
				}
				body := fmt.Sprintf(`{"domain":%q,"page_state":%q,"limit":1000}`, q.Domain, state)
				if err := q.JSON(ctx, func(string) Request {
					return Request{Method: "POST", URL: base + "/api/v1/lookup/subdomains", Body: body,
						Header: map[string]string{"Content-Type": "application/json"}}
				}, &r); err != nil {
					return err
				}
				for _, d := range r.Domains {
					q.Emit(d.Domain)
				}
				if r.Next == "" || r.Next == state {
					return nil
				}
				state = r.Next
			}
			return errPages
		})
}

func subdomainCenter(base string) Source {
	// This dataset includes machine-generated guesses, so it stays in reserve.
	return New(Info{Name: "subdomaincenter", Website: "https://www.subdomain.center", Category: PDNS, Key: OptionalKey, Reserve: true},
		func(ctx context.Context, q *Query) error {
			var l []string
			err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/?engine=cuttlefish&domain=" + q.Domain, Header: map[string]string{"X-API-Key": k}}
			}, &l)
			for _, n := range l {
				q.Emit(n)
			}
			// Free access gives a random selection of 500, another one each time.
			// Collecting them with many requests would get around that limit.
			if err == nil && len(l) == 500 {
				return errPages
			}
			return err
		})
}

// subdomainApp follows https://subdomain.app/terms (June 2026): one request for
// each domain, at a slow rate, and none after the service limits requests.
func subdomainApp(base string) Source {
	return New(Info{Name: "subdomainapp", Website: "https://subdomain.app", Category: PDNS, NoRetry: true, Rate: 10, Per: time.Minute},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Subdomains []string `json:"subdomains"`
				Total      int      `json:"total"`
			}
			if err := q.JSON(ctx, Get(base+"/v1/query?domain="+url.QueryEscape(q.Domain), nil), &r); err != nil {
				return err
			}
			for _, n := range r.Subdomains {
				q.Emit(n)
			}
			if len(r.Subdomains) < r.Total { // it gives the 10,000 seen last
				return errPages
			}
			return nil
		})
}

var dossierNext = regexp.MustCompile(`<a href="(/parentdomain/[a-z0-9./-]+)"><b>`)

func siteDossier(base string) Source {
	return New(Info{Name: "sitedossier", Website: "http://www.sitedossier.com", Category: PDNS, Reserve: true, Timeout: 40 * time.Second},
		func(ctx context.Context, q *Query) error {
			path, seen := "/parentdomain/"+q.Domain, map[string]bool{}
			for range 10 {
				seen[path] = true
				body, err := q.Text(ctx, Get(base+path, nil))
				q.EmitText(body) // also the part before an error
				if err != nil {
					return err
				}
				m := dossierNext.FindStringSubmatch(body)
				if m == nil || seen[m[1]] {
					return nil
				}
				path = m[1]
			}
			return errPages
		})
}

func alienVault(base string) Source {
	return New(Info{Name: "alienvault", Website: "https://otx.alienvault.com", Category: PDNS, Key: RequiredKey, Subzones: true},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Records []struct {
					Hostname string `json:"hostname"`
				} `json:"passive_dns"`
			}
			err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/api/v1/indicators/domain/" + q.Domain + "/passive_dns",
					Header: map[string]string{"Authorization": bearer(k)}}
			}, &r)
			for _, x := range r.Records {
				q.Emit(x.Hostname)
			}
			return err
		})
}

func virusTotal(base string) Source {
	return New(Info{Name: "virustotal", Website: "https://www.virustotal.com", Category: PDNS, Key: RequiredKey, Subzones: true,
		Rate: 4, Per: time.Minute, Timeout: 3 * time.Minute},
		func(ctx context.Context, q *Query) error {
			cursor := ""
			for range 50 {
				u := base + "/api/v3/domains/" + q.Domain + "/subdomains?limit=40"
				if cursor != "" {
					u += "&cursor=" + url.QueryEscape(cursor)
				}
				var r struct {
					Data []struct {
						ID string `json:"id"`
					} `json:"data"`
					Meta struct {
						Cursor string `json:"cursor"`
					} `json:"meta"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: u, Header: map[string]string{"x-apikey": k}}
				}, &r); err != nil {
					return err
				}
				for _, d := range r.Data {
					q.Emit(d.ID)
				}
				if cursor = r.Meta.Cursor; cursor == "" {
					return nil
				}
			}
			return errPages
		})
}

func securityTrails(base string) Source {
	return New(Info{Name: "securitytrails", Website: "https://securitytrails.com", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Subdomains []string `json:"subdomains"`
			}
			err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/v1/domain/" + q.Domain + "/subdomains?children_only=false&include_inactive=true",
					Header: map[string]string{"APIKEY": k}}
			}, &r)
			for _, s := range r.Subdomains {
				emitRelative(q, s)
			}
			return err
		})
}

func chaos(base string) Source {
	return New(Info{Name: "chaos", Website: "https://chaos.projectdiscovery.io", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Subdomains []string `json:"subdomains"`
			}
			err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/dns/" + q.Domain + "/subdomains", Header: map[string]string{"Authorization": k}}
			}, &r)
			for _, s := range r.Subdomains {
				emitRelative(q, s)
			}
			return err
		})
}

func bevigil(base string) Source {
	return New(Info{Name: "bevigil", Website: "https://bevigil.com/osint-api", Category: PDNS, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Subdomains []string `json:"subdomains"`
			}
			err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/api/" + q.Domain + "/subdomains/", Header: map[string]string{"X-Access-Token": k}}
			}, &r)
			for _, s := range r.Subdomains {
				q.Emit(s)
			}
			return err
		})
}

// ---- Web archives ----

// emitURLHost emits the host of an archived URL.
func emitURLHost(q *Query, raw string) {
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	if i := strings.IndexAny(raw, "/?#"); i >= 0 {
		raw = raw[:i]
	}
	if u, err := url.QueryUnescape(raw); err == nil {
		raw = u
	}
	q.EmitText(raw)
}

func wayback(base string) Source {
	return New(Info{Name: "wayback", Website: "https://web.archive.org", Category: Archive, Subzones: true, Unsteady: true, Timeout: 75 * time.Second},
		func(ctx context.Context, q *Query) error {
			// Collapsing on the start of the URL key keeps only a few rows per
			// host and directory, which is far smaller than collapsing on the
			// whole key.
			u := base + "/cdx/search/cdx?matchType=domain&fl=original&collapse=urlkey:" +
				strconv.Itoa(len(q.Domain)+14) + "&limit=200000&url=" + q.Domain
			return q.Lines(ctx, Get(u, nil), func(l string) bool { emitURLHost(q, l); return true })
		})
}

func commonCrawl(base string) Source {
	return New(Info{Name: "commoncrawl", Website: "https://commoncrawl.org", Category: Archive, Reserve: true, Subzones: true, Unsteady: true, Timeout: 90 * time.Second},
		func(ctx context.Context, q *Query) error {
			var idx []struct {
				API string `json:"cdx-api"`
			}
			if err := q.JSON(ctx, Get(base+"/collinfo.json", nil), &idx); err != nil {
				return err
			}
			// The three newest crawls; older ones overlap heavily.
			for _, ix := range idx[:min(3, len(idx))] {
				err := q.Lines(ctx, Get(ix.API+"?output=text&fl=url&limit=50000&url="+url.QueryEscape("*."+q.Domain), nil),
					func(l string) bool { emitURLHost(q, l); return true })
				var se *StatusError
				if errors.As(err, &se) && se.Code == 404 {
					continue // no captures in this crawl
				}
				if err != nil {
					return err
				}
			}
			return nil
		})
}

// ---- Internet scanners ----

func urlscan(base string) Source {
	return New(Info{Name: "urlscan", Website: "https://urlscan.io", Category: Scan, Key: OptionalKey},
		func(ctx context.Context, q *Query) error {
			pages := 2
			if q.HasKey() {
				pages = 10
			}
			query := url.QueryEscape("page.apexDomain:" + q.Domain + " OR task.apexDomain:" + q.Domain)
			after := ""
			for range pages {
				u := base + "/api/v1/search/?size=100&q=" + query
				if after != "" {
					u += "&search_after=" + url.QueryEscape(after)
				}
				var r struct {
					Results []struct {
						Task struct{ Domain, URL string } `json:"task"`
						Page struct{ Domain, URL string } `json:"page"`
						Sort []any                        `json:"sort"`
					} `json:"results"`
					More bool `json:"has_more"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: u, Header: map[string]string{"api-key": k}}
				}, &r); err != nil {
					return err
				}
				for _, x := range r.Results {
					q.Emit(x.Task.Domain)
					q.Emit(x.Page.Domain)
					emitURLHost(q, x.Task.URL)
					emitURLHost(q, x.Page.URL)
				}
				if !r.More || len(r.Results) == 0 {
					return nil
				}
				var parts []string
				for _, v := range r.Results[len(r.Results)-1].Sort {
					if f, ok := v.(float64); ok {
						parts = append(parts, strconv.FormatInt(int64(f), 10))
					} else {
						parts = append(parts, fmt.Sprint(v))
					}
				}
				after = strings.Join(parts, ",")
			}
			return nil
		})
}

// shodan checks the key first: the domain API also answered requests with an
// invalid one, so that a mistyped key seemed to work. The check costs nothing.
func shodan(base string) Source {
	return New(Info{Name: "shodan", Website: "https://www.shodan.io", Category: Scan, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var plan struct{}
			if err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/api-info?key=" + url.QueryEscape(k)}
			}, &plan); err != nil {
				return err
			}
			for page := 1; page <= 20; page++ {
				var r struct {
					Subdomains []string `json:"subdomains"`
					More       bool     `json:"more"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: fmt.Sprintf("%s/dns/domain/%s?key=%s&page=%d", base, q.Domain, url.QueryEscape(k), page)}
				}, &r); err != nil {
					return err
				}
				for _, s := range r.Subdomains {
					emitRelative(q, s)
				}
				if !r.More {
					return nil
				}
			}
			return errPages
		})
}

func leakix(base string) Source {
	return New(Info{Name: "leakix", Website: "https://leakix.net", Category: Scan, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r []struct {
				Subdomain string `json:"subdomain"`
			}
			err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/api/subdomains/" + q.Domain,
					Header: map[string]string{"api-key": k, "Accept": "application/json"}}
			}, &r)
			for _, x := range r {
				q.Emit(x.Subdomain)
			}
			return err
		})
}

func fullhunt(base string) Source {
	return New(Info{Name: "fullhunt", Website: "https://fullhunt.io", Category: Scan, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Hosts []string `json:"hosts"`
			}
			err := q.JSON(ctx, func(k string) Request {
				return Request{URL: base + "/api/v1/domain/" + q.Domain + "/subdomains", Header: map[string]string{"X-API-KEY": k}}
			}, &r)
			for _, h := range r.Hosts {
				q.Emit(h)
			}
			return err
		})
}

// ---- Search engine and code search, through their official APIs ----

func brave(base string) Source {
	return New(Info{Name: "brave", Website: "https://brave.com/search/api", Category: Search, Key: RequiredKey},
		func(ctx context.Context, q *Query) error {
			// Each round excludes the hosts already seen, so the result pages
			// go to new hosts.
			seen := map[string]bool{}
			query := "site:" + q.Domain
			for range 5 {
				u := base + "/res/v1/web/search?count=20&q=" + url.QueryEscape(query)
				var r struct {
					Web struct {
						Results []struct {
							URL string `json:"url"`
						} `json:"results"`
					} `json:"web"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: u, Header: map[string]string{"X-Subscription-Token": k, "Accept": "application/json"}}
				}, &r); err != nil {
					return err
				}
				fresh := false
				for _, x := range r.Web.Results {
					pu, err := url.Parse(x.URL)
					if err != nil || seen[pu.Hostname()] {
						continue
					}
					h := pu.Hostname()
					seen[h], fresh = true, true
					q.Emit(h)
					if len(query) < 350 && h != q.Domain {
						query += " -site:" + h
					}
				}
				if !fresh {
					return nil
				}
			}
			return errPages
		})
}

func github(base string) Source {
	return New(Info{Name: "github", Website: "https://github.com", Category: Code, Key: RequiredKey,
		Rate: 9, Per: time.Minute, Timeout: 2 * time.Minute},
		func(ctx context.Context, q *Query) error {
			for page := 1; page <= 10; page++ {
				u := fmt.Sprintf("%s/search/code?per_page=100&page=%d&q=%s", base, page, url.QueryEscape(`"`+q.Domain+`"`))
				var r struct {
					Total int `json:"total_count"`
					Items []struct {
						Matches []struct {
							Fragment string `json:"fragment"`
						} `json:"text_matches"`
					} `json:"items"`
				}
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: u, Header: map[string]string{
						"Authorization": bearer(k), "Accept": "application/vnd.github.text-match+json"}}
				}, &r); err != nil {
					return err
				}
				for _, it := range r.Items {
					for _, m := range it.Matches {
						q.EmitText(m.Fragment)
					}
				}
				if len(r.Items) == 0 || page*100 >= r.Total {
					return nil
				}
			}
			return errPages
		})
}

// netlas documents its search as open, but without a key it soon refuses.
func netlas(base string) Source {
	return New(Info{Name: "netlas", Website: "https://netlas.io", Category: PDNS, Key: RequiredKey, Subzones: true},
		func(ctx context.Context, q *Query) error {
			const size = 20
			for page := range 20 {
				var r struct {
					Items []struct {
						Data struct {
							Domain string `json:"domain"`
						} `json:"data"`
					} `json:"items"`
				}
				u := fmt.Sprintf("%s/api/domains/?q=%s&source_type=include&start=%d", base, url.QueryEscape("domain:*."+q.Domain), page*size)
				if err := q.JSON(ctx, func(k string) Request {
					return Request{URL: u, Header: map[string]string{"Authorization": bearer(k)}}
				}, &r); err != nil {
					return err
				}
				for _, i := range r.Items {
					q.Emit(i.Data.Domain)
				}
				if len(r.Items) < size {
					return nil
				}
			}
			return errPages
		})
}

// mySSL lists hosts whose TLS configuration somebody had tested.
func mySSL(base string) Source {
	return New(Info{Name: "myssl", Website: "https://myssl.com", Category: PDNS, Reserve: true},
		func(ctx context.Context, q *Query) error {
			var r struct {
				Code int `json:"code"`
				Data []struct {
					Domain string `json:"domain"`
				} `json:"data"`
			}
			if err := q.JSON(ctx, Get(base+"/api/v1/discover_sub_domain?domain="+q.Domain, nil), &r); err != nil {
				return err
			}
			if r.Code != 0 {
				return apiError("")
			}
			for _, d := range r.Data {
				q.Emit(d.Domain)
			}
			return nil
		})
}
