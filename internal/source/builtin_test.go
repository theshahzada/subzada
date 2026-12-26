package source

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A fixture imitates one service. It checks that the request is what the
// service documents, and answers in the service's format.
type fixture struct {
	key   string // configured API key; empty for sources that need none
	serve http.HandlerFunc
	want  []string // names that must come out, in any order
}

const testKey = "SECRETKEY123"

// expect fails the request, and with it the test, unless every condition holds.
func expect(w http.ResponseWriter, r *http.Request, conds ...bool) bool {
	for i, c := range conds {
		if !c {
			http.Error(w, fmt.Sprintf("condition %d failed for %s", i, r.URL), http.StatusTeapot)
			return false
		}
	}
	return true
}

func body(r *http.Request) map[string]any {
	var m map[string]any
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &m)
	return m
}

func unbase64(s string) string {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		b, _ = base64.URLEncoding.DecodeString(s)
	}
	return string(b)
}

// reply checks path and one header or query value, and sends text.
func reply(path, where, name, value, text string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := value
		switch where {
		case "header":
			got = r.Header.Get(name)
		case "query":
			got = r.URL.Query().Get(name)
		}
		if expect(w, r, r.URL.Path == path, got == value) {
			fmt.Fprint(w, text)
		}
	}
}

var fixtures = map[string]fixture{
	"crtsh": {"", func(w http.ResponseWriter, r *http.Request) {
		if expect(w, r, r.URL.Query().Get("q") == "%.example.com", r.URL.Query().Get("output") == "json") {
			fmt.Fprint(w, `[{"common_name":"a.example.com","name_value":"b.example.com\n*.c.example.com"}]`)
		}
	}, []string{"a.example.com", "b.example.com", "*.c.example.com"}},
	"crtname": {"", reply("/v1/search", "query", "apex", "example.com", "example.com\n*.a.example.com\nb.example.com\n"),
		[]string{"*.a.example.com", "b.example.com"}},
	"certspotter": {testKey, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if !expect(w, r, r.URL.Path == "/v1/issuances", r.Header.Get("Authorization") == "Bearer "+testKey, q.Get("include_subdomains") == "true", q.Get("expand") == "dns_names") {
			return
		}
		switch q.Get("after") {
		case "":
			fmt.Fprint(w, `[{"id":"1","dns_names":["a.example.com"]},{"id":"2","dns_names":["b.example.com"]}]`)
		case "2":
			fmt.Fprint(w, `[{"id":"3","dns_names":["c.example.com"]}]`)
		default:
			fmt.Fprint(w, `[]`)
		}
	}, []string{"a.example.com", "b.example.com", "c.example.com"}},
	"merklemap": {testKey, func(w http.ResponseWriter, r *http.Request) {
		if expect(w, r, r.Header.Get("Authorization") == "Bearer "+testKey, r.URL.Query().Get("query") == "*.example.com") {
			fmt.Fprintf(w, `{"count":2,"results":[{"hostname":"p%s.example.com"}]}`, r.URL.Query().Get("page"))
		}
	}, []string{"p0.example.com", "p1.example.com"}},
	"racent": {"", func(w http.ResponseWriter, r *http.Request) {
		if p := r.URL.Query().Get("page"); expect(w, r, r.URL.Path == "/tool/query_ctlog", r.URL.Query().Get("keyword") == "example.com", p <= "2") {
			fmt.Fprintf(w, `{"code":0,"data":{"total_pages":2,"list":[{"subjectcn":"c%[1]s.example.com","dnsnames":["n%[1]s.example.com"]}]}}`, p)
		}
	}, []string{"c1.example.com", "n1.example.com", "c2.example.com", "n2.example.com"}},
	"netlas": {testKey, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if !expect(w, r, r.URL.Path == "/api/domains/", r.Header.Get("Authorization") == "Bearer "+testKey, q.Get("q") == "domain:*.example.com") {
			return
		}
		if q.Get("start") == "0" {
			fmt.Fprint(w, `{"items":[{"data":{"domain":"a.example.com"}}`+strings.Repeat(`,{"data":{"domain":"b.example.com"}}`, 19)+`]}`)
		} else if expect(w, r, q.Get("start") == "20") {
			fmt.Fprint(w, `{"items":[{"data":{"domain":"c.example.com"}}]}`)
		}
	}, []string{"a.example.com", "b.example.com", "c.example.com"}},
	"myssl": {"", reply("/api/v1/discover_sub_domain", "query", "domain", "example.com", `{"code":0,"data":[{"ip":"192.0.2.1","domain":"a.example.com"}]}`),
		[]string{"a.example.com"}},
	"hackertarget": {testKey, reply("/hostsearch/", "query", "apikey", testKey, "a.example.com,192.0.2.1\nb.example.com,192.0.2.2\n"),
		[]string{"a.example.com", "b.example.com"}},
	"rapiddns": {"", func(w http.ResponseWriter, r *http.Request) {
		if expect(w, r, r.URL.Path == "/subdomain/example.com") {
			fmt.Fprintf(w, `<td>r%s.example.com</td><a href="/subdomain/example.com?page=2">2</a>`, r.URL.Query().Get("page"))
		}
	}, []string{"r1.example.com", "r2.example.com"}},
	"anubis": {"", reply("/anubis/subdomains/example.com", "", "", "", `["a.example.com","b.example.com"]`), []string{"a.example.com", "b.example.com"}},
	"thc": {"", func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if !expect(w, r, r.Method == "POST", r.URL.Path == "/api/v1/lookup/subdomains", b["domain"] == "example.com") {
			return
		}
		if b["page_state"] == "" {
			fmt.Fprint(w, `{"domains":[{"domain":"a.example.com"}],"next_page_state":"more"}`)
		} else {
			fmt.Fprint(w, `{"domains":[{"domain":"b.example.com"}],"next_page_state":""}`)
		}
	}, []string{"a.example.com", "b.example.com"}},
	"subdomaincenter": {testKey, reply("/", "header", "X-API-Key", testKey, `["a.example.com"]`), []string{"a.example.com"}},
	"subdomainapp":    {"", reply("/v1/query", "query", "domain", "example.com", `{"domain":"example.com","count":2,"total":2,"subdomains":["a.example.com","b.example.com"]}`), []string{"a.example.com", "b.example.com"}},
	"sitedossier": {"", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/parentdomain/example.com" {
			fmt.Fprint(w, `<a href="/site/a.example.com">x</a> <a href="/parentdomain/example.com/101"><b>Show next 100 items</b></a>`)
		} else if expect(w, r, r.URL.Path == "/parentdomain/example.com/101") {
			fmt.Fprint(w, `<a href="/site/b.example.com">x</a>`)
		}
	}, []string{"a.example.com", "b.example.com"}},
	"alienvault": {testKey, reply("/api/v1/indicators/domain/example.com/passive_dns", "header", "Authorization", "Bearer "+testKey,
		`{"passive_dns":[{"hostname":"a.example.com"}]}`), []string{"a.example.com"}},
	"virustotal": {testKey, func(w http.ResponseWriter, r *http.Request) {
		if !expect(w, r, r.URL.Path == "/api/v3/domains/example.com/subdomains", r.Header.Get("x-apikey") == testKey) {
			return
		}
		if r.URL.Query().Get("cursor") == "" {
			fmt.Fprint(w, `{"data":[{"id":"a.example.com"}],"meta":{"cursor":"n=="}}`)
		} else {
			fmt.Fprint(w, `{"data":[{"id":"b.example.com"}],"meta":{}}`)
		}
	}, []string{"a.example.com", "b.example.com"}},
	"securitytrails": {testKey, reply("/v1/domain/example.com/subdomains", "header", "APIKEY", testKey, `{"subdomains":["a","b.c"]}`),
		[]string{"a.example.com", "b.c.example.com"}},
	"chaos": {testKey, reply("/dns/example.com/subdomains", "header", "Authorization", testKey, `{"subdomains":["a","*","*.b"]}`),
		[]string{"a.example.com", "*.b.example.com"}},
	"bevigil": {testKey, reply("/api/example.com/subdomains/", "header", "X-Access-Token", testKey, `{"subdomains":["a.example.com"]}`), []string{"a.example.com"}},
	"wayback": {"", func(w http.ResponseWriter, r *http.Request) {
		if expect(w, r, r.URL.Path == "/cdx/search/cdx", r.URL.Query().Get("url") == "example.com", r.URL.Query().Get("matchType") == "domain") {
			fmt.Fprint(w, "http://a.example.com:80/x?y=other.example.com\nhttps://user@b.example.com/\nhttp://evil-example.com/\n")
		}
	}, []string{"a.example.com", "b.example.com"}},
	"commoncrawl": {"", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/collinfo.json":
			fmt.Fprintf(w, `[{"cdx-api":"http://%[1]s/one"},{"cdx-api":"http://%[1]s/two"}]`, r.Host)
		case "/one":
			http.Error(w, `{"message":"No Captures found"}`, http.StatusNotFound)
		default:
			fmt.Fprint(w, "https://a.example.com/page\n")
		}
	}, []string{"a.example.com"}},
	"urlscan": {testKey, func(w http.ResponseWriter, r *http.Request) {
		if !expect(w, r, r.Header.Get("api-key") == testKey) {
			return
		}
		if a := r.URL.Query().Get("search_after"); a == "" {
			fmt.Fprint(w, `{"results":[{"task":{"domain":"a.example.com"},"page":{"url":"https://b.example.com/x"},"sort":[1700000000000,"id-1"]}],"has_more":true}`)
		} else if expect(w, r, a == "1700000000000,id-1") {
			fmt.Fprint(w, `{"results":[{"page":{"domain":"c.example.com"},"sort":[1,"x"]}],"has_more":false}`)
		}
	}, []string{"a.example.com", "b.example.com", "c.example.com"}},
	"shodan": {testKey, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api-info" && r.URL.Query().Get("key") == testKey {
			fmt.Fprint(w, `{"plan":"dev","query_credits":100}`)
			return
		}
		if expect(w, r, r.URL.Path == "/dns/domain/example.com", r.URL.Query().Get("key") == testKey) {
			p := r.URL.Query().Get("page")
			fmt.Fprintf(w, `{"subdomains":["s%s"],"more":%v}`, p, p == "1")
		}
	}, []string{"s1.example.com", "s2.example.com"}},
	"leakix":   {testKey, reply("/api/subdomains/example.com", "header", "api-key", testKey, `[{"subdomain":"a.example.com"}]`), []string{"a.example.com"}},
	"fullhunt": {testKey, reply("/api/v1/domain/example.com/subdomains", "header", "X-API-KEY", testKey, `{"hosts":["a.example.com"]}`), []string{"a.example.com"}},
	"brave": {testKey, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("q")
		if !expect(w, r, r.Header.Get("X-Subscription-Token") == testKey, strings.HasPrefix(q, "site:example.com")) {
			return
		}
		if strings.Contains(q, "-site:a.example.com") {
			fmt.Fprint(w, `{"web":{"results":[{"url":"https://b.example.com/"}]}}`)
		} else {
			fmt.Fprint(w, `{"web":{"results":[{"url":"https://a.example.com/x"}]}}`)
		}
	}, []string{"a.example.com", "b.example.com"}},
	"github": {testKey, reply("/search/code", "header", "Authorization", "Bearer "+testKey,
		`{"total_count":1,"items":[{"text_matches":[{"fragment":"url = https://a.example.com/v1"}]}]}`), []string{"a.example.com"}},
	"bufferover": {testKey, func(w http.ResponseWriter, r *http.Request) {
		if expect(w, r, r.URL.Path == "/dns", r.URL.Query().Get("q") == ".example.com", r.Header.Get("x-api-key") == testKey) {
			fmt.Fprint(w, `{"Meta":{"Errors":null},"FDNS_A":["192.0.2.1,a.example.com"],"RDNS":null,"Results":["192.0.2.1,abc,,b.example.com"]}`)
		}
	}, []string{"a.example.com", "b.example.com"}},
	"builtwith": {testKey, reply("/v21/api.json", "query", "KEY", testKey,
		`{"Results":[{"Result":{"Paths":[{"Domain":"example.com","SubDomain":"a"},{"Domain":"example.com","SubDomain":""}]}}],"Errors":[]}`), []string{"a.example.com"}},
	"c99": {testKey, reply("/subdomainfinder", "query", "key", testKey, `{"success":true,"subdomains":[{"subdomain":"a.example.com"}]}`), []string{"a.example.com"}},
	"censys": {testKey + ":org-7", func(w http.ResponseWriter, r *http.Request) {
		if expect(w, r, r.Method == "POST", r.URL.Path == "/v3/global/search/query", r.Header.Get("Authorization") == "Bearer "+testKey, r.Header.Get("X-Organization-ID") == "org-7",
			body(r)["query"] == "cert.names: example.com") {
			fmt.Fprint(w, `{"result":{"hits":[{"certificate_v1":{"resource":{"names":["a.example.com","*.b.example.com"]}}}],"next_page_token":""}}`)
		}
	}, []string{"a.example.com", "*.b.example.com"}},
	"chinaz": {testKey, reply("/single/alexa", "query", "key", testKey,
		`{"StateCode":1,"Reason":"ok","Result":{"ContributingSubdomainList":[{"DataUrl":"a.example.com"}]}}`), []string{"a.example.com"}},
	"dnsdb": {testKey, func(w http.ResponseWriter, r *http.Request) {
		if !expect(w, r, r.URL.Path == "/dnsdb/v2/lookup/rrset/name/*.example.com", r.Header.Get("X-API-Key") == testKey) {
			return
		}
		if r.URL.Query().Get("offset") == "0" {
			fmt.Fprint(w, `{"cond":"begin"}`+"\n"+`{"obj":{"rrname":"a.example.com."}}`+"\n"+`{"cond":"limited","msg":"Result limit reached"}`+"\n")
		} else if expect(w, r, r.URL.Query().Get("offset") == "1") {
			fmt.Fprint(w, `{"cond":"begin"}`+"\n"+`{"obj":{"rrname":"b.example.com."}}`+"\n"+`{"cond":"succeeded"}`+"\n")
		}
	}, []string{"a.example.com.", "b.example.com."}},
	"dnsrepo": {"tok:" + testKey, func(w http.ResponseWriter, r *http.Request) {
		if expect(w, r, r.Header.Get("X-API-Access") == "tok", r.URL.Query().Get("apikey") == testKey) {
			fmt.Fprint(w, `[{"domain":"a.example.com"}]`)
		}
	}, []string{"a.example.com"}},
	"fofa": {"me@example.org:" + testKey, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if expect(w, r, r.URL.Path == "/api/v1/search/all", q.Get("email") == "me@example.org", q.Get("key") == testKey, unbase64(q.Get("qbase64")) == `domain="example.com"`) {
			fmt.Fprint(w, `{"error":false,"results":["https://a.example.com:8443","b.example.com"]}`)
		}
	}, []string{"https://a.example.com:8443", "b.example.com"}},
	"hunter": {testKey, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if expect(w, r, r.URL.Path == "/openApi/search", q.Get("api-key") == testKey, unbase64(q.Get("search")) == `domain="example.com"`) {
			fmt.Fprintf(w, `{"code":200,"data":{"total":150,"arr":[{"domain":"h%s.example.com"}]}}`, q.Get("page"))
		}
	}, []string{"h1.example.com", "h2.example.com"}},
	"dnsdumpster": {testKey, reply("/domain/example.com", "header", "X-API-Key", testKey,
		`{"a":[{"host":"a.example.com","ips":[{"ip":"192.0.2.1"}]}],"cname":[{"host":"b.example.com"}],"mx":[],"ns":[{"host":"ns1.example.net"}],"total_a_recs":1}`),
		[]string{"a.example.com", "b.example.com"}},
	"whoisfreaks": {testKey, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if expect(w, r, r.URL.Path == "/v1.0/subdomains", q.Get("apiKey") == testKey, q.Get("domain") == "example.com") {
			fmt.Fprintf(w, `{"status":true,"current_page":%s,"total_pages":2,"subdomains":[{"subdomain":"p%s.example.com"}]}`, q.Get("page"), q.Get("page"))
		}
	}, []string{"p1.example.com", "p2.example.com"}},
	"driftnet": {testKey, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if expect(w, r, r.URL.Path == "/v1/domain/fdns", r.Header.Get("Authorization") == "Bearer "+testKey, q.Get("host") == "example.com", q.Get("summarize") == "host") {
			fmt.Fprint(w, `{"summary":{"other":0,"values":{"a.example.com":3,"ns1.example.net":9}}}`)
		}
	}, []string{"a.example.com"}},
	"odin": {testKey, func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		if !expect(w, r, r.Method == "POST", r.URL.Path == "/v1/domain/subdomain/search", r.Header.Get("X-API-Key") == testKey, b["domain"] == "example.com") {
			return
		}
		if b["start"] == nil {
			fmt.Fprint(w, `{"data":["a.example.com"],"pagination":{"last":[17,"a"],"limit":100,"total":2}}`)
		} else if expect(w, r, fmt.Sprint(b["start"]) == "[17 a]") {
			fmt.Fprint(w, `{"data":["b.example.com"],"pagination":{"last":[18,"b"],"limit":100,"total":2}}`)
		}
	}, []string{"a.example.com", "b.example.com"}},
	"onyphe": {testKey, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if !expect(w, r, r.URL.Path == "/api/v2/search/", r.Header.Get("Authorization") == "bearer "+testKey, q.Get("q") == "category:datascan domain:example.com") {
			return
		}
		if q.Get("page") == "1" {
			fmt.Fprint(w, `{"error":0,"max_page":2,"results":[{"hostname":["a.example.com","b.example.com"]},{"ip":"192.0.2.1"}]}`)
		} else {
			fmt.Fprint(w, `{"error":0,"max_page":2,"results":[{"hostname":"c.example.com"}]}`)
		}
	}, []string{"a.example.com", "b.example.com", "c.example.com"}},
	"validin": {testKey, reply("/api/axon/domain/subdomains/example.com", "header", "Authorization", "Bearer "+testKey,
		`{"status":"finished","records":{"subdomains":[{"value":"a.example.com"},{"value":"b.c.example.com"}]},"limited":false}`),
		[]string{"a.example.com", "b.c.example.com"}},
	"intelx": {"2.intelx.io:" + testKey, func(w http.ResponseWriter, r *http.Request) {
		if !expect(w, r, r.URL.Query().Get("k") == testKey) {
			return
		}
		if r.URL.Path == "/phonebook/search" {
			if expect(w, r, body(r)["term"] == "example.com") {
				fmt.Fprint(w, `{"id":"job-1","status":0}`)
			}
		} else if expect(w, r, r.URL.Path == "/phonebook/search/result", r.URL.Query().Get("id") == "job-1") {
			fmt.Fprint(w, `{"selectors":[{"selectorvalue":"a.example.com"}],"status":1}`)
		}
	}, []string{"a.example.com"}},
	"profundis": {testKey, func(w http.ResponseWriter, r *http.Request) {
		if expect(w, r, r.URL.Path == "/api/v2/common/data/subdomains", r.Header.Get("X-API-KEY") == testKey, body(r)["domain"] == "example.com") {
			fmt.Fprint(w, "data: a.example.com\n\ndata: b.example.com\n")
		}
	}, []string{"a.example.com", "b.example.com"}},
	"quake": {testKey, func(w http.ResponseWriter, r *http.Request) {
		if expect(w, r, r.URL.Path == "/api/v3/search/quake_service", r.Header.Get("X-QuakeToken") == testKey, body(r)["query"] == "domain: example.com") {
			fmt.Fprint(w, `{"code":0,"message":"Successful.","data":[{"service":{"http":{"host":"a.example.com"}}}],"meta":{"pagination":{"total":1}}}`)
		}
	}, []string{"a.example.com"}},
	"robtex": {testKey, func(w http.ResponseWriter, r *http.Request) {
		if !expect(w, r, r.URL.Query().Get("key") == testKey) {
			return
		}
		switch r.URL.Path {
		case "/pdns/forward/example.com":
			fmt.Fprint(w, `{"rrtype":"A","rrdata":"192.0.2.1"}`+"\n"+`{"rrtype":"MX","rrdata":"mx.example.com"}`+"\n")
		case "/pdns/reverse/192.0.2.1":
			fmt.Fprint(w, `{"rrtype":"A","rrdata":"a.example.com"}`+"\n")
		default:
			http.NotFound(w, r)
		}
	}, []string{"mx.example.com", "a.example.com"}},
	"threatbook": {testKey, reply("/v3/domain/sub_domains", "query", "apikey", testKey,
		`{"response_code":0,"verbose_msg":"Ok","data":{"sub_domains":{"total":"1","data":["a.example.com"]}}}`), []string{"a.example.com"}},
	"whoisxmlapi": {testKey, reply("/api/v1", "query", "apiKey", testKey, `{"result":{"count":1,"records":[{"domain":"a.example.com"}]}}`), []string{"a.example.com"}},
	"zoomeye": {"zoomeye.ai:" + testKey, func(w http.ResponseWriter, r *http.Request) {
		b := body(r)
		q, _ := b["qbase64"].(string)
		if expect(w, r, r.URL.Path == "/v2/search", r.Header.Get("API-KEY") == testKey, unbase64(q) == `domain="example.com"`) {
			fmt.Fprint(w, `{"code":60000,"message":"success","total":1,"data":[{"domain":"a.example.com"}]}`)
		}
	}, []string{"a.example.com"}},
}

// serveAll starts one server for each fixture.
func serveAll(t *testing.T, wrap func(http.Handler) http.Handler) []Source {
	t.Helper()
	endpoints := map[string]string{}
	for name, f := range fixtures {
		srv := httptest.NewServer(wrap(f.serve))
		t.Cleanup(srv.Close)
		endpoints[name] = srv.URL
	}
	return Builtin(endpoints)
}

func runSource(t *testing.T, s Source, keys []string) (names []string, status, reason string) {
	t.Helper()
	in := s.Info()
	r, err := NewRunner(RunnerConfig{Sources: []Source{s}, Only: []string{in.Name}, Keys: map[string][]string{in.Name: keys},
		Rates: map[string]string{in.Name: "10000/s"}, Backoff: time.Millisecond, Agent: "subzada/test"})
	if err != nil {
		t.Fatal(err)
	}
	c := &collector{}
	rep := r.Run(t.Context(), "example.com", false, c.emit, nil)
	if len(rep) != 1 {
		t.Fatalf("%s: %d reports", in.Name, len(rep))
	}
	return c.names, rep[0].Status, rep[0].Reason
}

func keysOf(f fixture) []string {
	if f.key == "" {
		return nil
	}
	return []string{f.key}
}

func TestEverySourceReadsItsService(t *testing.T) {
	srcs := serveAll(t, func(h http.Handler) http.Handler { return h })
	if len(srcs) != len(fixtures) {
		t.Errorf("%d sources, but %d fixtures", len(srcs), len(fixtures))
	}
	for _, s := range srcs {
		name := s.Info().Name
		t.Run(name, func(t *testing.T) {
			f, ok := fixtures[name]
			if !ok {
				t.Fatal("no fixture")
			}
			got, status, reason := runSource(t, s, keysOf(f))
			if status != "ok" {
				t.Fatalf("%s: %s", status, reason)
			}
			for _, w := range f.want {
				if !slices.Contains(got, w) {
					t.Errorf("%s is missing from %v", w, got)
				}
			}
		})
	}
}

// The service answers only for registered domains.
func TestCrtNameAsksForTheRegisteredDomain(t *testing.T) {
	for domain, want := range map[string]string{"dev.example.co.uk": "example.co.uk", "example.com": "example.com"} {
		asked := ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked = r.URL.Query().Get("apex")
			fmt.Fprintln(w, "a."+domain+"\nother."+want)
		}))
		r, err := NewRunner(RunnerConfig{Sources: []Source{crtName(srv.URL)}})
		if err != nil {
			t.Fatal(err)
		}
		c := &collector{}
		r.Run(t.Context(), domain, false, c.emit, nil)
		srv.Close()
		if asked != want {
			t.Errorf("%s: asked for %q", domain, asked)
		}
		if !slices.Contains(c.names, "a."+domain) {
			t.Errorf("%s: %v", domain, c.names)
		}
	}
}

func TestSourcesReportFailures(t *testing.T) {
	for _, c := range []struct {
		name string
		h    http.HandlerFunc
	}{
		{"server error", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "down", http.StatusServiceUnavailable) }},
		{"key rejected", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusUnauthorized) }},
	} {
		srcs := serveAll(t, func(http.Handler) http.Handler { return c.h })
		for _, s := range srcs {
			name := s.Info().Name
			names, status, reason := runSource(t, s, keysOf(fixtures[name]))
			if status != "failed" || reason == "" || len(names) > 0 {
				t.Errorf("%s, %s: status %s, reason %q, names %v", c.name, name, status, reason, names)
			}
			if strings.Contains(reason, testKey) {
				t.Errorf("%s: the reason contains the API key: %s", name, reason)
			}
		}
	}
}

// Nobody should need to read Chinese to learn that a limit is reached.
func TestLimitInChinese(t *testing.T) {
	if got := apiError("CTLog 查询超过限制").Error(); got != "its query limit is reached" {
		t.Error(got)
	}
}

func TestSourcesReportErrorsInSuccessfulResponses(t *testing.T) {
	for name, answer := range map[string]string{
		"crtname":      "internal error",
		"hackertarget": "API count exceeded - Increase Quota with Membership",
		"bufferover":   `{"Meta":{"Errors":["Daily quota exceeded"]}}`,
		"builtwith":    `{"Results":[],"Errors":[{"Message":"Bad key"}]}`,
		"c99":          `{"success":false,"error":"Invalid key"}`,
		"chinaz":       `{"StateCode":0,"Reason":"key error","Result":null}`,
		"dnsdb":        `{"cond":"failed","msg":"Quota exceeded"}`,
		"dnsrepo":      `{"status":"error","reason":"bad token"}`,
		"fofa":         `{"error":true,"errmsg":"Account Invalid"}`,
		"dnsdumpster":  `{"error":"Rate limit exceeded"}`,
		"hunter":       `{"code":401,"message":"Token expired","data":null}`,
		"onyphe":       `{"error":12,"text":"no credits","results":[]}`,
		"validin":      `{"error":"not allowed"}`,
		"quake":        `{"code":"q3005","message":"Too many requests","data":{}}`,
		"threatbook":   `{"response_code":-1,"verbose_msg":"Invalid Access IP"}`,
		"zoomeye":      `{"code":50000,"message":"no credits"}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, answer) }))
		for _, s := range Builtin(map[string]string{name: srv.URL}) {
			if s.Info().Name != name {
				continue
			}
			if _, status, reason := runSource(t, s, keysOf(fixtures[name])); status != "failed" || reason == "" {
				t.Errorf("%s: status %s, reason %q", name, status, reason)
			}
		}
		srv.Close()
	}
}

func TestHostInKeyMustBelongToTheService(t *testing.T) {
	for _, s := range Builtin(nil) {
		if n := s.Info().Name; n != "intelx" && n != "zoomeye" {
			continue
		}
		// The host is not contacted at all: the check fails before any request.
		_, status, reason := runSource(t, s, []string{"attacker.invalid:" + testKey})
		if status != "failed" || !strings.Contains(reason, "host in the API key") {
			t.Errorf("%s: %s, %s", s.Info().Name, status, reason)
		}
	}
}

func TestBuiltinInfo(t *testing.T) {
	for _, s := range Builtin(nil) {
		in := s.Info()
		if !pluginName.MatchString(in.Name) || !strings.HasPrefix(in.Website, "http") || in.Rate < 1 || in.Timeout <= 0 {
			t.Errorf("incomplete: %+v", in)
		}
	}
}

// The domain API of Shodan answered invalid keys too, so the key is checked
// before anything is asked there.
func TestShodanRejectsAnInvalidKey(t *testing.T) {
	var asked atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api-info" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		asked.Add(1)
		fmt.Fprint(w, `{"subdomains":["www"]}`)
	}))
	defer srv.Close()
	r, err := NewRunner(RunnerConfig{Sources: Builtin(map[string]string{"shodan": srv.URL}), Only: []string{"shodan"}, Keys: map[string][]string{"shodan": {"wrong"}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Run(t.Context(), "example.com", false, func(string, string) bool { return true }, nil) {
		if p.Status == "ok" || p.Reason == "" {
			t.Errorf("an invalid key was accepted: %+v", p)
		}
	}
	if asked.Load() != 0 {
		t.Error("the domain API was asked with an invalid key")
	}
}
