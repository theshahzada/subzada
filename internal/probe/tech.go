package probe

import (
	"net/http"
	"regexp"
	"slices"
	"strings"
)

// signature identifies a product by any one of its marks.
type signature struct {
	name    string
	header  map[string]string // header name to lower-case substring; "" means present
	cookie  string            // cookie name prefix
	body    []string          // lower-case substrings
	script  string            // substring of a script URL
	meta    string            // generator prefix
	version *regexp.Regexp    // applied to Server, X-Powered-By and the ASP.NET version
}

var signatures = []signature{
	// Servers and runtimes
	{name: "nginx", header: map[string]string{"Server": "nginx"}, version: regexp.MustCompile(`nginx/([\d.]+)`)},
	{name: "Apache", header: map[string]string{"Server": "apache"}, version: regexp.MustCompile(`Apache/([\d.]+)`)},
	{name: "Microsoft IIS", header: map[string]string{"Server": "microsoft-iis"}, version: regexp.MustCompile(`IIS/([\d.]+)`)},
	{name: "LiteSpeed", header: map[string]string{"Server": "litespeed"}},
	{name: "OpenResty", header: map[string]string{"Server": "openresty"}, version: regexp.MustCompile(`openresty/([\d.]+)`)},
	{name: "Caddy", header: map[string]string{"Server": "caddy"}},
	{name: "Envoy", header: map[string]string{"Server": "envoy"}},
	{name: "Apache Tomcat", header: map[string]string{"Server": "coyote"}, body: []string{"<h3>apache tomcat/", "<title>apache tomcat"}},
	{name: "Jetty", header: map[string]string{"Server": "jetty"}},
	{name: "Gunicorn", header: map[string]string{"Server": "gunicorn"}},
	{name: "Werkzeug", header: map[string]string{"Server": "werkzeug"}},
	{name: "PHP", header: map[string]string{"X-Powered-By": "php"}, cookie: "PHPSESSID", version: regexp.MustCompile(`PHP/([\d.]+)`)},
	{name: "ASP.NET", header: map[string]string{"X-Aspnet-Version": "", "X-Powered-By": "asp.net"}, cookie: "ASP.NET_SessionId", body: []string{`id="__viewstate"`},
		version: regexp.MustCompile(`aspnet ([\d.]+)`)},
	// Operating systems, as far as the server names them
	{name: "Windows Server", header: map[string]string{"Server": "microsoft-iis"}},
	{name: "Debian", header: map[string]string{"Server": "(debian"}},
	{name: "Ubuntu", header: map[string]string{"Server": "(ubuntu"}},
	{name: "CentOS", header: map[string]string{"Server": "(centos"}},
	{name: "Red Hat", header: map[string]string{"Server": "(red hat"}},
	{name: "Express", header: map[string]string{"X-Powered-By": "express"}},
	{name: "Next.js", header: map[string]string{"X-Powered-By": "next.js"}, body: []string{`id="__next_data__"`}, script: "/_next/static/"},
	{name: "Java", cookie: "JSESSIONID"},
	{name: "Ruby on Rails", header: map[string]string{"X-Rack-Cache": ""}, body: []string{`name="csrf-param" content="authenticity_token"`}},
	{name: "Laravel", cookie: "laravel_session"},
	{name: "Django", cookie: "csrftoken", body: []string{`name="csrfmiddlewaretoken"`}},
	// Content management and shops
	{name: "WordPress", body: []string{"/wp-content/", "/wp-includes/"}, meta: "WordPress"},
	{name: "Drupal", header: map[string]string{"X-Generator": "drupal"}, body: []string{"data-drupal-", "/sites/default/files/"}, meta: "Drupal"},
	{name: "Joomla", body: []string{"/media/jui/", "/media/system/js/core"}, meta: "Joomla"},
	{name: "Shopify", header: map[string]string{"X-Shopid": ""}, body: []string{"cdn.shopify.com"}},
	{name: "Magento", header: map[string]string{"X-Magento-Vary": ""}, body: []string{"mage/cookies", `"magento_`}},
	{name: "Wix", header: map[string]string{"X-Wix-Request-Id": ""}},
	{name: "Squarespace", header: map[string]string{"Server": "squarespace"}},
	{name: "Webflow", body: []string{"data-wf-site="}, meta: "Webflow"},
	{name: "Ghost", meta: "Ghost"},
	{name: "Hugo", meta: "Hugo"},
	{name: "Zendesk", header: map[string]string{"X-Zendesk-Origin-Server": ""}},
	// Browser libraries
	{name: "React", body: []string{"data-reactroot", "react-dom"}},
	{name: "Angular", body: []string{"ng-version="}},
	{name: "Vue.js", body: []string{"data-v-app"}, script: "vue."},
	{name: "jQuery", script: "jquery"},
	{name: "Bootstrap", script: "bootstrap"},
	// Administration, development and operations
	{name: "Jenkins", header: map[string]string{"X-Jenkins": ""}, body: []string{"dashboard [jenkins]"}},
	{name: "GitLab", header: map[string]string{"X-Gitlab-Meta": ""}, cookie: "_gitlab_session", body: []string{`content="gitlab"`}},
	{name: "Gitea", cookie: "i_like_gitea", meta: "Gitea"},
	{name: "Jira", header: map[string]string{"X-Arequestid": ""}, body: []string{`name="application-name" content="jira"`}},
	{name: "Confluence", header: map[string]string{"X-Confluence-Request-Time": ""}, body: []string{"confluence-base-url"}},
	{name: "Bitbucket", body: []string{`name="application-name" content="bitbucket"`}},
	{name: "Grafana", body: []string{"window.grafanabootdata"}, cookie: "grafana_session"},
	{name: "Kibana", header: map[string]string{"Kbn-Name": ""}},
	{name: "Prometheus", body: []string{"<title>prometheus time series"}},
	{name: "SonarQube", body: []string{"<title>sonarqube"}},
	{name: "Argo CD", body: []string{"<title>argo cd"}},
	{name: "Harbor", body: []string{"<title>harbor"}},
	{name: "MinIO", header: map[string]string{"Server": "minio"}, body: []string{"<title>minio"}},
	{name: "Keycloak", cookie: "KC_RESTART", body: []string{"<title>welcome to keycloak"}},
	{name: "Swagger UI", body: []string{`id="swagger-ui"`, "swagger-ui-bundle"}},
	{name: "phpMyAdmin", cookie: "phpMyAdmin", body: []string{"<title>phpmyadmin"}},
	// Remote access
	{name: "Outlook Web App", header: map[string]string{"X-Owa-Version": ""}, body: []string{"/owa/auth/"}},
	{name: "Citrix Gateway", cookie: "NSC_", body: []string{"/vpn/index.html", "citrix gateway"}},
	{name: "Fortinet", body: []string{"/remote/fgt_lang"}, cookie: "SVPNCOOKIE"},
	{name: "Ivanti Connect Secure", body: []string{"/dana-na/"}},
	{name: "GlobalProtect", body: []string{"global-protect/", "globalprotect portal"}},
	// Mistakes worth knowing about
	{name: "Directory listing", body: []string{"<title>index of /", "<title>directory listing for"}},
	{name: "Django debug", body: []string{"you have <code>debug = true</code>"}},
	{name: "Laravel debug", body: []string{"whoops, looks like something went wrong", "ignition.config"}},
}

func fingerprint(h http.Header, cookies []*http.Cookie, body []byte, doc document) []string {
	low := strings.ToLower(string(body))
	powered := h.Get("Server") + " " + h.Get("X-Powered-By") + " aspnet " + h.Get("X-Aspnet-Version")
	var out []string
	for _, s := range signatures {
		if !s.match(h, cookies, low, doc) {
			continue
		}
		if s.name == "Apache" && strings.Contains(strings.ToLower(powered), "coyote") {
			continue // the connector of Tomcat, not the web server
		}
		name := s.name
		if s.version != nil {
			if m := s.version.FindStringSubmatch(powered); m != nil {
				name += " " + m[1]
			}
		}
		out = append(out, name)
	}
	if v := h.Get("Strict-Transport-Security"); v != "" {
		out = append(out, "HSTS")
	}
	slices.Sort(out)
	return out
}

func (s signature) match(h http.Header, cookies []*http.Cookie, body string, doc document) bool {
	for k, want := range s.header {
		if v, ok := h[k]; ok && strings.Contains(strings.ToLower(strings.Join(v, " ")), want) {
			return true
		}
	}
	if s.cookie != "" {
		for _, c := range cookies {
			if strings.HasPrefix(c.Name, s.cookie) {
				return true
			}
		}
	}
	for _, b := range s.body {
		if strings.Contains(body, b) {
			return true
		}
	}
	if s.script != "" {
		for _, u := range doc.scripts {
			if strings.Contains(u, s.script) {
				return true
			}
		}
	}
	return s.meta != "" && strings.HasPrefix(strings.ToLower(doc.generator), strings.ToLower(s.meta))
}

var cdnHeaders = []struct{ header, value, name string }{
	{"Cf-Ray", "", "Cloudflare"}, {"X-Amz-Cf-Id", "", "CloudFront"}, {"X-Akamai-Transformed", "", "Akamai"},
	{"X-Azure-Ref", "", "Azure Front Door"}, {"X-Vercel-Id", "", "Vercel"}, {"X-Nf-Request-Id", "", "Netlify"},
	{"X-Github-Request-Id", "", "GitHub Pages"}, {"X-Served-By", "cache-", "Fastly"}, {"X-Iinfo", "", "Imperva"},
	{"X-Sucuri-Id", "", "Sucuri"}, {"Server", "akamai", "Akamai"}, {"Server", "bunnycdn", "Bunny"}, {"Server", "keycdn", "KeyCDN"},
}

var cdnAliases = []struct{ suffix, name string }{
	{".cloudfront.net", "CloudFront"}, {".cdn.cloudflare.net", "Cloudflare"}, {".akamaiedge.net", "Akamai"},
	{".edgekey.net", "Akamai"}, {".edgesuite.net", "Akamai"}, {".akamai.net", "Akamai"}, {".fastly.net", "Fastly"},
	{".azureedge.net", "Azure CDN"}, {".azurefd.net", "Azure Front Door"}, {".incapdns.net", "Imperva"},
	{".b-cdn.net", "Bunny"}, {".github.io", "GitHub Pages"}, {".netlify.app", "Netlify"}, {".vercel-dns.com", "Vercel"},
}

func cdn(h http.Header, cname []string) string {
	for _, c := range cdnHeaders {
		if v := h.Get(c.header); v != "" && strings.Contains(strings.ToLower(v), c.value) {
			return c.name
		}
	}
	for _, alias := range cname {
		for _, c := range cdnAliases {
			if strings.HasSuffix(alias, c.suffix) {
				return c.name
			}
		}
	}
	return ""
}
