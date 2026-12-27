// Package score ranks hosts by how much they deserve a closer look. Every
// point comes with a reason, so the ranking can be checked and is never just
// a number.
package score

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
)

type rule struct {
	words  []string
	points int
	why    string
}

var nameRules = []rule{
	{[]string{"admin", "administrator", "adm", "backoffice", "cpanel", "whm", "plesk", "phpmyadmin", "panel", "console", "manage", "manager", "root"}, 25, "administration name"},
	{[]string{"jenkins", "gitlab", "git", "svn", "jira", "confluence", "nexus", "artifactory", "sonar", "sonarqube", "ci", "argocd", "bitbucket", "registry", "harbor"}, 25, "development tooling name"},
	{[]string{"kibana", "grafana", "prometheus", "elastic", "elasticsearch", "zabbix", "nagios", "splunk", "graylog", "jaeger"}, 25, "monitoring or logging name"},
	{[]string{"db", "database", "mysql", "postgres", "sql", "mssql", "mongo", "mongodb", "redis", "backup", "backups", "bak", "dump", "vault", "secrets"}, 25, "data store or backup name"},
	{[]string{"dev", "develop", "development", "test", "testing", "tst", "qa", "uat", "stage", "staging", "stg", "preprod", "sandbox", "demo", "beta", "poc", "lab"}, 20, "non-production name"},
	{[]string{"internal", "intranet", "corp", "private", "int", "local", "legacy", "old", "deprecated"}, 20, "internal or legacy name"},
	{[]string{"vpn", "remote", "citrix", "rdp", "rdweb", "bastion", "jump", "sslvpn", "sso", "adfs", "auth", "login", "idp", "okta"}, 15, "remote access or login name"},
	{[]string{"api", "graphql", "rest", "swagger", "webhook", "gateway", "upload", "uploads", "payment", "payments"}, 10, "API or upload name"},
}

var techRules = map[string]int{
	"Jenkins": 25, "GitLab": 20, "Jira": 15, "Confluence": 20, "Kibana": 25, "Grafana": 20, "phpMyAdmin": 30,
	"Apache Tomcat": 15, "SonarQube": 20, "Swagger UI": 20, "Prometheus": 25, "Citrix Gateway": 20, "Outlook Web App": 20,
	"Fortinet": 15, "Ivanti Connect Secure": 20, "GlobalProtect": 15, "WordPress": 5, "Drupal": 5, "Joomla": 10,
	"Argo CD": 25, "Keycloak": 10, "Django debug": 40, "Laravel debug": 40, "Directory listing": 25, "Harbor": 15, "MinIO": 15,
}

// guessed are the sources that only guess, so a host found by one of them alone
// is in no public dataset.
var guessed = map[string]bool{"permutation": true, "bruteforce": true, "learned-patterns": true, "ai-model": true}

// Guessed reports whether source is one that only guesses.
func Guessed(source string) bool { return guessed[source] }

// Apply sets Score, Priority and Reasons on h. root is the scanned domain.
func Apply(h *model.Host, root string) {
	h.Score, h.Reasons = 0, nil
	add := func(points int, why string) {
		h.Score += points
		h.Reasons = append(h.Reasons, why)
	}
	if h.Status == model.Dangling {
		add(50, "alias to a missing host ("+last(h.CNAME)+"): check for takeover")
	}
	if names.Under(h.Name, root) {
		words := map[string]bool{}
		for _, t := range strings.FieldsFunc(strings.TrimSuffix(h.Name, "."+root), func(r rune) bool { return r == '.' || r == '-' || r == '_' }) {
			words[t] = true
			words[strings.TrimRight(t, "0123456789")] = true
		}
		for _, r := range nameRules {
			for _, w := range r.words {
				if words[w] {
					add(r.points, r.why)
					break
				}
			}
		}
	}
	for _, a := range h.A {
		if ip, err := netip.ParseAddr(a); err == nil && ip.IsPrivate() {
			add(10, "internal address in public DNS ("+a+")")
			break
		}
	}
	if h.New {
		add(15, "new since the last scan")
	}
	seen := map[string]bool{}
	once := func(points int, why string) {
		if !seen[why] {
			seen[why] = true
			add(points, why)
		}
	}
	for _, p := range h.HTTP {
		if p.Unclaimed != "" {
			once(50, "alias to "+p.Unclaimed+", which says that nobody uses this address: check for takeover")
		}
		for _, t := range p.Tech {
			if pts := techRules[t]; pts > 0 {
				once(pts, "runs "+t)
			}
		}
		switch {
		case p.StatusCode == 401 || p.StatusCode == 403:
			once(10, fmt.Sprintf("restricted (HTTP %d)", p.StatusCode))
		case p.StatusCode >= 500:
			once(10, fmt.Sprintf("server error (HTTP %d)", p.StatusCode))
		}
		if t := strings.ToLower(p.Title); p.StatusCode < 500 && (strings.Contains(t, "login") || strings.Contains(t, "log in") || strings.Contains(t, "sign in")) {
			once(10, "login page")
		}
		if u := strings.TrimPrefix(strings.TrimPrefix(p.URL, "https://"), "http://"); strings.Contains(u, ":") {
			once(10, "web service on an unusual port")
		}
		if p.TLS != nil && p.TLS.Expired {
			once(10, "expired certificate")
		}
		if p.TLS != nil && p.TLS.SelfSigned {
			once(5, "self-signed certificate")
		}
	}
	from := h.Sources
	if len(h.FirstSources) > 0 {
		from = h.FirstSources
	}
	if len(from) == 1 && guessed[from[0]] {
		add(10, "absent from public datasets")
	}
	switch {
	case h.Score >= 50:
		h.Priority = "high"
	case h.Score >= 25:
		h.Priority = "medium"
	default:
		h.Priority = "low"
	}
}

func last(l []string) string {
	if len(l) == 0 {
		return "unknown"
	}
	return l[len(l)-1]
}
