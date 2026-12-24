// Package insight draws conclusions that no single host shows: which service a
// host lives on, what does not fit in, and what belongs together. Everything
// here follows fixed rules, without any network access.
package insight

import (
	"strings"

	"github.com/theshahzada/subzada/internal/model"
)

// services maps the ends of alias targets to the service that owns them.
var services = []struct{ suffix, name string }{
	{"cloudfront.net", "AWS CloudFront"},
	{"elb.amazonaws.com", "AWS load balancer"},
	{"elasticbeanstalk.com", "AWS Elastic Beanstalk"},
	{"awsglobalaccelerator.com", "AWS Global Accelerator"},
	{"awsapprunner.com", "AWS App Runner"},
	{"amplifyapp.com", "AWS Amplify"},
	{"amazonaws.com", "AWS"},
	{"azurewebsites.net", "Azure App Service"},
	{"blob.core.windows.net", "Azure Storage"},
	{"web.core.windows.net", "Azure Storage"},
	{"azureedge.net", "Azure CDN"},
	{"azurefd.net", "Azure Front Door"},
	{"trafficmanager.net", "Azure Traffic Manager"},
	{"cloudapp.azure.com", "Azure virtual machine"},
	{"cloudapp.net", "Azure virtual machine"},
	{"azurestaticapps.net", "Azure Static Web Apps"},
	{"c.storage.googleapis.com", "Google Cloud Storage"},
	{"ghs.googlehosted.com", "Google hosting"},
	{"run.app", "Google Cloud Run"},
	{"appspot.com", "Google App Engine"},
	{"web.app", "Firebase"},
	{"firebaseapp.com", "Firebase"},
	{"github.io", "GitHub Pages"},
	{"gitlab.io", "GitLab Pages"},
	{"herokudns.com", "Heroku"},
	{"herokuapp.com", "Heroku"},
	{"netlify.app", "Netlify"},
	{"vercel-dns.com", "Vercel"},
	{"vercel.app", "Vercel"},
	{"pages.dev", "Cloudflare Pages"},
	{"workers.dev", "Cloudflare Workers"},
	{"cdn.cloudflare.net", "Cloudflare"},
	{"fastly.net", "Fastly"},
	{"edgekey.net", "Akamai"},
	{"edgesuite.net", "Akamai"},
	{"akamaiedge.net", "Akamai"},
	{"ondigitalocean.app", "DigitalOcean App Platform"},
	{"digitaloceanspaces.com", "DigitalOcean Spaces"},
	{"fly.dev", "Fly.io"},
	{"onrender.com", "Render"},
	{"myshopify.com", "Shopify"},
	{"zendesk.com", "Zendesk"},
	{"statuspage.io", "Atlassian Statuspage"},
	{"hubspot.net", "HubSpot"},
	{"wpengine.com", "WP Engine"},
	{"pantheonsite.io", "Pantheon"},
	{"readthedocs.io", "Read the Docs"},
}

// networks maps the numbers of well-known hosting networks to their operator.
var networks = map[int]string{
	16509: "AWS", 14618: "AWS", 8075: "Microsoft Azure", 15169: "Google", 396982: "Google Cloud", 13335: "Cloudflare",
	54113: "Fastly", 20940: "Akamai", 16625: "Akamai", 63949: "Akamai (Linode)", 14061: "DigitalOcean", 24940: "Hetzner",
	16276: "OVHcloud", 20473: "Vultr", 31898: "Oracle Cloud", 45102: "Alibaba Cloud", 36459: "GitHub", 12876: "Scaleway",
}

// Hosting names the service that h lives on, or returns "". An alias says more
// than an address, so it is asked first.
func Hosting(h *model.Host) string {
	for _, c := range h.CNAME {
		for _, s := range services {
			if strings.HasSuffix(c, "."+s.suffix) {
				return s.name
			}
		}
	}
	for _, n := range h.Networks {
		if name := networks[n.ASN]; name != "" {
			return name
		}
	}
	return ""
}
