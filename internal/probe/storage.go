package probe

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

// Providers of storage that Subzada knows.
const (
	amazonS3    = "Amazon S3"
	googleCloud = "Google Cloud Storage"
	azureBlob   = "Azure Blob Storage"
	spaces      = "DigitalOcean Spaces"
)

const (
	bucket   = `([a-z0-9][a-z0-9._-]{1,61}[a-z0-9])`
	s3Region = `(?:[.-](?:dualstack\.)?[a-z]{2}(?:-[a-z]+)+-[0-9])?`
	before   = `(?:^|[^a-z0-9._-])` // so that a path style address is not the end of a longer name
)

var storagePatterns = []struct {
	provider string
	re       *regexp.Regexp
}{
	{amazonS3, regexp.MustCompile(before + bucket + `\.s3(?:-website)?` + s3Region + `\.amazonaws\.com`)},
	{amazonS3, regexp.MustCompile(before + `s3` + s3Region + `\.amazonaws\.com/` + bucket)},
	{googleCloud, regexp.MustCompile(before + bucket + `\.storage\.googleapis\.com`)},
	{googleCloud, regexp.MustCompile(before + `(?:commondatastorage|storage)\.googleapis\.com/` + bucket)},
	{azureBlob, regexp.MustCompile(before + `([a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/([a-z0-9][a-z0-9-]{1,61}[a-z0-9])/)?`)},
	{spaces, regexp.MustCompile(before + bucket + `\.([a-z]{3}[0-9])\.(?:cdn\.)?digitaloceanspaces\.com`)},
}

// FindStorage returns the cloud storage that text, in lower case, refers to.
func FindStorage(text string) []model.Storage {
	var out []model.Storage
	for _, x := range storagePatterns {
		for _, m := range x.re.FindAllStringSubmatch(text, -1) {
			s := model.Storage{Provider: x.provider, Name: m[1]}
			switch x.provider {
			case amazonS3:
				s.URL = "https://s3.amazonaws.com/" + s.Name
			case googleCloud:
				if s.Name == "storage" || s.Name == "upload" || s.Name == "download" {
					continue // paths of Google's own interface
				}
				s.URL = "https://storage.googleapis.com/" + s.Name
			case azureBlob:
				s.URL = "https://" + s.Name + ".blob.core.windows.net"
				if m[2] != "" {
					s.Name += "/" + m[2]
					s.URL += "/" + m[2]
				}
			case spaces:
				s.URL = "https://" + s.Name + "." + m[2] + ".digitaloceanspaces.com"
			}
			if !slices.ContainsFunc(out, func(o model.Storage) bool { return o.URL == s.URL }) {
				out = append(out, s)
			}
		}
	}
	return out
}

// Access asks the provider for the list of files, which any browser may do, and
// says what the answer means. It reads at most one entry and no file.
func (p *Prober) Access(ctx context.Context, s model.Storage) string {
	u := s.URL + "?max-keys=1"
	if s.Provider == azureBlob {
		if !strings.Contains(s.Name, "/") {
			u = s.URL + "/?comp=list&maxresults=1"
		} else {
			u = s.URL + "?restype=container&comp=list&maxresults=1"
		}
	}
	status, body, region, err := p.askStorage(ctx, u)
	if err == nil && s.Provider == amazonS3 && status == http.StatusMovedPermanently && regionName.MatchString(region) {
		// The bucket exists, and only the servers of its region answer for it.
		status, body, _, err = p.askStorage(ctx, "https://s3."+region+".amazonaws.com/"+s.Name+"?max-keys=1")
	}
	var dns *net.DNSError
	switch {
	case s.Provider == azureBlob && errors.As(err, &dns) && dns.IsNotFound:
		return "missing" // each account has a name of its own in DNS
	case err != nil:
		return "unknown"
	case status == http.StatusOK && (bytes.Contains(body, []byte("<ListBucketResult")) || bytes.Contains(body, []byte("<EnumerationResults"))):
		return "listable"
	case s.Provider == azureBlob:
		return "unknown" // Azure answers alike for private and missing containers
	case status == http.StatusNotFound && bytes.Contains(body, []byte("<Code>NoSuchBucket</Code>")):
		return "missing"
	case status == http.StatusForbidden || status == http.StatusUnauthorized:
		return "private"
	}
	return "unknown"
}

var regionName = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-[0-9]$`)

func (p *Prober) askStorage(ctx context.Context, u string) (status int, body []byte, region string, err error) {
	if err := p.limiter.Wait(ctx); err != nil {
		return 0, nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, nil, "", err
	}
	// The headers given by the user are meant for the target and stay out.
	req.Header.Set("User-Agent", p.cfg.Agent)
	resp, err := p.cloud.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, body, resp.Header.Get("X-Amz-Bucket-Region"), err
}

// newCloudClient returns a client for the providers. Unlike the one for the
// target, it insists on valid certificates.
func newCloudClient(cfg Config) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.IdleConnTimeout = 2 * time.Second
	if cfg.Proxy != nil {
		t.Proxy = http.ProxyURL(cfg.Proxy)
	}
	return &http.Client{Transport: t, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}
