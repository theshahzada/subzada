// Package model defines the data that Subzada collects and exports. The JSON
// tags are the public output schema, documented in docs/output.md.
package model

import (
	"slices"
	"time"
)

// SchemaVersion changes whenever a field is renamed or removed.
const SchemaVersion = 1

// Status is the DNS verdict for a host.
type Status string

// DNS verdicts.
const (
	Unchecked Status = "unchecked" // passive mode: DNS was never asked
	Live      Status = "live"      // has at least one address
	NoAddress Status = "noaddress" // exists, but has no A or AAAA record
	Dangling  Status = "dangling"  // CNAME whose target does not exist
	Wildcard  Status = "wildcard"  // indistinguishable from a wildcard answer
	Dead      Status = "dead"      // NXDOMAIN
	Failed    Status = "failed"    // no usable answer: may or may not exist
)

// Levels of confidence.
const (
	Confirmed  = "confirmed"
	Likely     = "likely"
	Unverified = "unverified"
)

// Exists reports whether DNS confirmed that the name exists.
func (s Status) Exists() bool { return s == Live || s == NoAddress || s == Dangling }

// Record is one DNS resource record.
type Record struct {
	Type  string `json:"type"`
	Value string `json:"value"`
	TTL   uint32 `json:"ttl,omitempty"`
}

// Host is everything known about one name.
type Host struct {
	Name    string   `json:"host"`
	Status  Status   `json:"status"`
	Sources []string `json:"sources"`
	A       []string `json:"a,omitempty"`
	AAAA    []string `json:"aaaa,omitempty"`
	CNAME   []string `json:"cname,omitempty"`
	Records []Record `json:"records,omitempty"`
	// WildcardMatch marks a live host whose answer equals its zone's
	// wildcard answer but which independent evidence says is real.
	WildcardMatch bool `json:"wildcard_match,omitempty"`
	// Confidence says how sure it is that the host exists: confirmed, likely
	// or unverified. Basis is the reason in one sentence.
	Confidence string `json:"confidence,omitempty"`
	Basis      string `json:"confidence_reason,omitempty"`
	// FirstSources are the sources of the scan that first found the host, when
	// none of them named it this time.
	FirstSources []string  `json:"first_sources,omitempty"`
	HTTP         []HTTP    `json:"http,omitempty"`
	Networks     []Network `json:"networks,omitempty"`
	Hosting      string    `json:"hosting,omitempty"` // cloud or hosting service
	Score        int       `json:"score"`
	Priority     string    `json:"priority,omitempty"`
	Reasons      []string  `json:"reasons,omitempty"`
	New          bool      `json:"new,omitempty"`
	FirstSeen    time.Time `json:"first_seen"`
}

// Reportable reports whether h belongs in the output. A name without an
// address is reported only if something else is known about it; otherwise it is
// merely a node on the way to a longer name.
func (h *Host) Reportable() bool {
	switch h.Status {
	case Live, Dangling, Unchecked:
		return true
	case NoAddress:
		return len(h.CNAME)+len(h.Records) > 0
	}
	return false
}

// HTTP is the result of probing one URL.
type HTTP struct {
	URL           string   `json:"url"`
	FinalURL      string   `json:"final_url,omitempty"`
	StatusCode    int      `json:"status_code"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	ContentType   string   `json:"content_type,omitempty"`
	ContentLength int64    `json:"content_length"`
	BodySHA256    string   `json:"body_sha256,omitempty"`
	FaviconHash   *int32   `json:"favicon_hash,omitempty"`
	Tech          []string `json:"tech,omitempty"`
	CDN           string   `json:"cdn,omitempty"`
	// Unclaimed names the hosting service that the host is an alias of, when
	// the service answers that nobody uses this address.
	Unclaimed  string            `json:"unclaimed,omitempty"`
	IP         string            `json:"ip,omitempty"`
	Protocol   string            `json:"protocol,omitempty"`
	Redirects  []Redirect        `json:"redirects,omitempty"`
	Location   string            `json:"location,omitempty"`
	ResponseMS int64             `json:"response_ms"`
	Headers    map[string]string `json:"headers,omitempty"`
	TLS        *TLS              `json:"tls,omitempty"`
	Screenshot string            `json:"screenshot,omitempty"`
	Page       Page              `json:"-"` // working data of the scan
}

// Page is what the content behind one URL refers to.
type Page struct {
	Hosts       []string // names in scope in the page itself
	Scripts     []string // addresses of its scripts, in scope
	ScriptHosts []string // names in scope in those scripts
	Storage     []Storage
}

// Storage is a bucket or container at a cloud provider that the target uses.
// Whether it also belongs to the target is not known.
type Storage struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	// Access is empty when it was not checked. Otherwise it is listable
	// (anyone can list the content), private, missing or unknown.
	Access string   `json:"access,omitempty"`
	Hosts  []string `json:"hosts"` // hosts whose content or alias refers to it
}

// Related is another registered domain that shares a certificate with hosts of
// the target.
type Related struct {
	Domain string   `json:"domain"`
	Hosts  []string `json:"hosts"`
}

// Redirect is one hop that was followed.
type Redirect struct {
	StatusCode int    `json:"status_code"`
	URL        string `json:"url"`
}

// TLS describes the certificate and session of an HTTPS endpoint.
type TLS struct {
	Version    string    `json:"version"`
	Cipher     string    `json:"cipher"`
	SubjectCN  string    `json:"subject_cn,omitempty"`
	Issuer     string    `json:"issuer,omitempty"`
	SANs       []string  `json:"sans,omitempty"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	SHA256     string    `json:"sha256"`
	Expired    bool      `json:"expired,omitempty"`
	SelfSigned bool      `json:"self_signed,omitempty"`
	Mismatch   bool      `json:"mismatch,omitempty"`
}

// SourceReport is the outcome of one data source in one scan.
type SourceReport struct {
	Name     string `json:"name"`
	Status   string `json:"status"` // ok, failed, partial, skipped
	Reason   string `json:"reason,omitempty"`
	Names    int    `json:"names"`    // distinct in-scope names
	Unique   int    `json:"unique"`   // names no other source found
	Live     int    `json:"live"`     // names that DNS confirmed
	Requests int    `json:"requests"` // HTTP requests, retries included
	Millis   int64  `json:"duration_ms"`
}

// Network is the origin of an address in the global routing table.
type Network struct {
	ASN     int    `json:"asn"`
	Name    string `json:"name,omitempty"`
	Prefix  string `json:"prefix"`
	Country string `json:"country,omitempty"`
}

// Insight is a conclusion from comparing the hosts of one scan.
type Insight struct {
	Kind  string   `json:"kind"`
	Text  string   `json:"text"`
	Hosts []string `json:"hosts,omitempty"`
}

// VHost is a web site that a server delivers for a name although DNS does not
// lead there.
type VHost struct {
	Name       string `json:"host"`
	URL        string `json:"url"`
	IP         string `json:"ip"`
	StatusCode int    `json:"status_code"`
	Title      string `json:"title,omitempty"`
}

// Stats are the counters of one scan.
type Stats struct {
	Candidates   int   `json:"candidates"` // distinct names considered, guesses included
	Reported     int   `json:"reported"`
	Live         int   `json:"live"`
	Dangling     int   `json:"dangling"`
	Dead         int   `json:"dead"`
	Skipped      int   `json:"dead_by_zone,omitempty"` // of the dead: not asked for, because the zone above does not exist
	Wildcard     int   `json:"wildcard_filtered"`
	Failed       int   `json:"failed"`
	DNSQueries   int64 `json:"dns_queries"`
	DNSTimeouts  int64 `json:"dns_timeouts"`
	DNSSlowdowns int   `json:"dns_slowdowns,omitempty"` // how often the query rate was lowered, because answers were missing
	HTTPLive     int   `json:"http_live"`
	DurationMS   int64 `json:"duration_ms"`
}

// NextStep is a technique that a scan did not use.
type NextStep struct {
	Flags      string `json:"flags"` // options to add, such as "--recursive --brute"
	Reason     string `json:"reason"`
	Candidates int    `json:"candidates,omitempty"`        // names or zones it would try, where known
	Queries    int    `json:"estimated_queries,omitempty"` // DNS queries it would cost, roughly
}

// Coverage estimates how much of what the data sources know was found.
type Coverage struct {
	Observed  int `json:"observed"`       // existing hosts that a data source named
	Estimated int `json:"estimated"`      // how many there are at least
	Sources   int `json:"sources"`        // data sources that named one
	Once      int `json:"by_one_source"`  // hosts named by a single source
	Twice     int `json:"by_two_sources"` // hosts named by two
}

// Complete reports whether the estimate leaves at most one host, or one in
// twenty, to be found.
func (c *Coverage) Complete() bool {
	return c.Estimated-c.Observed <= max(1, c.Observed/20)
}

// Change is a difference between two scans of the same domain.
type Change struct {
	Kind   string `json:"kind"` // new, removed, changed
	Host   string `json:"host"`
	Field  string `json:"field,omitempty"`
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
}

// Result is a complete scan of one root domain.
type Result struct {
	Schema        int       `json:"schema"`
	Tool          string    `json:"tool"`
	Domain        string    `json:"domain"`
	Started       time.Time `json:"started"`
	Modes         []string  `json:"modes"`
	Partial       bool      `json:"partial,omitempty"` // interrupted before the end
	WildcardZones []string  `json:"wildcard_zones,omitempty"`
	Stats         Stats     `json:"stats"`
	Coverage      *Coverage `json:"coverage,omitempty"`
	Hosts         []*Host   `json:"hosts"`
	// Unconfirmed holds hosts of earlier scans that this scan could neither
	// confirm nor rule out, for example because a source was offline.
	Unconfirmed []*Host        `json:"unconfirmed,omitempty"`
	Sources     []SourceReport `json:"sources"`
	Baseline    *time.Time     `json:"baseline,omitempty"` // scan the changes refer to
	Changes     []Change       `json:"changes,omitempty"`
	Warnings    []string       `json:"warnings,omitempty"`
	// NextSteps are techniques that this scan did not use, the most promising
	// first, so that a person or an agent can decide what to run next.
	NextSteps []NextStep `json:"next_steps,omitempty"`
	// SourcesFailed means that every source failed, so most hosts are missing.
	SourcesFailed bool      `json:"sources_failed,omitempty"`
	VHosts        []VHost   `json:"vhosts,omitempty"`
	Storage       []Storage `json:"storage,omitempty"`
	Related       []Related `json:"related,omitempty"`
	Insights      []Insight `json:"insights,omitempty"`
	Strategy      []string  `json:"strategy,omitempty"` // decisions of the automatic mode
}

// HasMode reports whether the scan ran with mode m.
func (r *Result) HasMode(m string) bool {
	for _, x := range r.Modes {
		if x == m {
			return true
		}
	}
	return false
}

// Known returns every host that is believed to exist after the scan.
func (r *Result) Known() []*Host { return slices.Concat(r.Hosts, r.Unconfirmed) }
