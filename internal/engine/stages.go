package engine

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/probe"
)

// ---- Automatic mode ----

// firstWords is how much of a long wordlist the automatic mode tries before it
// decides about the rest. The built-in list is shorter and always tried whole.
const firstWords = 2000

// decide records a decision with its reason, so that the user can disagree.
func (s *scan) decide(what string) {
	s.strategy = append(s.strategy, what)
	s.Observer.Phase(s.root, "decision: "+what, 0)
}

// plan chooses the stages from what the passive sources found. Every rule is
// fixed and explained; nothing here is learned or guessed.
func (s *scan) plan(ctx context.Context) {
	o := &s.Options
	live, numbered, dead := 0, 0, 0
	s.mu.Lock()
	for n, h := range s.hosts {
		switch {
		case h.Status.Exists():
			live++
			if l, _, _ := strings.Cut(n, "."); strings.ContainsAny(l, "0123456789-") {
				numbered++
			}
		case h.Status == model.Dead:
			dead++
		}
	}
	s.mu.Unlock()
	if ctx.Err() != nil {
		return
	}
	o.ZoneChecks, o.Probe, o.Network, o.Scripts = !o.Off["zone-checks"], !o.Off["probe"], !o.Off["network"], !o.Off["scripts"]
	if o.Off["brute"] {
		o.Brute = false
		s.decide("no brute force, as you asked")
	} else if s.wild.IsWildcard(ctx, s.root) {
		s.decide("no brute force, because " + s.root + " answers for every name")
	} else {
		o.Brute = true
		s.decide(fmt.Sprintf("brute force with the first %d words", min(firstWords, len(s.Words))))
	}
	if !o.Off["permute"] && (numbered > 0 || live >= 5) {
		o.Permute = true
		s.decide(fmt.Sprintf("variations of names, because %s known, %d with numbers or dashes", plural(live, "host"), numbered))
	}
	if z := s.zones(nil, 1); len(z) > 0 && !o.Off["recursive"] {
		o.Recursive = true
		s.decide("recursion, because there are sub-zones such as " + z[0].name)
	}
	if dead > 0 && !o.Off["vhosts"] {
		o.VHosts = true
		s.decide(fmt.Sprintf("virtual hosts, because sources know %s without DNS", plural(dead, "name")))
	}
}

// brute tries the wordlist. In automatic mode it stops after the first words
// when they found nothing.
func (s *scan) brute(ctx context.Context) {
	words := s.Words
	if s.Options.Auto && len(words) > firstWords {
		n := s.guess(ctx, "brute force", srcBrute, join(words[:firstWords], s.root), firstWords)
		words = words[firstWords:]
		if ctx.Err() != nil {
			return
		}
		if n == 0 {
			s.decide(fmt.Sprintf("stopped brute force, because the first %d words found nothing new", firstWords))
			return
		}
		s.decide(fmt.Sprintf("the whole wordlist, because its beginning found %s", plural(n, "host")))
	}
	s.guess(ctx, "brute force", srcBrute, join(words, s.root), len(words))
}

// ---- Addresses ----

// maxReverse limits reverse lookups. Large targets use address pools, whose
// reverse names say nothing.
const maxReverse = 512

// addresses returns the public addresses of the live hosts.
func (s *scan) addresses() []string {
	set := map[string]bool{}
	s.mu.Lock()
	for _, h := range s.hosts {
		if h.Status == model.Live {
			for _, a := range slices.Concat(h.A, h.AAAA) {
				// An internal address belongs to nobody else, and asking public
				// servers about it would only reveal it.
				if ip, err := netip.ParseAddr(a); err == nil && probe.Public(ip) {
					set[a] = true
				}
			}
		}
	}
	s.mu.Unlock()
	return slices.Sorted(maps.Keys(set))
}

// reverse looks for more hosts in the reverse DNS of the known addresses.
func (s *scan) reverse(ctx context.Context) {
	l := s.addresses()
	l = l[:min(len(l), maxReverse)]
	if len(l) == 0 || ctx.Err() != nil {
		return
	}
	s.Observer.Phase(s.root, "reverse DNS", len(l))
	var mu sync.Mutex
	var found []string
	forEach(ctx, l, min(s.Options.DNSWorkers, 50), func(a string) {
		n := s.Pool.Reverse(ctx, a)
		mu.Lock()
		found = append(found, n...)
		mu.Unlock()
		s.Observer.Tick(s.root, 1)
	})
	s.resolveFresh(ctx, srcReverse, found)
	s.namesOfAddresses(ctx, l)
}

// ipNameWorkers keeps the questions to the address service polite.
const ipNameWorkers = 4

// maxIPNames limits the addresses that are sent to the address service.
const maxIPNames = 250

// namesOfAddresses asks a service without a key which host names it saw on
// the addresses of the hosts found: other names on the same servers, often
// ones that no source lists. Names outside the domain are dropped.
func (s *scan) namesOfAddresses(ctx context.Context, addrs []string) {
	if s.IPNames == nil || len(addrs) == 0 || ctx.Err() != nil {
		return
	}
	addrs = addrs[:min(len(addrs), maxIPNames)]
	s.Observer.Phase(s.root, "host names seen on the addresses", len(addrs))
	var mu sync.Mutex
	var found []string
	var failures atomic.Int64
	forEach(ctx, addrs, ipNameWorkers, func(a string) {
		defer s.Observer.Tick(s.root, 1)
		if failures.Load() >= 5 {
			return // the service is down or refuses us; do not insist
		}
		l, err := s.IPNames(ctx, a)
		if err != nil {
			failures.Add(1)
			return
		}
		mu.Lock()
		for _, n := range l {
			found = append(found, names.Extract(n, s.root)...)
		}
		mu.Unlock()
	})
	if failures.Load() >= 5 {
		s.warn("the address service stopped answering, so some host names on shared servers may be missing")
	}
	s.resolveFresh(ctx, srcIPNames, found)
}

// networks notes who announces the addresses of each host.
func (s *scan) networks(ctx context.Context) {
	l := s.addresses()
	if len(l) == 0 || ctx.Err() != nil {
		return
	}
	s.Observer.Phase(s.root, "networks", len(l))
	var mu sync.Mutex
	of := map[string]*model.Network{}
	forEach(ctx, l, min(s.Options.DNSWorkers, 50), func(a string) {
		n := s.Networks.Lookup(ctx, a)
		mu.Lock()
		of[a] = n
		mu.Unlock()
		s.Observer.Tick(s.root, 1)
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hosts {
		if h.Status != model.Live {
			continue
		}
		for _, a := range slices.Concat(h.A, h.AAAA) {
			if n := of[a]; n != nil && !slices.Contains(h.Networks, *n) {
				h.Networks = append(h.Networks, *n)
			}
		}
	}
}

// ---- Cloud storage ----

// maxStorage limits how many buckets are asked for.
const maxStorage = 100

// findStorage collects the cloud storage that aliases, pages and scripts refer
// to and, if the options say so, asks the providers whether it is open.
func (s *scan) findStorage(ctx context.Context) {
	at := map[string]*model.Storage{}
	add := func(host string, l []model.Storage) {
		for _, x := range l {
			o := at[x.URL]
			if o == nil {
				o = &x
				at[x.URL] = o
			}
			if !slices.Contains(o.Hosts, host) {
				o.Hosts = append(o.Hosts, host)
			}
		}
	}
	s.mu.Lock()
	for n, h := range s.hosts {
		if !h.Status.Exists() {
			continue
		}
		for _, c := range h.CNAME {
			add(n, probe.FindStorage(strings.ToLower(c)))
		}
		for _, r := range h.HTTP {
			add(n, r.Page.Storage)
		}
	}
	s.mu.Unlock()
	if len(at) == 0 {
		return
	}
	o := &s.Options
	if o.Auto && !o.Cloud && !o.Off["cloud"] {
		o.Cloud = true
		s.decide("access to cloud storage, because the target uses " + plural(len(at), "bucket"))
	}
	keys := slices.Sorted(maps.Keys(at))
	if o.Cloud && ctx.Err() == nil {
		ask := keys
		if len(ask) > maxStorage {
			s.warn(fmt.Sprintf("checked %d of %d buckets", maxStorage, len(ask)))
			ask = ask[:maxStorage]
		}
		s.Observer.Phase(s.root, "cloud storage", len(ask))
		forEach(ctx, ask, min(o.ProbeWorkers, 10), func(k string) {
			at[k].Access = s.Prober.Access(ctx, *at[k]) // each worker has its own entry
			s.Observer.Tick(s.root, 1)
		})
	}
	for _, k := range keys {
		slices.Sort(at[k].Hosts)
		s.storage = append(s.storage, *at[k])
	}
}

// ---- Virtual hosts ----

// Limits for virtual hosts. Every name costs one request to every server.
const (
	maxServers    = 10
	maxVHostNames = 100
)

type server struct {
	scheme, ip, host string
	port             int
}

// findVHosts asks the web servers of the target for names that sources mention
// but DNS does not know. Servers of content networks are left out: they belong
// to somebody else, and answer for all their customers.
func (s *scan) findVHosts(ctx context.Context) {
	var todo []string
	servers := map[string]server{}
	s.mu.Lock()
	for n, h := range s.hosts {
		if h.Status == model.Dead || h.Status == model.NoAddress && len(h.CNAME) == 0 {
			todo = append(todo, n)
		}
		if h.Status != model.Live || slices.ContainsFunc(h.CNAME, func(c string) bool { return !names.Under(c, s.root) }) {
			continue
		}
		for _, p := range h.HTTP {
			u, err := url.Parse(p.URL)
			if err != nil || p.CDN != "" || p.IP == "" {
				continue
			}
			port, _ := strconv.Atoi(u.Port())
			if port == 0 {
				port = map[string]int{"http": 80, "https": 443}[u.Scheme]
			}
			key := u.Scheme + " " + p.IP + " " + strconv.Itoa(port)
			if old, ok := servers[key]; !ok || n < old.host {
				servers[key] = server{u.Scheme, p.IP, n, port}
			}
		}
	}
	s.mu.Unlock()
	if len(servers) == 0 || ctx.Err() != nil {
		return
	}
	if s.Options.Proxy != "" {
		s.warn("virtual hosts were not searched, because a proxy chooses the server itself")
		return
	}
	// Single sources list many names that never existed. What several know,
	// and what looks like a word, comes first.
	s.mu.Lock()
	rank := func(n string) int {
		r := -2 * len(s.hosts[n].sources)
		if strings.ContainsAny(n, "0123456789") {
			r++
		}
		return r
	}
	slices.SortFunc(todo, func(a, b string) int { return cmp.Or(rank(a)-rank(b), strings.Compare(a, b)) })
	s.mu.Unlock()
	if s.Options.Brute { // the user allowed guessing
		for _, w := range s.Words[:min(50, len(s.Words))] {
			n := w + "." + s.root
			s.mu.Lock()
			known := s.hosts[n] != nil
			s.mu.Unlock()
			if !known && names.Valid(n) && s.scope.Contains(n) {
				todo = append(todo, n)
			}
		}
	}
	if len(todo) == 0 {
		return
	}
	if len(todo) > maxVHostNames {
		s.warn(fmt.Sprintf("tried %d of %d names as virtual hosts", maxVHostNames, len(todo)))
		todo = todo[:maxVHostNames]
	}
	keys := slices.Sorted(maps.Keys(servers))
	if len(keys) > maxServers {
		s.warn(fmt.Sprintf("tried %d of %d web servers for virtual hosts", maxServers, len(keys)))
		keys = keys[:maxServers]
	}
	s.Observer.Phase(s.root, "virtual hosts", len(keys))
	var mu sync.Mutex
	forEach(ctx, keys, min(s.Options.ProbeWorkers, maxServers), func(k string) {
		v := servers[k]
		found := s.Prober.VHosts(ctx, v.scheme, v.ip, v.port, s.root, v.host, todo)
		mu.Lock()
		s.vhosts = append(s.vhosts, found...)
		mu.Unlock()
		s.Observer.Tick(s.root, 1)
	})
	slices.SortFunc(s.vhosts, func(a, b model.VHost) int { return strings.Compare(a.URL+a.IP, b.URL+b.IP) })
}
