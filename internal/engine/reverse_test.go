package engine

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/source"
)

// 8.8.8.0/24 belongs to the domain, and 1.1.1.0/24 to somebody else.
const reverseZone = `
example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60
www.example.com. A 8.8.8.8
rented.example.com. A 1.1.1.1
office.example.com. A 10.1.2.3
same.example.com. A 8.8.8.8
near.example.com. A 8.8.8.77
moved.example.com. A 8.8.8.99
private.example.com. A 192.0.2.7
other.example.com. A 1.1.1.2
8.8.8.8.in-addr.arpa. CNAME 8.0-127.8.8.8.in-addr.arpa.
8.0-127.8.8.8.in-addr.arpa. PTR same.example.com.
77.8.8.8.in-addr.arpa. PTR near.example.com.
78.8.8.8.in-addr.arpa. PTR gone.example.com.
79.8.8.8.in-addr.arpa. PTR host.example.net.
99.8.8.8.in-addr.arpa. PTR moved.example.com.
1.1.1.1.in-addr.arpa. PTR server-1.hosting.example.net.
2.1.1.1.in-addr.arpa. PTR other.example.com.
3.2.1.10.in-addr.arpa. PTR private.example.com.
`

func TestReverseDNS(t *testing.T) {
	one := src("one", source.PDNS, "www.example.com", "rented.example.com", "office.example.com")
	run := func(network bool) (hosts []string, queries int64) {
		e := newEngine(t, func(o *config.Options) { o.Network = network }, one)
		d := e.use(t, reverseZone)
		r := e.scan(t)
		for _, h := range r.Hosts {
			if slices.Contains(h.Sources, "reverse-dns") {
				hosts = append(hosts, h.Name)
			}
		}
		slices.Sort(hosts)
		return hosts, d.Queries.Load()
	}
	// The record of the known address, although it is behind an alias.
	if got, _ := run(false); !slices.Equal(got, []string{"same.example.com"}) {
		t.Errorf("standard: %v", got)
	}
	// Its neighbours too, but not those of the hosting service, and never an internal address.
	if got, n := run(true); !slices.Equal(got, []string{"moved.example.com", "near.example.com", "same.example.com"}) || n > 400 {
		t.Errorf("with networks: %v, %d queries", got, n)
	}
}

// A hosting service has no names of the domain, and sometimes the sources know
// all of them. Not every address is looked up then.
func TestReverseDNSGivesUp(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprintf("known=%v", known), func(t *testing.T) { reverseGivesUp(t, known) })
	}
}

func reverseGivesUp(t *testing.T, known bool) {
	var zone strings.Builder
	zone.WriteString("example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60\n")
	var l []string
	for i := range 3000 {
		n := fmt.Sprintf("h%s.example.com", strings.Repeat("x", i%7)+fmt.Sprint(i))
		fmt.Fprintf(&zone, "%s. A 8.8.%d.%d\n", n, i/250, i%250)
		if known {
			fmt.Fprintf(&zone, "%d.%d.8.8.in-addr.arpa. PTR %s.\n", i%250, i/250, n)
		}
		l = append(l, n)
	}
	e := newEngine(t, nil, src("one", source.PDNS, l...))
	d := e.use(t, zone.String())
	var reverse atomic.Int64
	d.SetHook(func(_ dns.ResponseWriter, r *dns.Msg) bool {
		if r.Question[0].Qtype == dns.TypePTR {
			reverse.Add(1)
		}
		return false
	})
	if r := e.scan(t); len(r.Hosts) < 3000 || reverse.Load() != reverseSample {
		t.Errorf("%d hosts, %d reverse queries", len(r.Hosts), reverse.Load())
	}
}

// The domain has three ranges of a block, and a fourth one that nothing points to.
// Its servers have the same last numbers. A single range is no reason to look further.
func TestReverseDNSFindsFurtherRanges(t *testing.T) {
	for _, c := range []struct{ ranges, want int }{{3, 2}, {2, 0}} {
		var zone strings.Builder
		zone.WriteString("example.com. SOA ns1.example.com. admin.example.com. 1 60 60 60 60\n")
		var known []string
		add := func(name string, third, last int) {
			fmt.Fprintf(&zone, "%s. A 8.8.%d.%d\n%d.%d.8.8.in-addr.arpa. PTR %s.\n", name, third, last, last, third, name)
		}
		for i := range c.ranges {
			n := fmt.Sprintf("star-%c.example.com", 'a'+i)
			known = append(known, n)
			add(n, 10*i, 141)
		}
		add("star-far.example.com", 200, 141)
		add("only-there.example.com", 200, 77)
		e := newEngine(t, func(o *config.Options) { o.Network = true }, src("one", source.PDNS, known...))
		d := e.use(t, zone.String())
		r := e.scan(t)
		got := 0
		for _, n := range []string{"star-far.example.com", "only-there.example.com"} {
			if find(r, n) != nil {
				got++
			}
		}
		if got != c.want || d.Queries.Load() > 1800 {
			t.Errorf("%d ranges: found %d, want %d; %d queries", c.ranges, got, c.want, d.Queries.Load())
		}
	}
}
