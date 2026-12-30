package resolve

import (
	"slices"
	"strings"

	"github.com/miekg/dns"
)

// typeNXNAME is listed in the NSEC record of a name that does not exist, by
// servers that sign denials on the fly (RFC 9824). Their answer looks like that
// for a name without addresses, also to those who do not ask for signatures.
const typeNXNAME = 128

// absent reports whether m says that name does not exist. proven is set if a
// signed zone vouches for it: the resolver checked the signatures, and a record
// of the zone covers the name.
func absent(name string, m *dns.Msg) (gone, proven bool) {
	if len(m.Answer) > 0 {
		return false, false // the denial is about the target of an alias
	}
	fq := dns.CanonicalName(name)
	for _, rr := range m.Ns {
		switch r := rr.(type) {
		case *dns.NSEC:
			if dns.CanonicalName(r.Hdr.Name) == fq {
				if m.Rcode == dns.RcodeSuccess && slices.Contains(r.TypeBitMap, typeNXNAME) {
					return true, m.AuthenticatedData
				}
				continue
			}
			proven = proven || covers(r, fq)
		case *dns.NSEC3:
			// This may be the range of a name above it, which does not exist either.
			for n := fq; !proven && dns.CountLabel(n) > dns.CountLabel(r.Hdr.Name)-1; n = parentOf(n) {
				proven = r.Cover(n)
			}
		}
	}
	gone = m.Rcode == dns.RcodeNameError
	return gone, gone && proven && m.AuthenticatedData
}

func parentOf(fq string) string {
	i, end := dns.NextLabel(fq, 0)
	if end {
		return "."
	}
	return fq[i:]
}

// covers reports whether name lies in the gap that r describes.
func covers(r *dns.NSEC, name string) bool {
	from, to := dns.CanonicalName(r.Hdr.Name), dns.CanonicalName(r.NextDomain)
	if order(from, to) >= 0 { // the last record of a zone points back to its start
		return order(from, name) < 0 && dns.IsSubDomain(to, name)
	}
	return order(from, name) < 0 && order(name, to) < 0
}

// order compares names the way NSEC sorts them, from the last label to the
// first (RFC 4034, section 6.1).
func order(a, b string) int {
	x, y := dns.SplitDomainName(a), dns.SplitDomainName(b)
	slices.Reverse(x)
	slices.Reverse(y)
	return slices.CompareFunc(x, y, func(p, q string) int { return strings.Compare(unescape(p), unescape(q)) })
}

// unescape turns \000 and \. of the text form into the bytes they stand for.
func unescape(label string) string {
	if !strings.Contains(label, `\`) {
		return label
	}
	var b strings.Builder
	for i := 0; i < len(label); i++ {
		if label[i] != '\\' || i+1 == len(label) {
			b.WriteByte(label[i])
			continue
		}
		d := label[i+1:]
		if len(d) >= 3 && strings.Trim(d[:3], "0123456789") == "" {
			b.WriteByte((d[0]-'0')*100 + (d[1]-'0')*10 + d[2] - '0')
			i += 3
		} else {
			b.WriteByte(d[0])
			i++
		}
	}
	return b.String()
}
