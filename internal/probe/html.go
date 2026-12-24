package probe

import (
	"bytes"
	"encoding/base64"
	"math/bits"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
)

type document struct {
	title, icon, generator string
	scripts                []string // in lower case, for recognizing technology
	sources                []string // as they are, for fetching
}

// parseHTML reads only what the prober needs, without building a tree.
func parseHTML(body []byte, contentType string) document {
	var d document
	if ct := strings.ToLower(contentType); ct != "" && !strings.Contains(ct, "html") && !strings.Contains(ct, "xml") {
		return d
	}
	r, err := charset.NewReader(bytes.NewReader(body), contentType)
	if err != nil {
		r = bytes.NewReader(body)
	}
	z := html.NewTokenizer(r)
	svg, titled := 0, false
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return d
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken && tt != html.EndTagToken {
			continue
		}
		t := z.Token()
		switch {
		case t.Data == "svg" && tt == html.StartTagToken:
			svg++
		case t.Data == "svg" && tt == html.EndTagToken:
			svg = max(svg-1, 0)
		case tt == html.EndTagToken:
		case t.Data == "title" && svg == 0 && !titled: // icons carry titles too
			titled = true
			if z.Next() == html.TextToken {
				d.title = clip(strings.Join(strings.Fields(string(z.Text())), " "), 200)
				d.title = html.UnescapeString(d.title)
			}
		case t.Data == "meta" && strings.EqualFold(attr(t, "name"), "generator"):
			d.generator = clip(attr(t, "content"), 100)
		case t.Data == "script" && attr(t, "src") != "" && len(d.scripts) < 50:
			d.sources = append(d.sources, attr(t, "src"))
			d.scripts = append(d.scripts, strings.ToLower(attr(t, "src")))
		case t.Data == "link" && d.icon == "":
			for _, rel := range strings.Fields(strings.ToLower(attr(t, "rel"))) {
				if rel == "icon" && !strings.HasPrefix(attr(t, "href"), "data:") {
					d.icon = attr(t, "href")
				}
			}
		}
	}
}

func attr(t html.Token, name string) string {
	for _, a := range t.Attr {
		if a.Key == name {
			return strings.TrimSpace(a.Val)
		}
	}
	return ""
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}

// faviconHash is the hash that Shodan and similar services index icons by:
// MurmurHash3 over the base64 text with a line break after 76 characters.
func faviconHash(b []byte) int32 {
	enc := base64.StdEncoding.EncodeToString(b)
	var sb strings.Builder
	for len(enc) > 76 {
		sb.WriteString(enc[:76])
		sb.WriteByte('\n')
		enc = enc[76:]
	}
	sb.WriteString(enc)
	sb.WriteByte('\n')
	return int32(murmur3([]byte(sb.String())))
}

// murmur3 is MurmurHash3 x86_32 with seed 0.
func murmur3(b []byte) uint32 {
	const c1, c2 = 0xcc9e2d51, 0x1b873593
	var h uint32
	n := len(b)
	for ; len(b) >= 4; b = b[4:] {
		k := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24
		h ^= bits.RotateLeft32(k*c1, 15) * c2
		h = bits.RotateLeft32(h, 13)*5 + 0xe6546b64
	}
	var k uint32
	for i := len(b) - 1; i >= 0; i-- {
		k = k<<8 | uint32(b[i])
	}
	if len(b) > 0 {
		h ^= bits.RotateLeft32(k*c1, 15) * c2
	}
	h ^= uint32(n)
	h ^= h >> 16
	h *= 0x85ebca6b
	h ^= h >> 13
	h *= 0xc2b2ae35
	return h ^ h>>16
}
