package model

import (
	"bytes"
	"encoding/json"
	"io"
)

// WriteJSON writes r as encoding/json would, but host by host, because the
// text of a very large result takes more memory than the result itself. prefix
// and indent are those of json.Indent; both empty means one line. There is no
// line break at the end.
func (r *Result) WriteJSON(w io.Writer, prefix, indent string, escapeHTML bool) error {
	var buf bytes.Buffer
	encode := func(v any, prefix string) ([]byte, error) {
		buf.Reset()
		enc := json.NewEncoder(&buf)
		enc.SetIndent(prefix, indent)
		enc.SetEscapeHTML(escapeHTML)
		err := enc.Encode(v)
		return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), err
	}
	if len(r.Hosts) == 0 {
		b, err := encode(r, prefix)
		if err != nil {
			return err
		}
		_, err = w.Write(b)
		return err
	}
	// Without its hosts, the rest is small. A quote inside a text is escaped, so
	// that this mark can only be the field.
	rest := *r
	rest.Hosts = []*Host{}
	b, err := encode(&rest, prefix)
	if err != nil {
		return err
	}
	mark := []byte(`"hosts":[`)
	line, end, inner := "", "", ""
	if prefix+indent != "" {
		mark = []byte(`"hosts": [`)
		inner = prefix + indent + indent
		line, end = "\n"+inner, "\n"+prefix+indent
	}
	head, tail, _ := bytes.Cut(bytes.Clone(b), mark)
	if _, err := w.Write(append(head, mark...)); err != nil {
		return err
	}
	for i, h := range r.Hosts {
		sep := line
		if i > 0 {
			sep = "," + line
		}
		b, err := encode(h, inner)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(w, sep); err != nil {
			return err
		}
		if _, err := w.Write(b); err != nil {
			return err
		}
	}
	_, err = w.Write(append([]byte(end), tail...))
	return err
}
