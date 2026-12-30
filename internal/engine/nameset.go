package engine

import "slices"

// nameSet is a small set. Most hosts have a source or two, and a map for each
// of 100,000 hosts would take several times the memory.
type nameSet []string

func (l nameSet) has(x string) bool { return slices.Contains(l, x) }

func (l *nameSet) add(x string) {
	if !l.has(x) {
		*l = append(*l, x)
	}
}
