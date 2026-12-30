package engine

import "strings"

// flight counts the names of one series of numbered names that DNS is being
// asked for. Many workers would otherwise ask for hundreds of a series before
// the first answers show that all of it is the wildcard, see pointless.
type flight struct {
	active  int
	free    bool     // DNS denied one, so that no wildcard answers for all of them
	waiting []string // more names of the series
}

// hold reports whether name has to wait, because enough names of its series are
// being asked for already. Otherwise the caller must call release afterwards.
func (s *scan) hold(pattern, name string) bool {
	if !strings.ContainsAny(pattern, "#@") {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.flights[pattern]
	if f == nil {
		f = &flight{}
		s.flights[pattern] = f
	}
	if n := s.series[pattern]; n >= 0 && n < enoughSeries && !f.free && f.active >= enoughSeries {
		f.waiting = append(f.waiting, name)
		return true
	}
	f.active++
	return false
}

// release ends the turn of one name and returns those that may go on: the next
// of the series, or all of them once it is known what they are.
func (s *scan) release(pattern string) []string {
	if !strings.ContainsAny(pattern, "#@") {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.flights[pattern]
	f.active--
	n := len(f.waiting)
	if known := s.series[pattern]; known >= 0 && known < enoughSeries && !f.free {
		n = min(n, 1)
	}
	next := f.waiting[:n:n]
	f.waiting = f.waiting[n:]
	return next
}

// free notes that a name of a series does not exist.
func (s *scan) free(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f := s.flights[pattern(name)]; f != nil {
		f.free = true
	}
}
