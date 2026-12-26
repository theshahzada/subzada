package cli

import "testing"

func TestDistance(t *testing.T) {
	for _, tt := range []struct {
		a, b string
		want int
	}{{"", "", 0}, {"", "abc", 3}, {"abc", "", 3}, {"active", "active", 0}, {"actvie", "active", 1}, {"probe", "prob", 1}, {"kitten", "sitting", 3}, {"ab", "ba", 1}, {"--jsno", "--json", 1}} {
		if got := distance(tt.a, tt.b); got != tt.want {
			t.Errorf("distance(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}
