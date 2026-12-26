package permute

import (
	"fmt"
	"testing"
)

func BenchmarkGenerate(b *testing.B) {
	for _, n := range []int{100, 1500, 10_000} {
		var hosts []string
		for i := range n {
			hosts = append(hosts, fmt.Sprintf("%s-%s%d.%s.example.com", []string{"api", "web", "auth", "shop"}[i%4], []string{"dev", "prod", "qa"}[i%3], i, []string{"eu", "us", "ops", "ci.eu"}[i/7%4]))
		}
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			for b.Loop() {
				Generate(hosts, "example.com", 5000, func(string) bool { return false })
			}
		})
	}
}
