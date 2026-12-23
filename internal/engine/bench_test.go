package engine

import (
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/config"
	"github.com/theshahzada/subzada/internal/resolve"
	"github.com/theshahzada/subzada/internal/source"
	"github.com/theshahzada/subzada/internal/testdns"
)

// BenchmarkBruteForce guesses 200,000 names in each iteration.
func BenchmarkBruteForce(b *testing.B) {
	words := make([]string, 200_000)
	for i := range words {
		words[i] = "w" + strconv.Itoa(i)
	}
	pool, err := resolve.NewPool(resolve.Config{Servers: []string{testdns.Start(b, zoneText).Addr, testdns.Start(b, zoneText).Addr}, Timeout: time.Second, Retries: 2})
	if err != nil {
		b.Fatal(err)
	}
	defer pool.Close()
	runner, err := source.NewRunner(source.RunnerConfig{})
	if err != nil {
		b.Fatal(err)
	}
	o := config.Default()
	o.Brute, o.DNSWorkers = true, 500
	e := &Engine{Options: o, Runner: runner, Pool: pool, Observer: &recorder{}, Words: words}
	var peak uint64
	for b.Loop() {
		done := make(chan struct{})
		go func() {
			var m runtime.MemStats
			for {
				runtime.ReadMemStats(&m)
				peak = max(peak, m.HeapInuse)
				select {
				case <-done:
					return
				case <-time.After(100 * time.Millisecond):
				}
			}
		}()
		r, err := e.Scan(b.Context(), "example.com")
		close(done)
		if err != nil || r.Stats.Failed > 0 || r.Stats.Candidates < len(words) {
			b.Fatalf("%+v, %v", r.Stats, err)
		}
	}
	b.ReportMetric(float64(len(words)*b.N)/b.Elapsed().Seconds(), "names/s")
	b.ReportMetric(float64(peak)/(1<<20), "peak-MB")
}
