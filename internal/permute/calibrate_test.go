package permute

import (
	"math"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"

	"github.com/theshahzada/subzada/internal/realnames"
)

// TestCalibrate measures how often a guess for each reason is right, on a list
// of real host names. The numbers in chance come from it. It needs the list:
//
//	SUBZADA_NAMES=top-1m.csv go test -run TestCalibrate -v ./internal/permute
func TestCalibrate(t *testing.T) {
	path := os.Getenv("SUBZADA_NAMES")
	if path == "" {
		t.Skip("SUBZADA_NAMES is not set")
	}
	orgs, err := realnames.Read(path, "dev", 10, 1000)
	if err != nil {
		t.Fatal(err)
	}
	// A name that has several reasons counts for the strongest one, which is
	// known only after a first pass.
	for pass := range 3 {
		var tries, hits, plain [features]float64
		var mu sync.Mutex
		var wg sync.WaitGroup
		slots := make(chan struct{}, max(runtime.NumCPU()/2, 1))
		for _, o := range orgs {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				reasons := map[string]feature{}
				generate(o.Given, o.Domain, math.MaxInt32, nil, func(h string, f feature) {
					if old, ok := reasons[h]; !ok || chance[f] > chance[old] {
						reasons[h] = f
					}
				})
				// Large organizations would outweigh all others.
				w := 1 / math.Sqrt(float64(len(o.Given)))
				mu.Lock()
				defer mu.Unlock()
				for h, f := range reasons {
					tries[f] += w
					plain[f]++
					if o.Hidden[h] {
						hits[f] += w
					}
				}
			})
		}
		wg.Wait()
		for f := range chance {
			chance[f] = float32((hits[f] + 0.001) / (tries[f] + 1))
		}
		if pass == 2 {
			order := make([]int, features)
			for i := range order {
				order[i] = i
			}
			slices.SortFunc(order, func(a, b int) int { return int(1e6 * (chance[b] - chance[a])) })
			for _, f := range order {
				t.Logf("%-15s %8.0f guesses  %.5f", featureNames[f], plain[f], chance[f])
			}
		}
	}
}

var featureNames = [features]string{"nextNumber", "nearNumber", "lowNumber", "noNumber", "firstNumber", "firstNumberFew", "swapKnown",
	"swapNew", "wordOften", "wordSome", "wordOnce", "dropped", "affixKnown", "affixNew", "joinOften", "joinSome", "partOften", "partSome", "glued",
	"kinMany", "kinClose", "kinTwo", "kinSibling", "kinOneOften", "kinOne", "siblingOften", "siblingSome", "siblingOnce", "rootOften", "rootOnce", "topOften", "level", "wwwOften", "wwwSome", "wwwNever", "series"}
