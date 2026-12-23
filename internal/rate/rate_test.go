package rate

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLimiterSpacing(t *testing.T) {
	l := New(100, time.Second, 1)
	begin := time.Now()
	for range 21 {
		if err := l.Wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(begin); d < 190*time.Millisecond || d > 600*time.Millisecond {
		t.Errorf("21 events at 100/s took %v, want about 200ms", d)
	}
}

func TestLimiterBurstAndSetRate(t *testing.T) {
	l := New(10, time.Second, 5)
	begin := time.Now()
	for range 5 {
		_ = l.Wait(context.Background())
	}
	if d := time.Since(begin); d > 80*time.Millisecond {
		t.Errorf("a burst of 5 took %v", d)
	}
	l.SetRate(1000)
	begin = time.Now()
	for range 20 {
		_ = l.Wait(context.Background())
	}
	if d := time.Since(begin); d > 400*time.Millisecond {
		t.Errorf("20 events after raising the rate took %v", d)
	}
}

func TestLimiterCancel(t *testing.T) {
	l := New(1, time.Hour, 1)
	_ = l.Wait(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := l.Wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v", err)
	}
	var unlimited *Limiter
	if err := unlimited.Wait(context.Background()); err != nil {
		t.Error(err)
	}
	unlimited.SetRate(5)
}

func TestParse(t *testing.T) {
	for in, want := range map[string]struct {
		n   int
		per time.Duration
	}{"5/s": {5, time.Second}, "10/m": {10, time.Minute}, " 100 / h ": {100, time.Hour}, "7": {7, time.Second}} {
		if n, per, err := Parse(in); err != nil || n != want.n || per != want.per {
			t.Errorf("Parse(%q) = %d, %v, %v", in, n, per, err)
		}
	}
	for _, in := range []string{"", "0/s", "-1/s", "x/s", "5/d", "5/"} {
		if _, _, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) was accepted", in)
		}
	}
}
