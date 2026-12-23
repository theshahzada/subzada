// Package rate provides a small cancellable rate limiter whose rate can change
// while it is in use.
package rate

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Limiter spaces events evenly and permits short bursts to catch up after
// idle time. A nil Limiter never blocks.
type Limiter struct {
	mu       sync.Mutex
	interval time.Duration
	burst    time.Duration
	next     time.Time
}

// New allows n events per period with the given burst. It returns nil, which
// means unlimited, when n is not positive.
func New(n int, per time.Duration, burst int) *Limiter {
	if n <= 0 || per <= 0 {
		return nil
	}
	iv := per / time.Duration(n)
	return &Limiter{interval: iv, burst: iv * time.Duration(max(burst-1, 0))}
}

// SetRate changes the limit, keeping the burst size in events.
func (l *Limiter) SetRate(perSecond float64) {
	if l == nil || perSecond <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	iv := time.Duration(float64(time.Second) / perSecond)
	if l.interval > 0 {
		l.burst = time.Duration(float64(l.burst) / float64(l.interval) * float64(iv))
	}
	l.interval = iv
}

// Wait blocks until the next event may happen or ctx is done.
func (l *Limiter) Wait(ctx context.Context) error {
	if err := ctx.Err(); err != nil || l == nil {
		return err
	}
	l.mu.Lock()
	now := time.Now()
	if floor := now.Add(-l.burst); l.next.Before(floor) {
		l.next = floor
	}
	at := l.next
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()
	return Sleep(ctx, at.Sub(now))
}

// Sleep pauses for d or until ctx is done.
func Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Parse reads a limit such as "5/s", "10/m" or "100/h". A bare number is per
// second.
func Parse(s string) (n int, per time.Duration, err error) {
	num, unit, found := strings.Cut(strings.TrimSpace(s), "/")
	if !found {
		unit = "s"
	}
	n, err = strconv.Atoi(strings.TrimSpace(num))
	if err != nil || n < 1 {
		return 0, 0, fmt.Errorf("invalid rate %q: want a form such as 5/s, 10/m or 100/h", s)
	}
	switch strings.TrimSpace(unit) {
	case "s":
		per = time.Second
	case "m":
		per = time.Minute
	case "h":
		per = time.Hour
	default:
		return 0, 0, fmt.Errorf("invalid rate unit in %q: use s, m or h", s)
	}
	return n, per, nil
}
