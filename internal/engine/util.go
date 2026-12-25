package engine

import (
	"context"
	"strconv"
	"sync"
)

// queue is an unbounded FIFO.
type queue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  []string
	closed bool
}

func newQueue() *queue {
	q := &queue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *queue) push(s string) {
	q.mu.Lock()
	q.items = append(q.items, s)
	q.mu.Unlock()
	q.cond.Signal()
}

func (q *queue) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.cond.Broadcast()
}

// pop waits for an item. ok is false once the queue is closed and empty.
func (q *queue) pop() (s string, ok bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed {
		q.cond.Wait()
	}
	if len(q.items) == 0 {
		return "", false
	}
	s, q.items[0] = q.items[0], ""
	q.items = q.items[1:]
	return s, true
}

// forEach calls fn for every item from a limited number of goroutines.
func forEach(ctx context.Context, items []string, workers int, fn func(string)) {
	ch := make(chan string)
	var wg sync.WaitGroup
	for range min(workers, len(items)) {
		wg.Go(func() {
			for s := range ch {
				if ctx.Err() == nil {
					fn(s)
				}
			}
		})
	}
	for _, s := range items {
		ch <- s
	}
	close(ch)
	wg.Wait()
}

func plural(n int, noun string, many ...string) string {
	if n != 1 && len(many) > 0 {
		noun = many[0]
	} else if n != 1 {
		noun += "s"
	}
	return strconv.Itoa(n) + " " + noun
}
