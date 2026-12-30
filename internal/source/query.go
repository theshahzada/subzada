package source

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/theshahzada/subzada/internal/names"
	"github.com/theshahzada/subzada/internal/rate"
)

// maxBody bounds every response, so a misbehaving service cannot exhaust
// memory.
var maxBody int64 = 256 << 20

// errPages says that a source had more than Subzada asks for in one scan.
var errPages = errors.New("stopped at the page limit; the source has more")

// errTooLarge says that a response went over maxBody.
var errTooLarge = fmt.Errorf("the response is larger than %d MiB, and the rest was left out", maxBody>>20)

// errRefused says that a source marked NoRetry limited an earlier request.
var errRefused = errors.New("not asked again, because it limited an earlier request (HTTP 429)")

// refusedPause is how long a source marked NoRetry is left alone after it
// limited a request.
const refusedPause = time.Hour

// Query is one run of one source for one domain.
type Query struct {
	Domain string

	keys     []string
	key      int
	emit     func(string)
	client   *http.Client
	limiter  *rate.Limiter
	retries  int
	unsteady bool
	refused  *atomic.Int64 // Unix time of the last HTTP 429 of a source marked NoRetry, else nil
	// temporary lists statuses below 500 that the source knows to pass.
	temporary []int
	backoff   time.Duration
	agent     string
	requests  atomic.Int64
	until     time.Time // end of the usual time budget; more may be granted, but nothing can be planned on that
}

// Request describes an HTTP request. The zero Method means GET.
type Request struct {
	Method string
	URL    string
	Header map[string]string
	Body   string
}

// Emit reports a raw candidate name.
func (q *Query) Emit(name string) { q.emit(name) }

// EmitText reports every name under the domain that occurs in text.
func (q *Query) EmitText(text string) {
	for _, n := range names.Extract(text, q.Domain) {
		q.emit(n)
	}
}

// unsteadyRetries is the number of retries for sources marked Unsteady. The
// time budget of the source usually ends them earlier.
const unsteadyRetries = 8

// HasKey reports whether an API key is configured.
func (q *Query) HasKey() bool { return len(q.keys) > 0 }

// Do sends the request that build returns for the current API key. It waits
// for the rate limiter, retries temporary failures with backoff, and moves on
// to the next key when one is rejected or exhausted. The caller closes the
// body. Any status other than 200 is returned as a *StatusError.
func (q *Query) Do(ctx context.Context, build func(key string) Request) (*http.Response, error) {
	var last error
	keysLeft := max(len(q.keys), 1)
	for attempt := 0; ; {
		key := ""
		if len(q.keys) > 0 {
			key = q.keys[q.key%len(q.keys)]
		}
		if err := q.limiter.Wait(ctx); err != nil {
			return nil, errors.Join(last, err)
		}
		if q.refused != nil && time.Since(time.Unix(q.refused.Load(), 0)) < refusedPause {
			return nil, errRefused
		}
		resp, err := q.send(ctx, build(key))
		if err == nil && resp.StatusCode == http.StatusOK {
			return resp, nil
		}
		code, retryAfter := 0, time.Duration(0)
		if err == nil {
			code = resp.StatusCode
			retryAfter = parseRetryAfter(resp.Header.Get("Retry-After"))
			_, _ = io.CopyN(io.Discard, resp.Body, 64<<10)
			_ = resp.Body.Close()
			err = &StatusError{code}
		}
		last = q.redact(err)
		if code == http.StatusTooManyRequests && q.refused != nil {
			q.refused.Store(time.Now().Unix())
			return nil, last
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if (code == 401 || code == 403 || code == 429) && keysLeft > 1 {
			keysLeft--
			q.key++
			continue
		}
		// An overloaded service may answer the next request. One that limits
		// requests must not get more of them, and one that cannot be reached
		// at all is not worth the time.
		retries, wait := q.retries, q.backoff<<attempt
		if q.unsteady && retries > 0 && (code >= 500 || slices.Contains(q.temporary, code)) {
			retries, wait = max(retries, unsteadyRetries), q.backoff<<min(attempt, 2)
		}
		if code != 0 && code != 429 && code < 500 && !slices.Contains(q.temporary, code) || attempt >= retries {
			return nil, last
		}
		wait += time.Duration(rand.Int64N(int64(wait)/2 + 1))
		if retryAfter > 0 {
			if d, ok := ctx.Deadline(); ok && time.Until(d) < retryAfter || !q.until.IsZero() && time.Until(q.until) < retryAfter {
				return nil, last // waiting would only burn the time budget
			}
			wait = retryAfter
		}
		attempt++
		if err := rate.Sleep(ctx, wait); err != nil {
			return nil, last
		}
	}
}

func (q *Query) send(ctx context.Context, r Request) (*http.Response, error) {
	if r.Method == "" {
		r.Method = http.MethodGet
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, r.URL, strings.NewReader(r.Body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", q.agent)
	req.Header.Set("Accept", "*/*")
	for k, v := range r.Header {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	q.requests.Add(1)
	resp, err := q.client.Do(req)
	if err != nil {
		return nil, err
	}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{&capped{resp.Body, maxBody}, resp.Body}
	return resp, nil
}

// capped fails after left bytes, unlike io.LimitReader, which would make the
// rest look as if it did not exist.
type capped struct {
	r    io.Reader
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left < 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > c.left+1 {
		p = p[:c.left+1]
	}
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return n - 1, errTooLarge
	}
	return n, err
}

// redact removes API keys from error text. net/http errors contain the whole
// URL, and some services take the key as a query parameter.
func (q *Query) redact(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // the URL adds noise and may hold a key
	}
	msg := err.Error()
	clean := msg
	for _, k := range q.keys {
		// Credentials such as "account:key" are sent in parts.
		for _, part := range append([]string{k}, strings.Split(k, ":")...) {
			if len(part) >= 6 {
				clean = strings.ReplaceAll(clean, part, "***")
				clean = strings.ReplaceAll(clean, url.QueryEscape(part), "***")
			}
		}
	}
	if clean == msg {
		return err
	}
	return errors.New(clean)
}

func parseRetryAfter(s string) time.Duration {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(s); err == nil {
		return max(time.Until(t), 0)
	}
	return 0
}

// Get adapts a URL and headers to the form Do expects.
func Get(u string, header map[string]string) func(string) Request {
	return func(string) Request { return Request{URL: u, Header: header} }
}

// JSON sends a request and decodes the response into v.
func (q *Query) JSON(ctx context.Context, build func(string) Request, v any) error {
	resp, err := q.Do(ctx, build)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if err := json.NewDecoder(br).Decode(v); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("unexpected response format: %w", err)
	}
	return nil
}

// Text sends a request and returns the response body.
func (q *Query) Text(ctx context.Context, build func(string) Request) (string, error) {
	resp, err := q.Do(ctx, build)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// Lines sends a request and calls fn for each line without holding the whole
// body in memory. fn returns false to stop.
func (q *Query) Lines(ctx context.Context, build func(string) Request, fn func(string) bool) error {
	resp, err := q.Do(ctx, build)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return scanLines(resp.Body, fn)
}

func scanLines(r io.Reader, fn func(string) bool) error {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			// Use the first 64 KiB of an oversized line and skip the rest: the
			// host is at the start of an archived URL.
			head := bytes.Clone(line)
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			line = head
		}
		if s := strings.TrimSpace(string(line)); s != "" && !fn(s) {
			return nil
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
