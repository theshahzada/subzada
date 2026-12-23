// Package notify sends the changes of a scan to a webhook.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/output"
)

const shown = 25 // changes listed in a chat message

// Check reports whether raw can be used as a webhook. The address of a webhook
// is a secret, so no error of this package contains more than its host.
func Check(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return errors.New("a webhook must be an http or https address")
	}
	return nil
}

// Send posts the changes of r. Discord and Slack get a chat message, any other
// address gets the whole list as JSON.
func Send(ctx context.Context, client *http.Client, raw string, r *model.Result) error {
	if err := Check(raw); err != nil {
		return err
	}
	u, _ := url.Parse(raw)
	body, err := json.Marshal(payload(u.Hostname(), r))
	if err != nil {
		return err
	}
	wait := time.Second
	for attempt := 1; ; attempt++ {
		var again bool
		again, err = post(ctx, client, raw, body)
		if err == nil || !again || attempt == 3 {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
		wait *= 3
	}
	if err != nil {
		return fmt.Errorf("webhook at %s: %w", u.Hostname(), err)
	}
	return nil
}

func post(ctx context.Context, client *http.Client, raw string, body []byte) (again bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, raw, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("invalid address")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the outer error repeats the whole address
		}
		return true, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	return false, nil
}

func payload(host string, r *model.Result) any {
	switch {
	case host == "discord.com" || host == "discordapp.com":
		return map[string]any{
			"content":          clip(text(r), 1900), // the service accepts 2000
			"allowed_mentions": map[string]any{"parse": []string{}},
		}
	case strings.HasSuffix(host, ".slack.com"):
		return map[string]string{"text": strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text(r))}
	}
	return struct {
		Domain   string         `json:"domain"`
		Text     string         `json:"text"`
		Scan     time.Time      `json:"scan"`
		Baseline *time.Time     `json:"baseline"`
		Changes  []model.Change `json:"changes"`
	}{r.Domain, text(r), r.Started, r.Baseline, r.Changes}
}

// text is the message for people.
func text(r *model.Result) string {
	n := map[string]int{}
	for _, c := range r.Changes {
		n[c.Kind]++
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %d new, %d removed, %d changed", r.Domain, n["new"], n["removed"], n["changed"])
	mark := map[string]string{"new": "+", "removed": "-", "changed": "~"}
	for _, c := range r.Changes[:min(shown, len(r.Changes))] {
		fmt.Fprintf(&b, "\n%s %s  %s", mark[c.Kind], c.Host, clip(output.ChangeDetail(c), 120))
	}
	if more := len(r.Changes) - shown; more > 0 {
		fmt.Fprintf(&b, "\n... and %d more", more)
	}
	return b.String()
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-3]) + "..."
	}
	return s
}
