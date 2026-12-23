package notify

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/theshahzada/subzada/internal/model"
)

func result(changes int) *model.Result {
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := &model.Result{Domain: "example.com", Started: at, Baseline: &at}
	for i := range changes {
		r.Changes = append(r.Changes, model.Change{Kind: "new", Host: fmt.Sprintf("h%d.example.com", i), After: "192.0.2.1"})
	}
	return r
}

func TestSendJSON(t *testing.T) {
	var n atomic.Int64
	var got struct {
		Domain  string
		Text    string
		Changes []model.Change
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // is tried again
			return
		}
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &got); err != nil || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	if err := Send(t.Context(), srv.Client(), srv.URL, result(40)); err != nil {
		t.Fatal(err)
	}
	if got.Domain != "example.com" || len(got.Changes) != 40 || !strings.Contains(got.Text, "40 new, 0 removed") || !strings.Contains(got.Text, "and 15 more") {
		t.Errorf("%+v", got)
	}
}

func TestErrorsHideTheAddress(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	err := Send(t.Context(), srv.Client(), srv.URL+"/services/SECRET", result(1))
	if err == nil || strings.Contains(err.Error(), "SECRET") || !strings.Contains(err.Error(), "403") {
		t.Errorf("got %v", err)
	}
	srv.Close()
	ctx := t.Context()
	if err := Send(ctx, &http.Client{Timeout: time.Second}, srv.URL+"/services/SECRET", result(1)); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("got %v", err)
	}
	for _, u := range []string{"", "ftp://a.example/", "hooks.example.com/SECRET"} {
		if err := Check(u); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("Check(%q) = %v", u, err)
		}
	}
}

func TestChatFormats(t *testing.T) {
	r := result(1)
	r.Changes[0] = model.Change{Kind: "changed", Host: "a.example.com", Field: "title", After: "<!channel> @everyone " + strings.Repeat("x", 5000)}
	b, _ := json.Marshal(payload("discord.com", r))
	var d struct {
		Content string
		Allowed struct{ Parse []string } `json:"allowed_mentions"`
	}
	if err := json.Unmarshal(b, &d); err != nil || len([]rune(d.Content)) > 2000 || d.Allowed.Parse == nil || len(d.Allowed.Parse) != 0 {
		t.Errorf("discord: %s, %v", b, err)
	}
	s, ok := payload("hooks.slack.com", r).(map[string]string)
	if !ok || strings.Contains(s["text"], "<!channel>") || !strings.Contains(s["text"], "&lt;!channel&gt;") {
		t.Errorf("slack: %v", s)
	}
}
