package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Run is one execution of one tool.
type Run struct {
	Tool     string   `json:"tool"`
	Target   string   `json:"target"`
	Command  []string `json:"command"`
	Seconds  float64  `json:"seconds"`
	CPU      float64  `json:"cpu_seconds"`
	MaxRSSMB float64  `json:"max_rss_mb"` // 0 where the system does not report it
	Exit     int      `json:"exit"`
	TimedOut bool     `json:"timed_out,omitempty"`
	Skipped  string   `json:"skipped,omitempty"`
	Stdout   []byte   `json:"-"`
	Stderr   string   `json:"stderr_tail,omitempty"`
}

// execute runs argv with a time limit and measures it.
func execute(ctx context.Context, tool, target string, limit time.Duration, env []string, argv ...string) Run {
	r := Run{Tool: tool, Target: target, Command: argv}
	if _, err := exec.LookPath(argv[0]); err != nil {
		r.Skipped = "not installed: " + argv[0]
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), env...)
	if runtime.GOOS != "windows" { // lets a tool save what it has
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	}
	cmd.WaitDelay = 10 * time.Second
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	start := time.Now()
	err := cmd.Run()
	r.Seconds = time.Since(start).Seconds()
	r.Stdout = out.Bytes()
	r.Stderr = tail(errOut.String(), 400)
	if st := cmd.ProcessState; st != nil {
		r.CPU = (st.UserTime() + st.SystemTime()).Seconds()
		r.MaxRSSMB = maxRSS(st)
		r.Exit = st.ExitCode()
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		r.TimedOut = true
	} else if err != nil && r.Exit == 0 {
		r.Exit = -1
	}
	return r
}

func tail(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		s = "..." + s[len(s)-n:]
	}
	return s
}

// memory is the peak memory, which Windows does not report after the end.
func (r Run) memory() string {
	if r.MaxRSSMB == 0 {
		return "not measured"
	}
	return fmt.Sprintf("%.0f", r.MaxRSSMB)
}

func (r Run) status() string {
	switch {
	case r.Skipped != "":
		return r.Skipped
	case r.TimedOut:
		return "stopped at the time limit"
	case r.Exit != 0:
		return fmt.Sprintf("exit %d", r.Exit)
	}
	return "ok"
}
