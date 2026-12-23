package probe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// Browser takes screenshots with a Chromium-based browser that is already
// installed. Nothing is ever downloaded.
type Browser struct {
	path  string
	dir   string
	agent string
}

// FindBrowser locates a browser, preferring path when it is set, and prepares
// the output directory.
func FindBrowser(path, dir, agent string) (*Browser, error) {
	candidates := []string{"google-chrome-stable", "google-chrome", "chromium", "chromium-browser", "microsoft-edge", "brave-browser", "chrome", "msedge"}
	switch runtime.GOOS {
	case "windows":
		for _, base := range []string{os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LocalAppData")} {
			if base != "" {
				candidates = append(candidates,
					filepath.Join(base, "Google", "Chrome", "Application", "chrome.exe"),
					filepath.Join(base, "Microsoft", "Edge", "Application", "msedge.exe"))
			}
		}
	case "darwin":
		candidates = append(candidates,
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge")
	}
	if path != "" {
		candidates = []string{path}
	}
	for _, c := range candidates {
		if p, err := exec.LookPath(c); err == nil {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				return nil, err
			}
			return &Browser{path: p, dir: dir, agent: agent}, nil
		}
	}
	return nil, errors.New("screenshots need Chrome, Chromium or Edge, and none was found (set browser in the configuration)")
}

var unsafeName = regexp.MustCompile(`[^a-z0-9.-]+`)

// Capture saves a PNG of url and returns its path.
func (b *Browser) Capture(ctx context.Context, url string, timeout time.Duration) (string, error) {
	profile, err := os.MkdirTemp("", "subzada-browser-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(profile)
	name := strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(url), "_"), "_") + ".png"
	out, err := filepath.Abs(filepath.Join(b.dir, name))
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, b.path,
		"--headless=new", "--disable-gpu", "--hide-scrollbars", "--mute-audio", "--no-first-run",
		"--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-networking",
		// Recent versions refuse plain HTTP pages when nobody can click through
		// the warning.
		"--disable-features=HttpsUpgrades,HttpsFirstBalancedMode,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2,HttpsFirstModeIncognito",
		"--ignore-certificate-errors", "--window-size=1366,768", "--user-data-dir="+profile,
		"--user-agent="+b.agent, "--timeout=15000",
		"--virtual-time-budget=8000", // lets fonts and scripts finish first
		"--screenshot="+out, url)
	cmd.WaitDelay = 3 * time.Second
	msg, err := cmd.CombinedOutput()
	if st, statErr := os.Stat(out); statErr == nil && st.Size() > 0 {
		return out, nil
	}
	if ctx.Err() != nil {
		return "", errors.New("browser timed out")
	}
	return "", fmt.Errorf("browser produced no image: %v %s", err, clip(strings.TrimSpace(string(msg)), 160))
}
