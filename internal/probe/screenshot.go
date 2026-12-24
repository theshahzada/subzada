package probe

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

// Browser takes screenshots with a Chromium-based browser that is already
// installed. Nothing is ever downloaded.
type Browser struct {
	path    string
	dir     string
	agent   string
	private bool
	proxy   *url.URL
}

// FindBrowser locates a browser, preferring path when it is set, and prepares
// the output directory. Unless private is set, pages cannot make the browser
// contact addresses that are not public. With a proxy that is up to the proxy.
func FindBrowser(path, dir, agent string, private bool, proxy *url.URL) (*Browser, error) {
	if proxy != nil && proxy.User != nil {
		return nil, errors.New("screenshots do not work with a proxy that needs a password")
	}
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
			return &Browser{path: p, dir: dir, agent: agent, private: private, proxy: proxy}, nil
		}
	}
	return nil, errors.New("screenshots need Chrome, Chromium or Edge, and none was found (set browser in the configuration)")
}

var unsafeName = regexp.MustCompile(`[^a-z0-9.-]+`)

// browserEnv is the environment without what looks like a secret. The browser
// opens pages of strangers and has no use for API keys.
func browserEnv(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(v string) bool {
		name, _, _ := strings.Cut(strings.ToUpper(v), "=")
		return strings.HasPrefix(name, "SUBZADA_") || slices.ContainsFunc([]string{"KEY", "TOKEN", "SECRET", "PASSWORD", "CREDENTIAL"},
			func(s string) bool { return strings.Contains(name, s) })
	})
}

// Capture saves a PNG of page and returns its path.
func (b *Browser) Capture(ctx context.Context, page string, timeout time.Duration) (string, error) {
	profile, err := os.MkdirTemp("", "subzada-browser-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(profile)
	name := strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(page), "_"), "_") + ".png"
	out, err := filepath.Abs(filepath.Join(b.dir, name))
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var network []string
	switch {
	case b.proxy != nil:
		network = []string{"--proxy-server=" + b.proxy.Scheme + "://" + b.proxy.Host}
	case !b.private:
		g, err := startGuard()
		if err != nil {
			return "", err
		}
		defer g.Close()
		network = []string{"--proxy-server=http://" + g.addr}
	}
	if network != nil {
		// Without these, local addresses and WebRTC would go past the proxy.
		network = append(network, "--proxy-bypass-list=<-loopback>", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
	}
	cmd := exec.CommandContext(ctx, b.path, append(network,
		"--headless=new", "--disable-gpu", "--hide-scrollbars", "--mute-audio", "--no-first-run",
		"--no-default-browser-check", "--disable-extensions", "--disable-sync", "--disable-background-networking",
		// Recent versions refuse plain HTTP pages when nobody can click through
		// the warning.
		"--disable-features=HttpsUpgrades,HttpsFirstBalancedMode,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2,HttpsFirstModeIncognito",
		"--ignore-certificate-errors", "--window-size=1366,768", "--user-data-dir="+profile,
		"--user-agent="+b.agent, "--timeout=15000",
		"--virtual-time-budget=8000", // lets fonts and scripts finish first
		"--screenshot="+out, page)...)
	cmd.Env = browserEnv(os.Environ())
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
