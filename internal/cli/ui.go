package cli

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/theshahzada/subzada/internal/model"
	"github.com/theshahzada/subzada/internal/output"
)

const tagline = "Every domain has its heirs."

const banner = `
   _____       __                    __
  / ___/__  __/ /_  ____  ____ _____/ /___ _
  \__ \/ / / / __ \/_  / / __ '/ __  / __ '/
 ___/ / /_/ / /_/ / / /_/ /_/ / /_/ / /_/ /
/____/\__,_/_.___/ /___/\__,_/\__,_/\__,_/
`

// ui prints progress to stderr, and hosts to stdout when they are streamed. It
// implements engine.Observer.
type ui struct {
	mu      sync.Mutex
	err     io.Writer
	out     io.Writer
	st      style
	quiet   bool
	verbose bool
	live    bool // stderr is a terminal: keep a status line
	width   int
	stream  func(domain string, h model.Host) string // nil unless streaming

	domains  int
	targets  []string
	phase    map[string]*progress
	running  map[string]int
	found    int
	drawn    bool
	started  time.Time
	stop     chan struct{}
	finished sync.WaitGroup
}

type progress struct {
	name        string
	done, total int
}

func (u *ui) start() {
	u.started, u.stop = time.Now(), make(chan struct{})
	u.phase, u.running = map[string]*progress{}, map[string]int{}
	if !u.live {
		return
	}
	u.finished.Go(func() {
		t := time.NewTicker(120 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-u.stop:
				return
			case <-t.C:
				u.mu.Lock()
				u.draw()
				u.mu.Unlock()
			}
		}
	})
}

func (u *ui) end() {
	close(u.stop)
	u.finished.Wait()
	u.mu.Lock()
	u.erase()
	u.mu.Unlock()
}

const spinner = `|/-\`

// draw paints the status line. The caller holds mu.
func (u *ui) draw() {
	el := time.Since(u.started)
	var parts []string
	for d, p := range u.phase {
		s := p.name
		if u.domains > 1 {
			s = d + ": " + s
		}
		if p.total > 0 {
			s += fmt.Sprintf(" %d%% (%d/%d)", min(100*p.done/p.total, 100), p.done, p.total)
		}
		parts = append(parts, s)
	}
	if n := len(u.running); n > 0 && n <= 3 {
		parts = append(parts, "waiting for "+strings.Join(slices.Sorted(maps.Keys(u.running)), ", "))
	} else if n > 0 {
		parts = append(parts, strconv.Itoa(n)+" sources running")
	}
	line := fmt.Sprintf(" %c %s  %d found  %s", spinner[int(el.Milliseconds()/120)%4], clock(el), u.found, strings.Join(parts, " | "))
	fmt.Fprint(u.err, "\r\x1b[K"+u.st.cyan(cut(line, u.width-1)))
	u.drawn = true
}

func (u *ui) erase() {
	if u.drawn {
		fmt.Fprint(u.err, "\r\x1b[K")
		u.drawn = false
	}
}

func clock(d time.Duration) string {
	s := int(d.Seconds())
	return fmt.Sprintf("%02d:%02d", s/60, s%60)
}

// line prints one line to stderr above the status line.
func (u *ui) line(s string) {
	if u.quiet {
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.erase()
	fmt.Fprintln(u.err, s)
}

func (u *ui) info(s string) { u.line(u.st.blue("[*] ") + s) }

func (u *ui) Warn(domain, msg string) {
	if u.domains > 1 {
		msg = domain + ": " + msg
	}
	u.line(u.st.yellow("[!] ") + clean(msg))
}

func (u *ui) SourceStarted(name string) {
	u.mu.Lock()
	u.running[name]++
	u.mu.Unlock()
}

func (u *ui) SourceDone(r model.SourceReport) {
	u.mu.Lock()
	if u.running[r.Name]--; u.running[r.Name] <= 0 {
		delete(u.running, r.Name)
	}
	u.mu.Unlock()
	name, took := pad(r.Name, 16), fmt.Sprintf("%5.1fs", float64(r.Millis)/1000)
	switch r.Status {
	case "ok":
		u.line(fmt.Sprintf("    %s %s %5d names  %s", u.st.green("ok     "), name, r.Names, u.st.dim(took)))
	case "partial":
		u.line(fmt.Sprintf("    %s %s %5d names  %s  %s", u.st.yellow("partial"), name, r.Names, u.st.dim(took), clean(r.Reason)))
	case "failed":
		u.line(fmt.Sprintf("    %s %s              %s  %s", u.st.red("failed "), name, u.st.dim(took), clean(r.Reason)))
	default:
		if u.verbose {
			u.line(u.st.dim(fmt.Sprintf("    skipped %s              %s", name, r.Reason)))
		}
	}
}

func (u *ui) Phase(domain, name string, total int) {
	u.mu.Lock()
	u.phase[domain] = &progress{name: name, total: total}
	msg := u.st.dim(clock(time.Since(u.started))) + " " + name
	u.mu.Unlock()
	if total > 0 {
		msg += fmt.Sprintf(" (%d)", total)
	}
	if u.domains > 1 {
		msg += "  " + u.st.dim(domain)
	}
	u.info(msg)
}

func (u *ui) Tick(domain string, n int) {
	u.mu.Lock()
	if p := u.phase[domain]; p != nil {
		p.done += n
	}
	u.mu.Unlock()
}

func (u *ui) Host(domain string, h model.Host) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.found++
	if u.stream != nil {
		if s := u.stream(domain, h); s != "" {
			fmt.Fprintln(u.out, s)
		}
	}
	if u.verbose && !u.quiet {
		u.erase()
		fmt.Fprintf(u.err, "    %s %s %s\n", u.st.green("+"), h.Name, u.st.dim(address(&h)))
	}
}

func address(h *model.Host) string {
	if len(h.CNAME) > 0 {
		return "-> " + h.CNAME[len(h.CNAME)-1]
	}
	if len(h.A) > 0 {
		if len(h.A) > 1 {
			return h.A[0] + " +" + strconv.Itoa(len(h.A)-1)
		}
		return h.A[0]
	}
	if len(h.AAAA) > 0 {
		return h.AAAA[0]
	}
	return ""
}

// table prints the hosts of r for people.
func (u *ui) table(w io.Writer, r *model.Result, width int) {
	if len(r.Hosts) == 0 {
		return
	}
	nameWidth, probed := 20, r.HasMode("probe")
	for _, h := range r.Hosts {
		nameWidth = max(nameWidth, min(len(h.Name), 48))
	}
	for _, h := range r.Hosts {
		// Only hosts worth a look are marked. A "low" on every other line read
		// like doubt whether the host exists, which confidence is about.
		mark := "      "
		switch h.Priority {
		case "high":
			mark = u.st.red("  HIGH")
		case "medium":
			mark = u.st.yellow("  med ")
		}
		flag := " "
		if h.New {
			flag = u.st.green("+")
		}
		room := max(width-nameWidth-12, 30)
		doubt := h.Confidence == model.Likely || h.Confidence == model.Unverified && h.Status != model.Unchecked
		if doubt {
			room -= len(h.Confidence) + 1
		}
		var detail string
		if p := output.Primary(h); p != nil {
			code := strconv.Itoa(p.StatusCode)
			switch {
			case p.StatusCode < 300:
				code = u.st.green(code)
			case p.StatusCode < 400:
				code = u.st.blue(code)
			case p.StatusCode < 500:
				code = u.st.yellow(code)
			default:
				code = u.st.red(code)
			}
			var more []string
			if p.Title != "" {
				more = append(more, cut(clean(p.Title), 40))
			}
			if p.Location != "" {
				more = append(more, "=> "+clean(p.Location))
			}
			if len(p.Tech) > 0 {
				more = append(more, "["+clean(strings.Join(p.Tech, ", "))+"]")
			}
			if p.CDN != "" {
				more = append(more, "("+p.CDN+")")
			}
			detail = code + " " + cut(strings.Join(more, " "), room-4)
		} else {
			detail = u.st.dim(cut(address(h), room))
			if h.Status == model.Dangling {
				detail = u.st.red("dangling") + " " + detail
			} else if probed && h.Status == model.Live {
				detail += u.st.dim("  no web service")
			}
		}
		if doubt {
			detail = u.st.yellow(h.Confidence) + " " + detail
		}
		fmt.Fprintf(w, "%s %s %s  %s\n", mark, flag, pad(h.Name, nameWidth), detail)
		if len(h.Reasons) > 0 && h.Priority != "low" {
			fmt.Fprintf(w, "         %s\n", u.st.dim(cut(clean(strings.Join(h.Reasons, "; ")), width-10)))
		}
	}
}

// summary prints the statistics of r to stderr.
func (u *ui) summary(r *model.Result) {
	if u.quiet {
		return
	}
	s := r.Stats
	u.line("")
	head := fmt.Sprintf("%s: %d hosts in %s", r.Domain, s.Reported, (time.Duration(s.DurationMS) * time.Millisecond).Round(100*time.Millisecond))
	if r.Partial {
		head += "  (interrupted, incomplete)"
	}
	u.line(u.st.bold(head))
	if r.HasMode("resolve") {
		u.line(fmt.Sprintf("  DNS      %d live, %d dangling, %d dead, %d wildcard filtered, %d unanswered", s.Live, s.Dangling, s.Dead, s.Wildcard, s.Failed))
		rate := 0.0
		if s.DurationMS > 0 {
			rate = float64(s.DNSQueries) / float64(s.DurationMS) * 1000
		}
		u.line(fmt.Sprintf("  Queries  %d (%.0f/s), %d timeouts", s.DNSQueries, rate, s.DNSTimeouts))
		if n := len(r.WildcardZones); n > 0 {
			u.line("  Wildcard " + strings.Join(r.WildcardZones[:min(n, 3)], ", ") + more(n-3))
		}
	} else {
		u.line("  DNS      not checked (passive mode)")
	}
	if r.HasMode("probe") {
		u.line(fmt.Sprintf("  HTTP     %d hosts with a web service", s.HTTPLive))
	}
	if r.HasMode("network") {
		if t := hostingText(r); t != "" {
			u.line("  Hosting  " + t)
		}
	}
	if len(r.Storage) > 0 {
		n := map[string]int{}
		for _, x := range r.Storage {
			n[x.Access]++
		}
		t := fmt.Sprintf("%d in use", len(r.Storage))
		if r.HasMode("cloud") {
			t += fmt.Sprintf(", %d open to everyone, %d missing", n["listable"], n["missing"])
		} else {
			t += " (--cloud checks whether they are open)"
		}
		u.line("  Storage  " + t)
	}
	if n := len(r.Related); n > 0 {
		var l []string
		for _, x := range r.Related[:min(n, 5)] {
			l = append(l, x.Domain)
		}
		u.line("  Related  " + strings.Join(l, ", ") + more(n-5) + " (same certificates, not scanned)")
	}
	for i, x := range r.Strategy {
		u.line([]string{"  Strategy ", "           "}[min(i, 1)] + x)
	}
	var top []string
	skipped := 0
	for _, x := range r.Sources {
		if x.Reason == "no API key" {
			skipped++
		}
		if x.Names > 0 && len(top) < 5 {
			top = append(top, fmt.Sprintf("%s %d (%d only there)", x.Name, x.Names, x.Unique))
		}
	}
	if len(top) > 0 {
		u.line("  Sources  " + strings.Join(top, ", "))
	}
	if c := r.Coverage; c != nil {
		u.line("  Coverage " + coverageText(c))
	}
	if r.Baseline != nil {
		n := map[string]int{}
		for _, c := range r.Changes {
			n[c.Kind]++
		}
		u.line(fmt.Sprintf("  Changes  %d new, %d removed, %d changed since %s", n["new"], n["removed"], n["changed"], r.Baseline.Local().Format("Jan 2 15:04")))
		for _, c := range r.Changes[:min(len(r.Changes), 10)] {
			u.line("           " + u.change(c))
		}
		if len(r.Changes) > 10 {
			u.line("           " + u.st.dim("... run \"subzada diff -d "+r.Domain+"\" for all"))
		}
	}
	if len(r.Insights) > 0 {
		u.line(u.st.bold("  Worth a look"))
		for _, x := range r.Insights[:min(len(r.Insights), 8)] {
			n := min(len(x.Hosts), 3)
			u.line("    " + clean(strings.Join(x.Hosts[:n], ", ")+more(len(x.Hosts)-n)) + u.st.dim(": "+cut(clean(x.Text), 160)))
		}
	}
	if len(r.NextSteps) > 0 {
		u.line(u.st.bold("  Not tried yet") + u.st.dim(" (these ask for names that may not exist, so only with permission)"))
		for _, x := range r.NextSteps[:min(len(r.NextSteps), 3)] {
			u.line(fmt.Sprintf("    %s: %s%s", u.st.bold(x.Flags), clean(x.Reason), u.st.dim(fmt.Sprintf(" (about %d queries)", x.Queries))))
		}
	}
	if skipped > 0 {
		u.line(u.st.dim(fmt.Sprintf("  %d more sources work with an API key: run \"subzada setup\"", skipped)))
	}
}

// hostingText counts the hosts of each hosting service.
func hostingText(r *model.Result) string {
	n := map[string]int{}
	for _, h := range r.Hosts {
		if h.Hosting != "" {
			n[h.Hosting]++
		} else if len(h.Networks) > 0 && h.Networks[0].Name != "" {
			n[h.Networks[0].Name]++
		}
	}
	l := slices.SortedFunc(maps.Keys(n), func(a, b string) int { return cmp.Or(n[b]-n[a], strings.Compare(a, b)) })
	var out []string
	for _, k := range l[:min(len(l), 5)] {
		out = append(out, fmt.Sprintf("%s %d", clean(cut(k, 40)), n[k]))
	}
	return strings.Join(out, ", ") + more(len(l)-5)
}

func more(n int) string {
	if n > 0 {
		return fmt.Sprintf(" and %d more", n)
	}
	return ""
}

func (u *ui) change(c model.Change) string {
	mark := map[string]string{"new": u.st.green("+"), "removed": u.st.red("-"), "changed": u.st.yellow("~")}[c.Kind]
	return fmt.Sprintf("%s %s  %s", mark, c.Host, u.st.dim(cut(clean(output.ChangeDetail(c)), 100)))
}

func coverageText(c *model.Coverage) string {
	if missing := c.Estimated - c.Observed; !c.Complete() {
		return fmt.Sprintf("the sources agree little: at least %d more public hosts are likely (more API keys or --active help)", missing)
	}
	return "the sources mostly name the same hosts, so few public ones should be missing"
}
