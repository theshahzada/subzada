//go:build !windows

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// terminal reports whether f is a terminal and its width.
func terminal(f *os.File) (width int, ok bool) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, false
	}
	if ws.Col == 0 {
		return 100, true
	}
	return int(ws.Col), true
}
