package cli

import (
	"os"

	"golang.org/x/sys/windows"
)

// terminal reports whether f is a console and its width. It also turns on
// escape sequences, which older consoles leave off.
func terminal(f *os.File) (width int, ok bool) {
	h := windows.Handle(f.Fd())
	var mode uint32
	if windows.GetConsoleMode(h, &mode) != nil {
		return 0, false
	}
	_ = windows.SetConsoleMode(h, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING)
	var info windows.ConsoleScreenBufferInfo
	if windows.GetConsoleScreenBufferInfo(h, &info) != nil {
		return 100, true
	}
	return int(info.Window.Right-info.Window.Left) + 1, true
}
