// Command subzada enumerates, validates and describes subdomains.
package main

import (
	"context"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/theshahzada/subzada/internal/cli"
)

// version is set by the release build.
var version string

func main() {
	// The names of a large domain stay in memory for the whole scan. A garbage
	// collector that waits for them to double would need twice as much.
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(40)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	// After the first signal, restore the default so that a second one ends the
	// program at once.
	context.AfterFunc(ctx, stop)
	app := &cli.App{Version: cli.Version(version), Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, AXFRPort: transferPort()}
	code := app.Main(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}
