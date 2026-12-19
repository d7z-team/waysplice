// Command waysplice runs and queries mesh nodes and issues credentials offline.
package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"gopkg.d7z.net/waysplice/cmd/internal/cli"
	"gopkg.d7z.net/waysplice/service"
)

var buildVersion string

func main() {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		info = &debug.BuildInfo{}
	}
	version := cmp.Or(buildVersion, info.Main.Version, "(devel)")
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			version += " " + setting.Value
		case "vcs.modified":
			if setting.Value == "true" {
				version += " (modified)"
			}
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	root := cli.New(version)
	root.SetIn(os.Stdin)
	root.SetOut(os.Stdout)
	root.SetErr(os.Stderr)
	err := root.ExecuteContext(ctx)
	stop()
	if err != nil && (!errors.Is(err, context.Canceled) || errors.Is(err, service.ErrDeviceCleanup)) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
