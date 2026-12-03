// Command waysplice runs mesh nodes and certificate services.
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

	pkicmd "gopkg.d7z.net/waysplice/cmd/internal/pki"
	"gopkg.d7z.net/waysplice/cmd/internal/serve"
	"gopkg.d7z.net/waysplice/cmd/internal/status"
)

var buildVersion string

func main() {
	const usage = `Usage: waysplice <command> [flags]

Commands:
  serve    Run a mesh node from YAML
  status   Query a running node over its local management socket
  pki      Issue certificates and run renewal and CRL services
  version  Print version and build information

Examples:
  waysplice serve --check -c node.yml
  waysplice serve -c node.yml
  waysplice status --json
  waysplice pki --help

Run waysplice <command> --help for command usage.
See docs/cli.md for the complete command reference.`
	if len(os.Args) == 1 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(1)
	}
	command, args := os.Args[1], os.Args[2:]
	var err error
	switch command {
	case "--help", "-h":
		fmt.Println(usage)
	case "version":
		if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
			fmt.Println("Usage: waysplice version\nPrint version and build information.\nExample: waysplice version")
			break
		}
		if len(args) != 0 {
			err = errors.New("usage: waysplice version")
			break
		}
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
		fmt.Println("waysplice", version)
	case "status":
		err = status.Run(context.Background(), args, os.Stdout, os.Stderr)
	case "pki":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err = pkicmd.Run(ctx, args, os.Stdin, os.Stdout, os.Stderr)
		stop()
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err = serve.Run(ctx, args, os.Stderr)
		stop()
	default:
		err = fmt.Errorf("unknown command %q\n%s", command, usage)
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
