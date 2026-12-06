// Package serve provides the node deployment command.
package serve

import (
	"context"
	"os"
	"os/signal"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/service"

	"github.com/spf13/cobra"
)

func NewCommand() *cobra.Command {
	var path, socket string
	var check bool
	cmd := command.New("serve", "Run a mesh node from YAML")
	cmd.Long = "Run a node until SIGINT or SIGTERM. SIGHUP reloads credentials, local CRLs, path policy and denial rules. --check validates offline without writing state."
	cmd.Example = "  waysplice serve --check --config node.yml\n  waysplice serve --config node.yml"
	cmd.Flags().StringVarP(&path, "config", "c", "node.yml", "node YAML configuration")
	cmd.Flags().StringVar(&socket, "socket", "", "enable management at an absolute Unix socket path")
	cmd.Flags().BoolVar(&check, "check", false, "validate credential structure and configuration offline")
	command.Files(cmd, "config", "socket")
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		opts := service.Options{SocketPath: socket, Diagnostics: cmd.ErrOrStderr()}
		if check {
			return service.Check(cmd.Context(), path, opts)
		}
		ctx, cancel := context.WithCancel(cmd.Context())
		defer cancel()
		var signals chan os.Signal
		if reloadSignal != nil {
			signals = make(chan os.Signal, 1)
			signal.Notify(signals, reloadSignal)
			defer signal.Stop(signals)
		}
		svc, err := service.Start(ctx, path, opts)
		if err != nil {
			return err
		}
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-signals:
					if _, err := svc.Reload(ctx); err != nil {
						return
					}
				}
			}
		}()
		return svc.Wait()
	}
	return cmd
}
