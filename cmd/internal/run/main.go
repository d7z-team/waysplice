// Package run provides the node deployment command.
package run

import (
	"errors"
	"os"
	"os/signal"
	"time"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/service"

	"github.com/spf13/cobra"
)

func NewCommand() *cobra.Command {
	var path, socket string
	var check bool
	var password command.PasswordInput
	cmd := command.New("run", "Run a mesh node from YAML or a complete deployment archive")
	cmd.Long = "Load standalone YAML or a complete .waysplice or .zip archive and run until SIGINT or SIGTERM. On Unix, SIGHUP reloads credentials, firewall rules, path policy and local trust settings. --check validates offline without writing state."
	cmd.Example = "  waysplice run --check --config node.yml\n  waysplice run --config node.yml\n  waysplice run --config node.waysplice"
	cmd.Flags().StringVarP(&path, "config", "c", "node.yml", "standalone YAML file or complete .waysplice or .zip archive")
	cmd.Flags().StringVar(&socket, "socket", "", "enable management at an absolute Unix socket path")
	cmd.Flags().BoolVar(&check, "check", false, "validate credential structure and configuration offline")
	command.Files(cmd, "config", "socket")
	password.Bind(cmd)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		opts := service.Options{SocketPath: socket, Diagnostics: cmd.ErrOrStderr(), KeyPassword: password.NodeKeyPassword(cmd)}
		if check {
			return service.Check(cmd.Context(), path, opts)
		}
		ctx := cmd.Context()
		var signals chan os.Signal
		if reloadSignal != nil {
			signals = make(chan os.Signal, 1)
			signal.Notify(signals, reloadSignal)
			defer signal.Stop(signals)
		}
		waiting := false
		for {
			svc, err := service.Start(ctx, path, opts)
			if err == nil {
				waiting = false
				done := make(chan error, 1)
				go func() { done <- svc.Wait() }()
			running:
				for {
					select {
					case err = <-done:
						break running
					case <-signals:
						_, _ = svc.Reload(ctx)
					}
				}
			}
			if !errors.Is(err, service.ErrInterfaceUnavailable) {
				return err
			}
			if !waiting {
				cmd.PrintErrf("%v; waiting for interface\n", err)
				waiting = true
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
	}
	return cmd
}
