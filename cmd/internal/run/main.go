// Package run provides the node deployment command.
package run

import (
	"errors"
	"os"
	"os/signal"
	"runtime"
	"time"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/service"

	"github.com/spf13/cobra"
)

func NewCommand() *cobra.Command {
	var path, socket string
	var check bool
	var password command.PasswordInput
	cmd := command.New("run", "Run a mesh node from YAML")
	cmd.Long = "Load YAML with inline PEM or local credential paths and run until SIGINT or SIGTERM. On Unix, SIGHUP reloads credentials, firewall rules, path policy and local trust settings. --check validates offline without writing state."
	cmd.Example = "  waysplice run --check --config node.yml\n  waysplice run --config node.yml"
	cmd.Flags().StringVarP(&path, "config", "c", "node.yml", "node YAML file")
	cmd.Flags().StringVar(&socket, "socket", "", "enable management at an absolute Unix socket path, overriding YAML (Linux and macOS)")
	cmd.Flags().BoolVar(&check, "check", false, "validate credential structure and configuration offline")
	command.Files(cmd, "config", "socket")
	password.Bind(cmd)
	cmd.RunE = func(cmd *cobra.Command, _ []string) error {
		opts := service.Options{
			DefaultManagement: runtime.GOOS == "linux" || runtime.GOOS == "darwin",
			SocketPath:        socket,
			Diagnostics:       cmd.ErrOrStderr(),
			KeyPassword:       password.NodeKeyPassword(cmd),
		}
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
			running:
				for {
					select {
					case <-svc.Done():
						err = svc.Wait()
						break running
					case <-signals:
						_, _ = svc.Reload(ctx)
					}
				}
			}
			if !errors.Is(err, service.ErrInterfaceUnavailable) || errors.Is(err, service.ErrDeviceCleanup) {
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

func NewConfigCommand() *cobra.Command {
	root := command.New("config", "Prepare node configurations")
	root.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	cmd := command.New("export", "Write a single YAML file with inline certificates")
	var path, dst string
	var includeKey bool
	cmd.Flags().StringVarP(&path, "config", "c", "node.yml", "node YAML file")
	cmd.Flags().BoolVar(&includeKey, "include-key", false, "include the original node private key")
	command.Files(cmd, "config")
	command.Output(cmd, &dst, false)
	cmd.Example = "  waysplice config export --config node.yml --out signed.yml\n  waysplice config export --include-key --out portable.yml"
	cmd.RunE = func(_ *cobra.Command, _ []string) error {
		if dst == "-" {
			return errors.New("--out must name a YAML file")
		}
		data, err := service.ExportConfig(path, includeKey)
		if err != nil {
			return err
		}
		defer clear(data)
		return command.WriteOutput(dst, data, nil)
	}
	root.AddCommand(cmd)
	return root
}
