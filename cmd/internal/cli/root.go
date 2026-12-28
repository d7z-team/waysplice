// Package cli constructs the command tree shared by execution and documentation.
package cli

import (
	"fmt"

	"gopkg.d7z.net/waysplice/cmd/internal/command"
	"gopkg.d7z.net/waysplice/cmd/internal/diagnostics"
	"gopkg.d7z.net/waysplice/cmd/internal/pki"
	"gopkg.d7z.net/waysplice/cmd/internal/run"

	"github.com/spf13/cobra"
)

func New(version string) *cobra.Command {
	root := command.New("waysplice", "Private IPv4 and IPv6 networking with TLS and QUIC")
	root.Version = version
	root.DisableAutoGenTag = true
	root.SetVersionTemplate("{{.Name}} {{.Version}}\n")
	root.RunE = func(cmd *cobra.Command, _ []string) error { return cmd.Help() }
	versionCmd := command.New("version", "Print version and build information")
	versionCmd.RunE = func(cmd *cobra.Command, _ []string) error {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "waysplice %s\n", version)
		return err
	}
	root.AddCommand(run.NewCommand(), run.NewConfigCommand(), pki.NewCommand(), versionCmd)
	root.AddCommand(diagnostics.Commands()...)
	root.InitDefaultHelpCmd()
	root.InitDefaultVersionFlag()
	return root
}
