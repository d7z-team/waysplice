package command

import (
	"errors"
	"io"
	"os"
	"path/filepath"

	"gopkg.d7z.net/waysplice/internal/atomicfile"

	"github.com/spf13/cobra"
)

func Output(cmd *cobra.Command, value *string, stdout bool) {
	fallback := ""
	usage := "new output file"
	if stdout {
		fallback = "-"
		usage += " or - for stdout"
	}
	cmd.Flags().StringVar(value, "out", fallback, usage)
	if err := cmd.RegisterFlagCompletionFunc("out", func(_ *cobra.Command, _ []string, prefix string) ([]string, cobra.ShellCompDirective) {
		if stdout && prefix == "-" {
			return []string{"-"}, cobra.ShellCompDirectiveNoFileComp
		}
		return nil, cobra.ShellCompDirectiveFilterDirs
	}); err != nil {
		panic(err)
	}
	if !stdout {
		Required(cmd, "out")
	}
}

// WriteOutput writes stdout or publishes a new owner-only file.
func WriteOutput(path string, b []byte, out io.Writer) error {
	if path == "-" {
		_, err := out.Write(b)
		return err
	}
	tmp, err := atomicfile.Stage(path, b)
	if err != nil {
		return err
	}
	err = os.Link(tmp, path)
	cleanup := os.Remove(tmp)
	if err != nil {
		return errors.Join(err, cleanup)
	}
	return errors.Join(cleanup, atomicfile.SyncDir(filepath.Dir(path)))
}
