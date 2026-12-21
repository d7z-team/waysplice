// Package command shares CLI metadata and value completion.
package command

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func New(use, short string) *cobra.Command {
	cmd := &cobra.Command{Use: use, Short: short, Args: cobra.NoArgs, ValidArgsFunction: cobra.NoFileCompletions, SilenceUsage: true, SilenceErrors: true}
	cmd.CompletionOptions.SetDefaultShellCompDirective(cobra.ShellCompDirectiveNoFileComp)
	cmd.PreRunE = func(cmd *cobra.Command, _ []string) error {
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		var empty string
		cmd.Flags().VisitAll(func(flag *pflag.Flag) {
			if flag.Changed && strings.TrimSpace(flag.Value.String()) == "" && len(flag.Annotations[cobra.BashCompOneRequiredFlag]) > 0 {
				empty = flag.Name
			}
		})
		if empty != "" {
			return fmt.Errorf("--%s must not be empty", empty)
		}
		return nil
	}
	return cmd
}

type enumValue struct {
	value   *string
	choices []string
}

func (v *enumValue) String() string { return *v.value }
func (v *enumValue) Type() string   { return "string" }
func (v *enumValue) Set(value string) error {
	for _, choice := range v.choices {
		if strings.EqualFold(value, choice) {
			*v.value = choice
			return nil
		}
	}
	return fmt.Errorf("must be one of %s", strings.Join(v.choices, ", "))
}

func Enum(cmd *cobra.Command, value *string, name, fallback, usage string, choices ...string) {
	*value = fallback
	cmd.Flags().Var(&enumValue{value, choices}, name, usage)
	if err := cmd.RegisterFlagCompletionFunc(name, cobra.FixedCompletions(choices, cobra.ShellCompDirectiveNoFileComp)); err != nil {
		panic(err)
	}
}

func Files(cmd *cobra.Command, names ...string) {
	for _, name := range names {
		if err := cmd.RegisterFlagCompletionFunc(name, func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveDefault
		}); err != nil {
			panic(err)
		}
	}
}

func Required(cmd *cobra.Command, names ...string) {
	for _, name := range names {
		if err := cmd.MarkFlagRequired(name); err != nil {
			panic(err)
		}
	}
}
