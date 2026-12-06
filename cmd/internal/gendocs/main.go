// Command gendocs generates distributable CLI resources on the build host.
package main

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"gopkg.d7z.net/waysplice/cmd/internal/cli"

	"github.com/spf13/cobra"
	"github.com/spf13/cobra/doc"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: gendocs OUTPUT_DIR VERSION")
		os.Exit(1)
	}
	if err := generate(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func generate(dir, version string) error {
	epoch := int64(0)
	if text := os.Getenv("SOURCE_DATE_EPOCH"); text != "" {
		var err error
		epoch, err = strconv.ParseInt(text, 10, 64)
		if err != nil {
			return fmt.Errorf("SOURCE_DATE_EPOCH: %w", err)
		}
	}
	for _, subdir := range []string{"completions", "man"} {
		path := filepath.Join(dir, subdir)
		if err := os.RemoveAll(path); err != nil {
			return err
		}
		if err := os.MkdirAll(path, 0o755); err != nil {
			return err
		}
	}
	root := cli.New(version)
	root.InitDefaultCompletionCmd()
	for _, spec := range []struct {
		name     string
		generate func(io.Writer) error
	}{
		{"waysplice.bash", func(out io.Writer) error { return root.GenBashCompletionV2(out, true) }},
		{"_waysplice", root.GenZshCompletion},
		{"waysplice.fish", func(out io.Writer) error { return root.GenFishCompletion(out, true) }},
		{"waysplice.ps1", root.GenPowerShellCompletionWithDesc},
	} {
		var script bytes.Buffer
		if err := spec.generate(&script); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, "completions", spec.name), script.Bytes(), 0o644); err != nil {
			return err
		}
	}
	commands := []*cobra.Command{root}
	for i := 0; i < len(commands); i++ {
		commands[i].DisableAutoGenTag = true
		commands = append(commands, commands[i].Commands()...)
	}
	stamp := time.Unix(epoch, 0).UTC()
	if err := doc.GenManTree(root, &doc.GenManHeader{Section: "1", Date: &stamp, Source: "Waysplice " + version, Manual: "Waysplice CLI"}, filepath.Join(dir, "man")); err != nil {
		return err
	}
	manDir := filepath.Join(dir, "man")
	pages, err := os.ReadDir(manDir)
	if err != nil {
		return err
	}
	for _, entry := range pages {
		page := filepath.Join(manDir, entry.Name())
		data, err := os.ReadFile(page)
		if err != nil {
			return err
		}
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		if _, err := writer.Write(data); err != nil {
			return err
		}
		if err := writer.Close(); err != nil {
			return err
		}
		if err := os.WriteFile(page+".gz", compressed.Bytes(), 0o644); err != nil {
			return err
		}
		if err := os.Remove(page); err != nil {
			return err
		}
	}
	return nil
}
