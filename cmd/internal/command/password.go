package command

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	"gopkg.d7z.net/waysplice/internal/keyfile"
	"gopkg.d7z.net/waysplice/internal/limits"
	"gopkg.d7z.net/waysplice/pki"

	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// PasswordInput binds mutually exclusive PKCS#8 password sources.
type PasswordInput struct {
	literal string
	file    string
	Stdin   bool
}

func (p *PasswordInput) Bind(cmd *cobra.Command) {
	flags := cmd.Flags()
	flags.StringVar(&p.literal, "password", "", "PKCS#8 key password")
	flags.StringVar(&p.file, "password-file", "", "PKCS#8 key password file")
	flags.BoolVar(&p.Stdin, "password-stdin", false, "read key password from stdin; hide terminal input")
	cmd.MarkFlagsMutuallyExclusive("password", "password-file", "password-stdin")
	Files(cmd, "password-file")
}

func (p *PasswordInput) Read(cmd *cobra.Command, confirm bool) (password string, err error) {
	switch {
	case cmd.Flags().Changed("password"):
		if p.literal == "" {
			return "", errors.New("--password must not be empty")
		}
		return p.literal, nil
	case cmd.Flags().Changed("password-file"):
		data, err := os.ReadFile(p.file)
		if err != nil {
			return "", err
		}
		defer clear(data)
		value := strings.TrimRight(string(data), "\r\n")
		if value == "" {
			return "", errors.New("password file must not be empty")
		}
		return value, nil
	case !p.Stdin:
		return "", nil
	}

	ctx := cmd.Context()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	input, output := cmd.InOrStdin(), cmd.ErrOrStderr()
	var terminal *term.Terminal
	if file, ok := input.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		fd := int(file.Fd())
		// Set terminal mode before starting the read so cancellation can always restore it.
		state, err := term.MakeRaw(fd)
		if err != nil {
			return "", err
		}
		defer func() {
			if restoreErr := term.Restore(fd, state); restoreErr != nil {
				err = fmt.Errorf("restore terminal: %w", restoreErr)
			}
		}()
		terminal = term.NewTerminal(struct {
			io.Reader
			io.Writer
		}{input, output}, "")
	}
	type result struct {
		password string
		err      error
	}
	done := make(chan result, 1)
	go func() {
		var value string
		var readErr error
		if terminal == nil {
			var data []byte
			data, readErr = io.ReadAll(input)
			defer clear(data)
			value = strings.TrimRight(string(data), "\r\n")
		} else {
			value, readErr = terminal.ReadPassword("Password: ")
			if readErr == nil && value != "" && confirm && ctx.Err() == nil {
				var repeated string
				repeated, readErr = terminal.ReadPassword("Confirm password: ")
				if readErr == nil && repeated != value {
					readErr = errors.New("passwords do not match")
				}
			}
			if errors.Is(readErr, io.EOF) {
				readErr = context.Canceled
			}
		}
		if readErr == nil && value == "" {
			readErr = errors.New("password must not be empty")
		}
		done <- result{value, readErr}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case read := <-done:
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return read.password, read.err
	}
}

// NodeKeyPassword rereads a password file after rotation. Interactive and
// piped input can only be consumed once across reloads and interface retries.
func (p PasswordInput) NodeKeyPassword(cmd *cobra.Command) func() (string, error) {
	if cmd.Flags().Changed("password-file") {
		return func() (string, error) { return p.Read(cmd, false) }
	}
	return sync.OnceValues(func() (string, error) {
		if !cmd.Flags().Changed("password") && !p.Stdin {
			input, ok := cmd.InOrStdin().(*os.File)
			if !ok || !term.IsTerminal(int(input.Fd())) {
				return "", errors.New("encrypted node key requires --password-file or --password-stdin")
			}
			p.Stdin = true
		}
		return p.Read(cmd, false)
	})
}

func (p *PasswordInput) ReadKey(cmd *cobra.Command, path string) (crypto.Signer, error) {
	data, err := limits.KeyFile.ReadFile(path)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	password, err := p.Read(cmd, false)
	if err != nil {
		return nil, err
	}
	if password == "" && keyfile.Encrypted(data) {
		return nil, errors.New("encrypted private key requires --password, --password-file or --password-stdin")
	}
	return pki.ParseKeyPEM(data, password)
}
