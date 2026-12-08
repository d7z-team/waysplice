package pki

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"gopkg.d7z.net/waysplice/pki/issuer"

	"github.com/stretchr/testify/require"
)

func TestKeygenPasswordInputs(t *testing.T) {
	for _, test := range []struct {
		name, input, password string
		flags                 []string
	}{
		{name: "literal", password: " secret\r\n", flags: []string{"--password", " secret\r\n"}},
		{name: "pipe", input: " secret \r\n", password: " secret ", flags: []string{"--password-stdin"}},
		{name: "empty literal", flags: []string{"--password", ""}},
		{name: "empty file path", flags: []string{"--password-file", ""}},
		{name: "empty pipe", input: "\r\n", flags: []string{"--password-stdin"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			args := append([]string{"keygen", "--out", "key.pem"}, test.flags...)
			err := execute(t.Context(), args, strings.NewReader(test.input), io.Discard, io.Discard)
			if test.password == "" {
				require.Error(t, err)
				require.NoFileExists(t, "key.pem")
				return
			}
			require.NoError(t, err)
			data, err := os.ReadFile("key.pem")
			require.NoError(t, err)
			require.Contains(t, string(data), "BEGIN ENCRYPTED PRIVATE KEY")
			_, err = issuer.ParseKey(data, test.password)
			require.NoError(t, err)
		})
	}
}

func TestPasswordStdinRequiresCSRFile(t *testing.T) {
	t.Chdir(t.TempDir())
	input := strings.NewReader("unconsumed password")
	args := []string{"issue", "node", "--ca", "root.pem", "--ca-key", "root.key", "--password-stdin", "--approved-key", strings.Repeat("1", 64), "--state", "state", "--out", "node.pem"}
	err := execute(t.Context(), args, input, io.Discard, io.Discard)
	require.ErrorContains(t, err, "--password-stdin requires --in FILE")
	require.Equal(t, len("unconsumed password"), input.Len())
	require.NoDirExists(t, "state")
	require.NoFileExists(t, "node.pem")
}

func TestPasswordInputCancellation(t *testing.T) {
	t.Chdir(t.TempDir())
	input, writer := io.Pipe()
	t.Cleanup(func() {
		require.NoError(t, input.Close())
		require.NoError(t, writer.Close())
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- execute(ctx, []string{"keygen", "--password-stdin", "--out", "key.pem"}, input, io.Discard, io.Discard)
	}()
	wrote := make(chan error, 1)
	go func() {
		_, err := writer.Write([]byte("partial password"))
		wrote <- err
	}()
	select {
	case err := <-wrote:
		require.NoError(t, err)
	case err := <-done:
		t.Fatalf("command returned before reading stdin: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("command did not read stdin")
	}
	cancel()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("password input did not cancel")
	}
	require.NoFileExists(t, "key.pem")
}
