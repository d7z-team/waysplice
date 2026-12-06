package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCLIQuickstart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the walkthrough uses a POSIX Bash environment")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("Bash is required for the walkthrough")
	}
	exe, env := cliExecutable(t)
	text, err := os.ReadFile(filepath.Join("..", "..", "docs", "quickstart.md"))
	require.NoError(t, err)
	preparation, _, ok := strings.Cut(string(text), "\n## 5.")
	require.True(t, ok)
	blocks := regexp.MustCompile("(?s)```(sh|yaml)\\n(.*?)\\n```").FindAllStringSubmatch(preparation, -1)
	var script strings.Builder
	script.WriteString("set -eu\n")
	names := []string{"alice", "bob"}
	configs := 0
	for _, block := range blocks {
		if block[1] == "sh" {
			script.WriteString(block[2] + "\n")
			continue
		}
		require.Less(t, configs, len(names))
		fixture, err := os.ReadFile(filepath.Join("..", "..", "examples", "config", "quickstart", names[configs]+".yml"))
		require.NoError(t, err)
		require.Equal(t, strings.TrimSpace(string(fixture)), strings.TrimSpace(block[2]))
		fmt.Fprintf(&script, "cat > %s/node.yml <<'QUICKSTART_CONFIG'\n%s\nQUICKSTART_CONFIG\n", names[configs], block[2])
		configs++
	}
	require.Equal(t, 2, configs)
	base := t.TempDir()
	setup := exec.CommandContext(t.Context(), bash, "-c", script.String())
	setup.Env, setup.Dir = env, base
	output, err := setup.CombinedOutput()
	require.NoError(t, err, "%s", output)
	lab := filepath.Join(base, "waysplice-demo")
	server := httptest.NewServer(http.FileServer(http.Dir(filepath.Join(lab, "www"))))
	t.Cleanup(server.Close)
	// Cleanup sends SIGINT after the test context has already been canceled.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	start := func(name string) string {
		t.Helper()
		logPath := filepath.Join(lab, name+".log")
		log, err := os.Create(logPath)
		require.NoError(t, err)
		child := exec.CommandContext(ctx, exe, "serve", "--config", filepath.Join(lab, name, "node.yml"))
		child.Env, child.Stderr = env, log
		require.NoError(t, child.Start())
		done := make(chan error, 1)
		go func() { done <- child.Wait() }()
		t.Cleanup(func() {
			_ = child.Process.Signal(os.Interrupt)
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				_ = child.Process.Kill()
				t.Errorf("CLI did not stop after SIGINT: %v", <-done)
			}
			require.NoError(t, log.Close())
		})
		return logPath
	}
	// Ephemeral underlay and host ports isolate concurrent test runs.
	alicePath := filepath.Join(lab, "alice", "node.yml")
	alice, err := os.ReadFile(alicePath)
	require.NoError(t, err)
	aliceText := strings.ReplaceAll(string(alice), "127.0.0.1:18080", strings.TrimPrefix(server.URL, "http://"))
	aliceText = strings.ReplaceAll(aliceText, "127.0.0.1:4242", "127.0.0.1:0")
	require.NoError(t, os.WriteFile(alicePath, []byte(aliceText), 0o600))
	aliceLog := start("alice")
	var address string
	require.Eventually(t, func() bool {
		data, _ := os.ReadFile(aliceLog)
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			if strings.HasPrefix(scanner.Text(), "transport udp ") {
				address = strings.TrimPrefix(scanner.Text(), "transport udp ")
			}
		}
		return address != "" && strings.Contains(string(data), "ready ")
	}, 5*time.Second, 10*time.Millisecond)
	bobPath := filepath.Join(lab, "bob", "node.yml")
	bob, err := os.ReadFile(bobPath)
	require.NoError(t, err)
	bobText := strings.ReplaceAll(string(bob), "127.0.0.1:4242", address)
	bobText = strings.ReplaceAll(bobText, "127.0.0.1:28080", "127.0.0.1:0")
	require.NoError(t, os.WriteFile(bobPath, []byte(bobText), 0o600))
	bobLog := start("bob")
	client := &http.Client{Timeout: 2 * time.Second}
	require.Eventually(t, func() bool {
		data, _ := os.ReadFile(bobLog)
		for _, line := range strings.Split(string(data), "\n") {
			if !strings.HasPrefix(line, "forward tcp ") {
				continue
			}
			fields := strings.Fields(line)
			response, err := client.Get("http://" + fields[2] + "/")
			if err != nil {
				return false
			}
			body, err := io.ReadAll(response.Body)
			_ = response.Body.Close()
			return err == nil && response.StatusCode == http.StatusOK && string(body) == "hello\n"
		}
		return false
	}, 10*time.Second, 20*time.Millisecond)
}
