package main

import (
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
		require.YAMLEq(t, string(fixture), block[2])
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
	// Use ephemeral ports in both deployments and read the actual bindings.
	start := func(name, binding string, replacements ...string) string {
		t.Helper()
		config := filepath.Join(lab, name, "node.yml")
		data, err := os.ReadFile(config)
		require.NoError(t, err)
		text := strings.NewReplacer(replacements...).Replace(string(data))
		require.NoError(t, os.WriteFile(config, []byte(text), 0o600))
		output := startCLINode(t, exe, env, config)
		var address string
		require.Eventually(t, func() bool {
			log := output()
			if !strings.Contains(log, "ready ") {
				return false
			}
			for line := range strings.SplitSeq(log, "\n") {
				if value, ok := strings.CutPrefix(line, binding); ok {
					address, _, _ = strings.Cut(value, " ")
					return address != ""
				}
			}
			return false
		}, 5*time.Second, 10*time.Millisecond)
		return address
	}
	alice := start("alice", "transport udp ", "127.0.0.1:18080", strings.TrimPrefix(server.URL, "http://"), "127.0.0.1:4242", "127.0.0.1:0")
	bob := start("bob", "forward tcp ", "127.0.0.1:4242", alice, "127.0.0.1:28080", "127.0.0.1:0")
	client := &http.Client{Timeout: 2 * time.Second}
	require.Eventually(t, func() bool {
		response, err := client.Get("http://" + bob + "/")
		if err != nil {
			return false
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		return err == nil && response.StatusCode == http.StatusOK && string(body) == "hello\n"
	}, 10*time.Second, 20*time.Millisecond)
}
