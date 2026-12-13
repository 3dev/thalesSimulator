package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/3dev/thalesSimulator/api/tcp"
	"github.com/3dev/thalesSimulator/config"
)

// customPairs is a syntactically valid non-test LMK used where tests need one.
var customPairs = strings.TrimSuffix(strings.Repeat(`"0123456789ABCDEFFEDCBA9876543210",`, 20), ",")

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

// cli runs the command tree and returns exit code, stdout and stderr.
func cli(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := execute(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// startServe runs "serve" in the background and waits until it accepts
// connections. The returned function stops it and checks it exited cleanly.
func startServe(t *testing.T, cfgPath string, extra ...string) (addr string, stop func()) {
	t.Helper()
	addr = freeAddr(t)
	root := newRootCmd()
	root.SetArgs(append([]string{"serve", "-c", cfgPath, "--addr", addr, "--log-level", "error"}, extra...))
	root.SetOut(&bytes.Buffer{})
	root.SetErr(&bytes.Buffer{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- root.ExecuteContext(ctx) }()
	require.Eventually(t, func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			_ = c.Close()
		}
		return err == nil
	}, 3*time.Second, 20*time.Millisecond)
	return addr, func() {
		cancel()
		select {
		case err := <-done:
			assert.NoError(t, err)
		case <-time.After(10 * time.Second):
			t.Fatal("serve did not stop")
		}
	}
}

func TestServeAnswersNC(t *testing.T) {
	cfg := writeConfig(t, fmt.Sprintf("lmk:\n  old_pairs: [%s]\n", customPairs))
	addr, stop := startServe(t, cfg)
	defer stop()

	conn, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, tcp.WriteFrame(conn, []byte("1234NC")))
	resp, err := tcp.ReadFrame(conn)
	require.NoError(t, err)
	assert.Equal(t, "1234ND0026860474449124220001-SIM0", string(resp))
}

func TestServeWithTelemetryEnabled(t *testing.T) {
	cfg := writeConfig(t, "telemetry:\n  enabled: true\n  endpoint: \"127.0.0.1:1\"\n")
	_, stop := startServe(t, cfg)
	stop()
}

func TestServeErrors(t *testing.T) {
	bad := strings.TrimSuffix(strings.Repeat(`"ZZ",`, 20), ",")
	tests := []struct {
		name string
		args []string
	}{
		{"bad lmk hex", []string{"-c", writeConfig(t, "lmk:\n  pairs: ["+bad+"]\n")}},
		{"bad old lmk hex", []string{"-c", writeConfig(t, "lmk:\n  old_pairs: ["+bad+"]\n")}},
		{"bad key block lmk hex", []string{"-c", writeConfig(t, "lmk:\n  keyblock_aes: "+strings.Repeat("Z", 64)+"\n")}},
		{"bad addr", []string{"-c", writeConfig(t, "log:\n  level: error\n"), "--addr", "256.1.1.1:bad"}},
		{"missing config", []string{"-c", filepath.Join(t.TempDir(), "missing.yaml")}},
		{"unexpected arg", []string{"extra"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := cli(append([]string{"serve"}, tc.args...)...)
			assert.Equal(t, 1, code)
			assert.Contains(t, stderr, "Error:")
		})
	}
}

func TestSend(t *testing.T) {
	addr, stop := startServe(t, writeConfig(t, ""))
	defer stop()

	tests := []struct {
		name string
		args []string
		want []string
	}{
		{"NC with trailer", []string{"--header", "1234", "--trailer", "T1", "NC"},
			[]string{"request:  hex 313233344E431954", "code:     ND", "error:    00 (no error)",
				"data:     26860474449124220001-SIM0", "trailer:  T1"}},
		{"hex command", []string{"--hex", "4e43"}, []string{"code:     ND", "error:    00"}},
		{"unknown command", []string{"ZZ"}, []string{"error:    68 (command disabled or not supported)"}},
		{"invalid input", []string{"KA00"}, []string{"error:    15 (invalid input data)"}},
		{"print: two responses", []string{"OAC123456789012NAME"},
			[]string{"code:     OB", "error:    00", "code:     OZ", "error:    16"}},
		{"print: one response on error", []string{"OAX"}, []string{"code:     OB", "error:    15"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out, stderr := cli(append([]string{"send", "--addr", addr}, tc.args...)...)
			require.Equal(t, 0, code, stderr)
			for _, w := range tc.want {
				assert.Contains(t, out, w)
			}
		})
	}
}

func TestSendErrors(t *testing.T) {
	addr, stop := startServe(t, writeConfig(t, ""))
	defer stop()

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"bad hex", []string{"--addr", addr, "--hex", "zz"}, "decode hex command"},
		{"too short", []string{"--addr", addr, "N"}, "2-character command code"},
		{"no server", []string{"--addr", freeAddr(t), "--timeout", "500ms", "NC"}, "connect to"},
		// A 2-character header against a 4-character server: the server sees
		// a frame shorter than its header and drops it, so the client times out.
		{"dropped frame", []string{"--addr", addr, "--header", "", "--timeout", "300ms", "NC"}, "read response"},
		{"missing arg", nil, "accepts 1 arg"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := cli(append([]string{"send"}, tc.args...)...)
			assert.Equal(t, 1, code)
			assert.Contains(t, stderr, tc.want)
		})
	}
}

func TestPrintResponseHelpers(t *testing.T) {
	var out bytes.Buffer
	assert.Error(t, printResponse(&out, []byte("NC"), []byte("00ND"), 4))
	assert.Equal(t, "see the command's documentation", describeError("99"))
	assert.Equal(t, "no error", describeError("00"))
	assert.Equal(t, "invalid key type code, or a command-specific error", describeError("04"))
	assert.Equal(t, "NC", printable([]byte("NC")))
	assert.Equal(t, "hex 0102", printable([]byte{1, 2}))
}

func TestCommandsListing(t *testing.T) {
	code, out, _ := cli("commands")
	require.Equal(t, 0, code)
	assert.Contains(t, out, "CODE")
	assert.Regexp(t, `(?m)^KQ\s+KR\s+verify EMV ARQC`, out)
	assert.Regexp(t, `(?m)^G0\s+G1\s+translate PIN from 3DES or AES DUKPT`, out)
	assert.Regexp(t, `(?m)^M4\s+M5\s+translate data`, out)
}

// TestCommandDescriptionsMatchService keeps the CLI's description table in
// step with the service's handler table in both directions.
func TestCommandDescriptionsMatchService(t *testing.T) {
	supported := supportedCommands()
	for _, c := range supported {
		assert.Contains(t, commandDescriptions, c, "handler %s has no CLI description", c)
	}
	assert.Len(t, commandDescriptions, len(supported), "description for a command the service does not handle")
}

func TestConfigShowRedactsLMK(t *testing.T) {
	tests := []struct {
		name, yaml, pairs, old string
	}{
		{"test lmk", "", "standard test LMK", "not set"},
		{"custom lmk", fmt.Sprintf("lmk:\n  pairs: [%s]\n  old_pairs: [%s]\n", customPairs, customPairs),
			"custom (20 pairs, redacted)", "custom (20 pairs, redacted)"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, out, stderr := cli("config", "show", "-c", writeConfig(t, tc.yaml))
			require.Equal(t, 0, code, stderr)
			assert.NotContains(t, out, "0123456789ABCDEF")
			assert.NotContains(t, out, config.TestLMK[0])
			var got map[string]map[string]any
			require.NoError(t, json.Unmarshal([]byte(out), &got))
			assert.Equal(t, tc.pairs, got["lmk"]["pairs"])
			assert.Equal(t, tc.old, got["lmk"]["old_pairs"])
			assert.Equal(t, "standard test key block LMK", got["lmk"]["keyblock_aes"])
			assert.NotContains(t, out, config.TestKeyBlockLMKAES)
			assert.Equal(t, ":1500", got["server"]["addr"])
			assert.Equal(t, "5m0s", got["server"]["idle_timeout"])
		})
	}
	code, _, _ := cli("config", "show", "-c", filepath.Join(t.TempDir(), "missing.yaml"))
	assert.Equal(t, 1, code)
}

func TestConfigValidate(t *testing.T) {
	code, out, _ := cli("config", "validate", "-c", writeConfig(t, ""))
	require.Equal(t, 0, code)
	assert.Contains(t, out, "LMK check value: 268604 (standard test LMK)")
	assert.Contains(t, out, "old LMK loaded:  false")
	assert.Contains(t, out, "key block LMKs:  2")

	bad := strings.TrimSuffix(strings.Repeat(`"ZZ",`, 20), ",")
	for _, yaml := range []string{"lmk:\n  pairs: [" + bad + "]\n", "server:\n  header_length: 999\n"} {
		code, _, stderr := cli("config", "validate", "-c", writeConfig(t, yaml))
		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, "Error:")
	}
}

func TestVersionAndHelp(t *testing.T) {
	code, out, _ := cli("version")
	require.Equal(t, 0, code)
	assert.Contains(t, out, "thalesSimulator dev")
	assert.Contains(t, out, "go:")

	code, out, _ = cli()
	require.Equal(t, 0, code)
	for _, sub := range []string{"serve", "send", "commands", "config", "version"} {
		assert.Contains(t, out, sub)
	}
	code, _, _ = cli("no-such-command")
	assert.Equal(t, 1, code)
}

func TestBadCheckValueIsAnErrorNotAPanic(t *testing.T) {
	cfg := writeConfig(t, "lmk:\n  check_value: \"12\"\n")
	for _, args := range [][]string{{"serve", "-c", cfg}, {"config", "validate", "-c", cfg}} {
		code, _, stderr := cli(args...)
		assert.Equal(t, 1, code)
		assert.Contains(t, stderr, "check value must be 16 hex characters")
	}
}

func TestKeyBlockLabel(t *testing.T) {
	assert.Equal(t, "not loaded", keyBlockLabel("", config.TestKeyBlockLMKAES))
	assert.Equal(t, "custom (redacted)", keyBlockLabel(strings.Repeat("A", 64), config.TestKeyBlockLMKAES))
}

func TestTestLMKIDs(t *testing.T) {
	cfg := &config.Config{}
	cfg.LMK.KeyBlockDES = config.TestKeyBlockLMKDES
	cfg.LMK.KeyBlockAES = strings.Repeat("0", 64)
	assert.Equal(t, []string{"00", "01"}, testLMKIDs(cfg, config.TestLMKCheckValue))
	cfg.LMK.KeyBlockDES = ""
	assert.Empty(t, testLMKIDs(cfg, "0000000000000000"))
}
