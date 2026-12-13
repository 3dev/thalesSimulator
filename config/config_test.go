package config

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

func writeYAML(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(p, []byte(body), 0o600))
	return p
}

func TestLoadDefaults(t *testing.T) {
	t.Chdir(t.TempDir())
	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, ":1500", cfg.Server.Addr)
	assert.Equal(t, 64, cfg.Server.MaxConnections)
	assert.Equal(t, 4, cfg.Server.HeaderLength)
	assert.Equal(t, TestLMK, cfg.LMK.Pairs)
	assert.Equal(t, TestLMKCheckValue, cfg.LMK.CheckValue)
	assert.True(t, cfg.HSM.DoubleLengthZMK)
	assert.Equal(t, 4, cfg.HSM.PINLength)
	assert.Empty(t, cfg.HSM.PrinterDir)
	assert.False(t, cfg.HSM.ClearPINs)
	assert.Equal(t, "S", cfg.HSM.UserStorageBlock)
	assert.Equal(t, TestKeyBlockLMKDES, cfg.LMK.KeyBlockDES)
	assert.Equal(t, TestKeyBlockLMKAES, cfg.LMK.KeyBlockAES)
}

func TestLoadKeyBlockLMKEnv(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("HSM_LMK_KEYBLOCK_DES", "none")
	t.Setenv("HSM_LMK_KEYBLOCK_AES", strings.Repeat("ab", 32))
	cfg, err := Load("")
	require.NoError(t, err)
	assert.Empty(t, cfg.LMK.KeyBlockDES)
	assert.Equal(t, strings.Repeat("AB", 32), cfg.LMK.KeyBlockAES)

	t.Setenv("HSM_LMK_KEYBLOCK_AES", "00")
	_, err = Load("")
	assert.ErrorContains(t, err, "keyblock_aes")
	t.Setenv("HSM_LMK_KEYBLOCK_AES", "None")
	t.Setenv("HSM_LMK_KEYBLOCK_DES", "00")
	_, err = Load("")
	assert.ErrorContains(t, err, "keyblock_des")
}

func TestLoadRepoConfigFile(t *testing.T) {
	cfg, err := Load("config.yaml")
	require.NoError(t, err)
	assert.Equal(t, "json", cfg.Log.Format)
	assert.Len(t, cfg.LMK.Pairs, 20)
}

func TestLoadEnvOverrides(t *testing.T) {
	t.Chdir(t.TempDir())
	pairs := strings.Repeat("0123456789ABCDEFFEDCBA9876543210,", 20)
	t.Setenv("HSM_SERVER_ADDR", ":9998")
	t.Setenv("HSM_SERVER_HEADER_LENGTH", "8")
	t.Setenv("HSM_LMK_PAIRS", pairs)
	t.Setenv("HSM_LMK_OLD_PAIRS", pairs)
	cfg, err := Load("")
	require.NoError(t, err)
	assert.Equal(t, ":9998", cfg.Server.Addr)
	assert.Equal(t, 8, cfg.Server.HeaderLength)
	assert.Len(t, cfg.LMK.Pairs, 20)
	assert.Len(t, cfg.LMK.OldPairs, 20)
	assert.Empty(t, cfg.LMK.CheckValue)
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name, yaml string
	}{
		{"bad header", "server:\n  header_length: 300\n"},
		{"bad conns", "server:\n  max_connections: 0\n"},
		{"short PIN length", "hsm:\n  pin_length: 3\n"},
		{"long PIN length", "hsm:\n  pin_length: 13\n"},
		{"user storage block", "hsm:\n  user_storage_block: X\n"},
		{"bad lmk", "lmk:\n  pairs: [\"00\"]\n"},
		{"bad old lmk", "lmk:\n  old_pairs: [\"00\"]\n"},
		{"bad yaml", "server: [\n"},
		{"bad type", "server:\n  max_connections: lots\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Load(writeYAML(t, tc.yaml))
			assert.Error(t, err)
		})
	}
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	assert.Error(t, err)
}

func TestNewLogger(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(LogConfig{Level: "debug", Format: "json"}, &buf).With("svc", "hsm").WithGroup("g")
	tp := sdktrace.NewTracerProvider()
	ctx, span := tp.Tracer("t").Start(context.Background(), "op")
	log.DebugContext(ctx, "hello", "k", "v")
	span.End()
	var rec map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &rec))
	assert.Equal(t, "hello", rec["msg"])
	assert.Contains(t, buf.String(), "trace_id")

	buf.Reset()
	NewLogger(LogConfig{Level: "warn", Format: "text"}, &buf).Info("hidden")
	assert.Empty(t, buf.String())

	levels := map[string]slog.Level{"debug": slog.LevelDebug, "warning": slog.LevelWarn, "error": slog.LevelError, "x": slog.LevelInfo}
	for in, want := range levels {
		assert.Equal(t, want, parseLevel(in))
	}
}

func TestSetupTelemetry(t *testing.T) {
	shutdown, err := SetupTelemetry(context.Background(), TelemetryConfig{Enabled: false})
	require.NoError(t, err)
	assert.NoError(t, shutdown(context.Background()))

	shutdown, err = SetupTelemetry(context.Background(), TelemetryConfig{
		Enabled: true, Endpoint: "127.0.0.1:1", Insecure: true, ServiceName: "test",
	})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_ = shutdown(ctx)
}
