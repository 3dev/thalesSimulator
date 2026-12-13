package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/3dev/thalesSimulator/api/tcp"
	"github.com/3dev/thalesSimulator/config"
	"github.com/3dev/thalesSimulator/service"
)

// serveOptions are command-line overrides for the most commonly changed
// settings. Everything else comes from config.yaml / HSM_* variables.
type serveOptions struct {
	addr     string
	logLevel string
}

func newServeCmd(root *rootOptions) *cobra.Command {
	opts := &serveOptions{}
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the HSM simulator on the host command port",
		Long: `Run the simulator until SIGINT or SIGTERM.

Configuration is read from config.yaml and HSM_* environment variables
(e.g. HSM_SERVER_ADDR, HSM_LMK_PAIRS). Flags given here override both.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := config.Load(root.configPath)
			if err != nil {
				return err
			}
			// Only explicitly set flags override; their defaults are empty so
			// they never mask a value from the file or environment.
			if opts.addr != "" {
				cfg.Server.Addr = opts.addr
			}
			if opts.logLevel != "" {
				cfg.Log.Level = opts.logLevel
			}
			// cmd.Context() is the parent context passed to ExecuteContext
			// (Background by default); signals are layered on top here so that
			// only the long-running serve task reacts to Ctrl-C.
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			return run(ctx, cfg)
		},
	}
	cmd.Flags().StringVar(&opts.addr, "addr", "", "listen address, overrides server.addr (e.g. :1500)")
	cmd.Flags().StringVar(&opts.logLevel, "log-level", "", "debug, info, warn or error; overrides log.level")
	return cmd
}

// run wires the layers together and blocks until ctx is cancelled:
// logger -> telemetry -> LMK store(s) -> HSM command service -> TCP server.
func run(ctx context.Context, cfg *config.Config) error {
	// Logs go to stdout as JSON (AGENT.md) so container runtimes collect them.
	slog.SetDefault(config.NewLogger(cfg.Log, os.Stdout))

	shutdown, err := config.SetupTelemetry(ctx, cfg.Telemetry)
	if err != nil {
		return fmt.Errorf("telemetry setup failed: %w", err)
	}
	defer func() {
		// ctx is already cancelled at this point, so flushing the last spans
		// and metrics needs its own bounded context.
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdown(sctx); err != nil {
			slog.Error("telemetry shutdown failed", "error", err)
		}
	}()

	lmk, old, err := loadLMKs(cfg)
	if err != nil {
		return err
	}
	kb, err := loadKeyBlockLMKs(cfg)
	if err != nil {
		return err
	}
	hsm := service.NewHSM(lmk, old, service.Settings{
		DoubleLengthZMK:    cfg.HSM.DoubleLengthZMK,
		EncryptedDecTables: cfg.HSM.EncryptedDecTables,
		FirmwareVersion:    cfg.HSM.Firmware,
		KeyBlockLMKs:       kb,
		PINLength:          cfg.HSM.PINLength,
		PrinterDir:         cfg.HSM.PrinterDir,
		ClearPINs:          cfg.HSM.ClearPINs,
		MaxConnections:     cfg.Server.MaxConnections,
		UserStorageBlock:   cfg.HSM.UserStorageBlock[0],
		TestLMKIDs:         testLMKIDs(cfg, lmk.CheckValue()),
	})
	// Log only the 6-digit check value: it identifies the LMK without
	// revealing anything about the key itself.
	ids := make([]string, 0, len(kb))
	for _, l := range kb {
		ids = append(ids, l.ID())
	}
	slog.Info("LMK loaded", "check_value", lmk.CheckValue()[:6], "key_change_storage", old != nil,
		"key_block_lmk_ids", ids)

	srv := tcp.NewServer(cfg.Server.Addr, cfg.Server.MaxConnections, cfg.Server.IdleTimeout,
		tcp.NewRouter(hsm, cfg.Server.HeaderLength))
	hsm.SetNetwork(srv)
	if err := srv.Serve(ctx); err != nil {
		return fmt.Errorf("server failed: %w", err)
	}
	slog.Info("HSM simulator stopped")
	return nil
}

// testLMKIDs returns the IDs of the loaded LMKs that are the published test
// LMKs, which the health status command reports as test LMKs.
func testLMKIDs(cfg *config.Config, checkValue string) []string {
	var ids []string
	if checkValue == config.TestLMKCheckValue {
		ids = append(ids, service.VariantLMKID)
	}
	for _, c := range []struct {
		id         string
		value, tst string
	}{
		{service.KeyBlockDESID, cfg.LMK.KeyBlockDES, config.TestKeyBlockLMKDES},
		{service.KeyBlockAESID, cfg.LMK.KeyBlockAES, config.TestKeyBlockLMKAES},
	} {
		if c.value != "" && strings.EqualFold(c.value, c.tst) {
			ids = append(ids, c.id)
		}
	}
	return ids
}

// loadKeyBlockLMKs builds the configured key block LMKs: the 3DES one as LMK
// ID 01 and the AES one as LMK ID 02.
func loadKeyBlockLMKs(cfg *config.Config) ([]*service.KeyBlockLMK, error) {
	var out []*service.KeyBlockLMK
	for _, c := range []struct{ id, key string }{
		{service.KeyBlockDESID, cfg.LMK.KeyBlockDES},
		{service.KeyBlockAESID, cfg.LMK.KeyBlockAES},
	} {
		if c.key == "" {
			continue
		}
		l, err := service.NewKeyBlockLMK(c.id, c.key)
		if err != nil {
			return nil, fmt.Errorf("load key block LMK: %w", err)
		}
		out = append(out, l)
	}
	return out, nil
}

// loadLMKs builds the live LMK and, when configured, the "old" LMK held in key
// change storage. old is nil when no old LMK is configured; the old-to-new
// translation commands (AA, AC, KC, GE, AY) then answer error 33.
func loadLMKs(cfg *config.Config) (*service.LMKStore, service.LMKProvider, error) {
	lmk, err := service.NewLMKStore(cfg.LMK.Pairs, cfg.LMK.CheckValue)
	if err != nil {
		return nil, nil, fmt.Errorf("load LMK: %w", err)
	}
	if len(cfg.LMK.OldPairs) == 0 {
		// Return an untyped nil, not a nil *LMKStore wrapped in the interface,
		// so the service's "old != nil" check works.
		return lmk, nil, nil
	}
	old, err := service.NewLMKStore(cfg.LMK.OldPairs, "")
	if err != nil {
		return nil, nil, fmt.Errorf("load old LMK: %w", err)
	}
	return lmk, old, nil
}
