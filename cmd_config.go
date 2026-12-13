package main

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"github.com/3dev/thalesSimulator/config"
)

func newConfigCmd(root *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Inspect and validate the configuration",
	}
	cmd.AddCommand(
		&cobra.Command{
			Use:   "show",
			Short: "Print the effective configuration (LMK values redacted)",
			Long: `Print the configuration after merging defaults, config.yaml and HSM_*
environment variables, as JSON. LMK pairs are never printed: only whether
the standard test LMK is in use and how many pairs were loaded.`,
			Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				cfg, err := config.Load(root.configPath)
				if err != nil {
					return err
				}
				out, err := json.MarshalIndent(redactedConfig(cfg), "", "  ")
				if err != nil {
					return fmt.Errorf("encode config: %w", err)
				}
				fmt.Fprintln(cmd.OutOrStdout(), string(out))
				return nil
			},
		},
		&cobra.Command{
			Use:   "validate",
			Short: "Load the configuration and LMK and report the LMK check value",
			Long: `Load the configuration exactly as serve would, including parsing the
LMK pairs, and exit non-zero on any problem. Useful as a pre-start check in
deployment scripts.`,
			Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				cfg, err := config.Load(root.configPath)
				if err != nil {
					return err
				}
				lmk, old, err := loadLMKs(cfg)
				if err != nil {
					return err
				}
				kb, err := loadKeyBlockLMKs(cfg)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "configuration OK\nLMK check value: %s (%s)\nold LMK loaded:  %t\nkey block LMKs:  %d\n",
					lmk.CheckValue()[:6], lmkLabel(cfg.LMK.Pairs), old != nil, len(kb))
				return nil
			},
		},
	)
	return cmd
}

// redactedConfig converts the config to a JSON-friendly map with the same
// snake_case keys as config.yaml (the struct only carries mapstructure tags),
// replacing LMK key material with a description. LMKs are the root secret of
// an HSM, so they must not end up in terminal scrollback or CI logs.
func redactedConfig(cfg *config.Config) map[string]any {
	return map[string]any{
		"server": map[string]any{
			"addr":            cfg.Server.Addr,
			"max_connections": cfg.Server.MaxConnections,
			"header_length":   cfg.Server.HeaderLength,
			"idle_timeout":    cfg.Server.IdleTimeout.String(),
		},
		"hsm": map[string]any{
			"double_length_zmk":               cfg.HSM.DoubleLengthZMK,
			"encrypted_decimalisation_tables": cfg.HSM.EncryptedDecTables,
			"firmware":                        cfg.HSM.Firmware,
		},
		"lmk": map[string]any{
			"pairs":        lmkLabel(cfg.LMK.Pairs),
			"check_value":  cfg.LMK.CheckValue,
			"old_pairs":    lmkLabel(cfg.LMK.OldPairs),
			"keyblock_des": keyBlockLabel(cfg.LMK.KeyBlockDES, config.TestKeyBlockLMKDES),
			"keyblock_aes": keyBlockLabel(cfg.LMK.KeyBlockAES, config.TestKeyBlockLMKAES),
		},
		"log": map[string]any{
			"level":  cfg.Log.Level,
			"format": cfg.Log.Format,
		},
		"telemetry": map[string]any{
			"enabled":      cfg.Telemetry.Enabled,
			"endpoint":     cfg.Telemetry.Endpoint,
			"insecure":     cfg.Telemetry.Insecure,
			"service_name": cfg.Telemetry.ServiceName,
		},
	}
}

// keyBlockLabel describes a key block LMK without revealing it.
func keyBlockLabel(key, test string) string {
	switch key {
	case "":
		return "not loaded"
	case test:
		return "standard test key block LMK"
	}
	return "custom (redacted)"
}

// lmkLabel describes an LMK without revealing it.
func lmkLabel(pairs []string) string {
	switch {
	case len(pairs) == 0:
		return "not set"
	case slices.Equal(pairs, config.TestLMK):
		return "standard test LMK"
	default:
		return fmt.Sprintf("custom (%d pairs, redacted)", len(pairs))
	}
}
