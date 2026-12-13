// Package config loads the simulator configuration with Viper from
// config/config.yaml and HSM_* environment variables. It also builds the
// process-wide slog logger and OpenTelemetry providers.
//
// Precedence, highest first: environment variable, YAML file, built-in default.
package config

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// Config is the complete simulator configuration.
type Config struct {
	Server    ServerConfig    `mapstructure:"server"`
	HSM       HSMConfig       `mapstructure:"hsm"`
	LMK       LMKConfig       `mapstructure:"lmk"`
	Log       LogConfig       `mapstructure:"log"`
	Telemetry TelemetryConfig `mapstructure:"telemetry"`
}

// ServerConfig configures the TCP host port.
type ServerConfig struct {
	Addr           string        `mapstructure:"addr"`
	MaxConnections int           `mapstructure:"max_connections"` // concurrent host connections
	HeaderLength   int           `mapstructure:"header_length"`   // message header length m
	IdleTimeout    time.Duration `mapstructure:"idle_timeout"`    // 0 = never close idle connections
}

// HSMConfig holds HSM security settings.
type HSMConfig struct {
	DoubleLengthZMK bool `mapstructure:"double_length_zmk"` // untagged ZMK fields are 32H (console CS setting)
	// EncryptedDecTables: DA/EA decimalisation tables are 16H encrypted under
	// the LMK (true, default, as on a real HSM) or 16N plaintext (false).
	EncryptedDecTables bool   `mapstructure:"encrypted_decimalisation_tables"`
	Firmware           string `mapstructure:"firmware"` // version reported by NC
	// PINLength is the longest PIN the LMK-encrypted PIN format holds (4..12);
	// an LMK-encrypted PIN is PINLength+1 digits.
	PINLength int `mapstructure:"pin_length"`
	// UserStorageBlock is the user storage block size: S, D or T (fixed
	// blocks of 16, 32 or 48 hex characters) or V (variable length).
	UserStorageBlock string `mapstructure:"user_storage_block"`
	// PrinterDir is where PIN mailers are written; empty means no printer
	// (the print commands then return 16).
	PrinterDir string `mapstructure:"printer_dir"`
	// ClearPINs enables BA and NG, which handle clear PINs (off by default,
	// as on a real HSM).
	ClearPINs bool `mapstructure:"clear_pins"`
}

// LMKConfig holds the Variant LMK and the key block LMKs. Real LMK values
// must be supplied through environment variables (HSM_LMK_PAIRS,
// HSM_LMK_OLD_PAIRS, HSM_LMK_KEYBLOCK_DES, HSM_LMK_KEYBLOCK_AES), never in
// the YAML file.
//
// The LMK protects every key the simulator issues, so it is a secret: a YAML
// file is easily committed or copied into an image, while environment
// variables come from the deployment's secret store. Only the public Test LMK
// is built in.
type LMKConfig struct {
	Pairs      []string `mapstructure:"pairs"`       // 20 pairs of 32H, LMK pair 00-01 first
	CheckValue string   `mapstructure:"check_value"` // 16H value reported by NC
	OldPairs   []string `mapstructure:"old_pairs"`   // key change storage; empty or 20 pairs
	// KeyBlockDES is the 3DES key block LMK (48H, LMK ID 01) and
	// KeyBlockAES the AES one (64H, LMK ID 02); "none" means not loaded.
	KeyBlockDES string `mapstructure:"keyblock_des"`
	KeyBlockAES string `mapstructure:"keyblock_aes"`
}

// LogConfig configures slog.
type LogConfig struct {
	Level  string `mapstructure:"level"`  // debug | info | warn | error; anything else means info
	Format string `mapstructure:"format"` // json (default) | text
}

// TelemetryConfig configures OTLP export.
type TelemetryConfig struct {
	Enabled     bool   `mapstructure:"enabled"`
	Endpoint    string `mapstructure:"endpoint"`     // OTLP gRPC collector, host:port
	Insecure    bool   `mapstructure:"insecure"`     // plaintext gRPC, no TLS
	ServiceName string `mapstructure:"service_name"` // OTel service.name resource attribute
}

// TestLMK is the widely published double-length variant test LMK.
// Its value is public, so it is safe to ship as the
// default; never use it for real keys.
var TestLMK = []string{
	"01010101010101017902CD1FD36EF8BA", "20202020202020203131313131313131",
	"40404040404040405151515151515151", "61616161616161617070707070707070",
	"80808080808080809191919191919191", "A1A1A1A1A1A1A1A1B0B0B0B0B0B0B0B0",
	"C1C1010101010101D0D0010101010101", "E0E0010101010101F1F1010101010101",
	"1C587F1C13924FEF0101010101010101", "01010101010101010101010101010101",
	"02020202020202020404040404040404", "07070707070707071010101010101010",
	"13131313131313131515151515151515", "16161616161616161919191919191919",
	"1A1A1A1A1A1A1A1A1C1C1C1C1C1C1C1C", "23232323232323232525252525252525",
	"26262626262626262929292929292929", "2A2A2A2A2A2A2A2A2C2C2C2C2C2C2C2C",
	"2F2F2F2F2F2F2F2F3131313131313131", "01010101010101010101010101010101",
}

// Published test key block LMKs, safe to ship as defaults for the same
// reason as TestLMK.
const (
	TestKeyBlockLMKDES = "0123456789ABCDEF8080808080808080FEDCBA9876543210"
	TestKeyBlockLMKAES = "9B71333A13F9FAE72F9D0E2DAB4AD6784718012F9244033F3F26A2DE0C8AA11A"
)

// TestLMKCheckValue is the well-known NC check value of the Test LMK.
//
// The check value is configuration rather than computed because the algorithm
// is not public. For the Test LMK the well-known value is used;
// for any other LMK the operator supplies the value the real HSM reports, or
// leaves it empty and the service layer derives a simulator-specific value.
const TestLMKCheckValue = "2686047444912422"

// setDefaults registers a default for every key. Besides providing defaults,
// this makes Viper aware of each key, which AutomaticEnv needs for Unmarshal
// to pick up HSM_* variables for keys absent from the YAML file.
func setDefaults(v *viper.Viper) {
	v.SetDefault("server.addr", ":1500")
	v.SetDefault("server.max_connections", 64)
	v.SetDefault("server.header_length", 4)
	v.SetDefault("server.idle_timeout", "5m")
	v.SetDefault("hsm.double_length_zmk", true)
	v.SetDefault("hsm.encrypted_decimalisation_tables", true)
	v.SetDefault("hsm.firmware", "0001-SIM0")
	v.SetDefault("hsm.pin_length", 4)
	v.SetDefault("hsm.user_storage_block", "S")
	v.SetDefault("hsm.printer_dir", "")
	v.SetDefault("hsm.clear_pins", false)
	v.SetDefault("lmk.pairs", TestLMK)
	v.SetDefault("lmk.check_value", "")
	v.SetDefault("lmk.old_pairs", []string{})
	v.SetDefault("lmk.keyblock_des", TestKeyBlockLMKDES)
	v.SetDefault("lmk.keyblock_aes", TestKeyBlockLMKAES)
	v.SetDefault("log.level", "info")
	v.SetDefault("log.format", "json")
	v.SetDefault("telemetry.enabled", false)
	v.SetDefault("telemetry.endpoint", "localhost:4317")
	v.SetDefault("telemetry.insecure", true)
	v.SetDefault("telemetry.service_name", "thales-simulator")
}

// Load reads configuration from the YAML file at path (optional; an empty
// path searches ./config/config.yaml) and HSM_* environment variables, e.g.
// HSM_SERVER_ADDR, HSM_LOG_LEVEL, HSM_LMK_PAIRS (comma separated).
func Load(path string) (*Config, error) {
	v := viper.New()
	setDefaults(v)
	// lmk.pairs is read from HSM_LMK_PAIRS, server.addr from HSM_SERVER_ADDR, etc.
	v.SetEnvPrefix("HSM")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()
	if path != "" {
		v.SetConfigFile(path)
	} else {
		v.SetConfigName("config")
		v.SetConfigType("yaml")
		v.AddConfigPath("config")
		v.AddConfigPath(".")
	}
	// The file is optional only when searched for: an explicit path that
	// cannot be read is an error, a missing default file is not.
	if err := v.ReadInConfig(); err != nil {
		var notFound viper.ConfigFileNotFoundError
		if path != "" || !errors.As(err, &notFound) {
			return nil, fmt.Errorf("read config: %w", err)
		}
	}
	var cfg Config
	if err := v.Unmarshal(&cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	// Lists from env vars may arrive as one comma separated string.
	cfg.LMK.Pairs = splitList(cfg.LMK.Pairs)
	cfg.LMK.OldPairs = splitList(cfg.LMK.OldPairs)
	cfg.LMK.KeyBlockDES = keyBlockLMK(cfg.LMK.KeyBlockDES)
	cfg.LMK.KeyBlockAES = keyBlockLMK(cfg.LMK.KeyBlockAES)
	// Fill in the well-known check value only for the Test LMK; see TestLMKCheckValue.
	if cfg.LMK.CheckValue == "" && equalPairs(cfg.LMK.Pairs, TestLMK) {
		cfg.LMK.CheckValue = TestLMKCheckValue
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// keyBlockLMK normalises a key block LMK value: upper-case hex, or "" when
// the value is "none" (the key block LMK is not loaded). An explicit word is
// used because Viper ignores empty environment variables.
func keyBlockLMK(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if s == "NONE" {
		return ""
	}
	return s
}

// splitList normalises list values that may arrive as one comma separated string.
// It also trims blanks, drops empty items and upper-cases the hex.
func splitList(in []string) []string {
	var out []string
	for _, s := range in {
		for _, p := range strings.Split(s, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, strings.ToUpper(p))
			}
		}
	}
	return out
}

// equalPairs compares two LMKs pair by pair, ignoring hex case.
func equalPairs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !strings.EqualFold(a[i], b[i]) {
			return false
		}
	}
	return true
}

// Validate checks configuration values: ranges and LMK pair counts. The hex
// content of each pair is checked later, when the service layer builds the LMK.
func (c *Config) Validate() error {
	switch {
	case c.Server.HeaderLength < 0 || c.Server.HeaderLength > 255:
		return fmt.Errorf("server.header_length must be 0..255, got %d", c.Server.HeaderLength)
	case c.Server.MaxConnections < 1:
		return fmt.Errorf("server.max_connections must be at least 1")
	case c.HSM.PINLength < 4 || c.HSM.PINLength > 12:
		return fmt.Errorf("hsm.pin_length must be 4..12, got %d", c.HSM.PINLength)
	case len(c.HSM.UserStorageBlock) != 1 || !strings.Contains("SDTV", c.HSM.UserStorageBlock):
		return fmt.Errorf("hsm.user_storage_block must be S, D, T or V, got %q", c.HSM.UserStorageBlock)
	case len(c.LMK.Pairs) != 20:
		return fmt.Errorf("lmk.pairs must contain 20 pairs, got %d", len(c.LMK.Pairs))
	case len(c.LMK.OldPairs) != 0 && len(c.LMK.OldPairs) != 20:
		return fmt.Errorf("lmk.old_pairs must be empty or contain 20 pairs, got %d", len(c.LMK.OldPairs))
	case c.LMK.KeyBlockDES != "" && len(c.LMK.KeyBlockDES) != 48:
		return fmt.Errorf("lmk.keyblock_des must be 48 hex characters, got %d", len(c.LMK.KeyBlockDES))
	case c.LMK.KeyBlockAES != "" && len(c.LMK.KeyBlockAES) != 64:
		return fmt.Errorf("lmk.keyblock_aes must be 64 hex characters, got %d", len(c.LMK.KeyBlockAES))
	}
	return nil
}
