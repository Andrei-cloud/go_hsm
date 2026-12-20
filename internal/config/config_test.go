package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/pflag"
)

func TestConfig_Defaults(t *testing.T) {
	SetConfigFile("")

	if err := Initialize(); err != nil {
		t.Fatalf("failed to initialize config: %v", err)
	}

	cfg := Get()
	if cfg.Server.Host == "" {
		t.Errorf("expected non-empty server host")
	}
	if cfg.Server.Port <= 0 {
		t.Errorf("expected positive port, got %d", cfg.Server.Port)
	}

	if cfg.Server.HeaderLength != DefaultHeaderLength {
		t.Errorf("expected default header length %d, got %d", DefaultHeaderLength, cfg.Server.HeaderLength)
	}

	if cfg.Server.MaxMessageSize != MaxWireMessageSize {
		t.Errorf("expected default max message size %d, got %d", MaxWireMessageSize, cfg.Server.MaxMessageSize)
	}
	if cfg.Server.MaxConns <= 0 {
		t.Errorf("expected positive max conns, got %d", cfg.Server.MaxConns)
	}
	if cfg.Server.MaxConcurrentHandlers <= 0 {
		t.Errorf("expected positive max concurrent handlers, got %d", cfg.Server.MaxConcurrentHandlers)
	}
	if cfg.Server.ReadTimeout <= 0 {
		t.Errorf("expected positive read timeout, got %v", cfg.Server.ReadTimeout)
	}
	if cfg.Server.ShutdownTimeout <= 0 {
		t.Errorf("expected positive shutdown timeout, got %v", cfg.Server.ShutdownTimeout)
	}
	if cfg.Plugin.Path == "" {
		t.Errorf("expected non-empty plugin path")
	}
	if cfg.Plugin.ExecutionTimeout <= 0 {
		t.Errorf("expected positive plugin execution timeout, got %v", cfg.Plugin.ExecutionTimeout)
	}
	if cfg.Plugin.PoolSize <= 0 {
		t.Errorf("expected positive pool size, got %d", cfg.Plugin.PoolSize)
	}
}

func TestConfig_GetViper(t *testing.T) {
	SetConfigFile("")
	_ = Initialize()

	inst := GetViper()
	if inst == nil {
		t.Fatalf("expected non-nil viper instance")
	}

	if inst.GetString("server.host") == "" {
		t.Errorf("expected server.host in viper")
	}
}

func TestConfig_SingleViperFlagAndFilePrecedence(t *testing.T) {
	origV := viperInst
	origFile := configFile
	origData := configData

	t.Cleanup(func() {
		viperInst = origV
		configFile = origFile
		configData = origData
	})

	viperInst = newViper()

	cfgPath := filepath.Join(t.TempDir(), "custom.yaml")
	yaml := "server:\n  port: 2500\nplugin:\n  path: from-yaml\nlog:\n  level: warn\n  format: json\n"

	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.String("plugin-path", "plugins", "plugin dir")
	flags.String("log-level", "info", "log level")

	if err := BindPFlag("plugin.path", flags.Lookup("plugin-path")); err != nil {
		t.Fatalf("BindPFlag(plugin.path): %v", err)
	}

	if err := BindPFlag("log.level", flags.Lookup("log-level")); err != nil {
		t.Fatalf("BindPFlag(log.level): %v", err)
	}

	// Only set --plugin-path explicitly; --log-level stays unset so YAML wins for log.level.
	if err := flags.Set("plugin-path", "from-flag"); err != nil {
		t.Fatalf("flags.Set: %v", err)
	}

	SetConfigFile(cfgPath)

	if err := Initialize(); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}

	cfg := Get()
	if cfg.Server.Port != 2500 {
		t.Errorf("Server.Port = %d, want 2500 from YAML", cfg.Server.Port)
	}

	if cfg.Plugin.Path != "from-flag" {
		t.Errorf("Plugin.Path = %q, want %q from bound flag", cfg.Plugin.Path, "from-flag")
	}

	if cfg.Log.Level != "warn" {
		t.Errorf("Log.Level = %q, want %q from YAML", cfg.Log.Level, "warn")
	}

	if cfg.Log.Format != "json" {
		t.Errorf("Log.Format = %q, want %q from YAML", cfg.Log.Format, "json")
	}
}

func resetConfigStateForTest(t *testing.T) {
	t.Helper()

	origV := viperInst
	origFile := configFile
	origData := configData

	t.Cleanup(func() {
		viperInst = origV
		configFile = origFile
		configData = origData
	})

	viperInst = newViper()
}

func writeTempConfig(t *testing.T, name, content string) string {
	t.Helper()

	cfgPath := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write temp config: %v", err)
	}

	return cfgPath
}

func TestConfig_HeaderLengthPrecedence(t *testing.T) {
	t.Run("yaml overrides default", func(t *testing.T) {
		resetConfigStateForTest(t)

		cfgPath := writeTempConfig(t, "header.yaml", "server:\n  headerlength: 12\n  maxmessagesize: 32768\n")
		SetConfigFile(cfgPath)

		if err := Initialize(); err != nil {
			t.Fatalf("Initialize() error = %v", err)
		}

		cfg := Get()
		if cfg.Server.HeaderLength != 12 {
			t.Errorf("Server.HeaderLength = %d, want 12", cfg.Server.HeaderLength)
		}

		if cfg.Server.MaxMessageSize != 32768 {
			t.Errorf("Server.MaxMessageSize = %d, want 32768", cfg.Server.MaxMessageSize)
		}
	})

	t.Run("env overrides yaml", func(t *testing.T) {
		resetConfigStateForTest(t)
		t.Setenv("GOHSM_SERVER_HEADERLENGTH", "16")
		t.Setenv("GOHSM_SERVER_MAXMESSAGESIZE", "8192")

		cfgPath := writeTempConfig(t, "header.yaml", "server:\n  headerlength: 12\n  maxmessagesize: 32768\n")
		SetConfigFile(cfgPath)

		if err := Initialize(); err != nil {
			t.Fatalf("Initialize() error = %v", err)
		}

		cfg := Get()
		if cfg.Server.HeaderLength != 16 {
			t.Errorf("Server.HeaderLength = %d, want 16 from env", cfg.Server.HeaderLength)
		}

		if cfg.Server.MaxMessageSize != 8192 {
			t.Errorf("Server.MaxMessageSize = %d, want 8192 from env", cfg.Server.MaxMessageSize)
		}
	})
}

func TestConfig_HeaderLengthBoundFlagPrecedence(t *testing.T) {
	resetConfigStateForTest(t)
	t.Setenv("GOHSM_SERVER_HEADERLENGTH", "16")

	cfgPath := writeTempConfig(t, "header.yaml", "server:\n  headerlength: 12\n")

	flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	flags.Int("header-length", DefaultHeaderLength, "header length")

	if err := BindPFlag("server.headerlength", flags.Lookup("header-length")); err != nil {
		t.Fatalf("BindPFlag(server.headerlength): %v", err)
	}

	if err := flags.Set("header-length", "8"); err != nil {
		t.Fatalf("flags.Set: %v", err)
	}

	SetConfigFile(cfgPath)

	if err := Initialize(); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}

	if got := Get().Server.HeaderLength; got != 8 {
		t.Errorf("Server.HeaderLength = %d, want 8 from bound flag", got)
	}
}

func TestConfig_ZeroMaxMessageSizeAccepted(t *testing.T) {
	resetConfigStateForTest(t)

	cfgPath := writeTempConfig(t, "maxmsg-zero.yaml", "server:\n  headerlength: 4\n  maxmessagesize: 0\n")
	SetConfigFile(cfgPath)

	if err := Initialize(); err != nil {
		t.Fatalf("Initialize() error = %v", err)
	}

	if got := Get().Server.MaxMessageSize; got != 0 {
		t.Errorf("Server.MaxMessageSize = %d, want 0", got)
	}
}

func TestConfig_HeaderLengthValidation(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr error
	}{
		{
			name:    "header length zero",
			yaml:    "server:\n  headerlength: 0\n",
			wantErr: ErrInvalidHeaderLength,
		},
		{
			name:    "header length negative",
			yaml:    "server:\n  headerlength: -1\n",
			wantErr: ErrInvalidHeaderLength,
		},
		{
			name:    "header length above 255",
			yaml:    "server:\n  headerlength: 256\n",
			wantErr: ErrInvalidHeaderLength,
		},
		{
			name:    "max message size negative",
			yaml:    "server:\n  headerlength: 4\n  maxmessagesize: -1\n",
			wantErr: ErrInvalidMaxMessageSize,
		},
		{
			name:    "max message size below header length",
			yaml:    "server:\n  headerlength: 8\n  maxmessagesize: 4\n",
			wantErr: ErrInvalidMaxMessageSize,
		},
		{
			name:    "max message size above uint16 max",
			yaml:    "server:\n  headerlength: 4\n  maxmessagesize: 65536\n",
			wantErr: ErrInvalidMaxMessageSize,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			resetConfigStateForTest(t)

			cfgPath := writeTempConfig(t, "invalid.yaml", testCase.yaml)
			SetConfigFile(cfgPath)

			err := Initialize()
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("Initialize() error = %v, want %v", err, testCase.wantErr)
			}
		})
	}
}

func TestConfig_KeyBlockLMKs(t *testing.T) {
	validAES256 := "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"

	t.Run("valid custom key-block LMKs", func(t *testing.T) {
		resetConfigStateForTest(t)

		yaml := "lmk:\n  keyblocks:\n    \"01\": \"" + validAES256 + "\"\n    \"02\": \"" + validAES256 + "\"\n"
		cfgPath := writeTempConfig(t, "lmk.yaml", yaml)
		SetConfigFile(cfgPath)

		if err := Initialize(); err != nil {
			t.Fatalf("Initialize() error = %v", err)
		}

		cfg := Get()
		if len(cfg.LMK.KeyBlocks) != 2 {
			t.Fatalf("LMK.KeyBlocks count = %d, want 2", len(cfg.LMK.KeyBlocks))
		}

		if cfg.LMK.KeyBlocks["02"] != validAES256 {
			t.Fatalf("LMK.KeyBlocks[02] = %q, want %q", cfg.LMK.KeyBlocks["02"], validAES256)
		}
	})

	invalidCases := []struct {
		name    string
		yaml    string
		wantErr error
	}{
		{
			name:    "reserved slot 00 rejected",
			yaml:    "lmk:\n  keyblocks:\n    \"00\": \"" + validAES256 + "\"\n",
			wantErr: ErrInvalidLMKID,
		},
		{
			name:    "non-numeric slot rejected",
			yaml:    "lmk:\n  keyblocks:\n    \"AB\": \"" + validAES256 + "\"\n",
			wantErr: ErrInvalidLMKID,
		},
		{
			name:    "short key rejected",
			yaml:    "lmk:\n  keyblocks:\n    \"02\": \"0123456789ABCDEF\"\n",
			wantErr: ErrInvalidLMKKey,
		},
		{
			name:    "non-hex key rejected",
			yaml:    "lmk:\n  keyblocks:\n    \"02\": \"" + "ZZZZ" + validAES256[4:] + "\"\n",
			wantErr: ErrInvalidLMKKey,
		},
	}

	for _, testCase := range invalidCases {
		t.Run(testCase.name, func(t *testing.T) {
			resetConfigStateForTest(t)

			cfgPath := writeTempConfig(t, "invalid-lmk.yaml", testCase.yaml)
			SetConfigFile(cfgPath)

			err := Initialize()
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("Initialize() error = %v, want %v", err, testCase.wantErr)
			}
		})
	}
}
