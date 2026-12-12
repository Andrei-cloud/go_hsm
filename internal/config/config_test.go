package config

import (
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
