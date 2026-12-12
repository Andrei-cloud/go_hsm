package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	defaultPort                  = 1500
	defaultMaxConns              = 1000
	defaultMaxConcurrentHandlers = 10000
	defaultReadTimeout           = 30 * time.Second
	defaultWriteTimeout          = 30 * time.Second
	defaultKeepAliveInterval     = 30 * time.Second
	defaultShutdownTimeout       = 5 * time.Second
	defaultExecutionTimeout      = 2 * time.Second
	defaultPoolSize              = 10
	configDirPerm                = 0o755
	configFilePerm               = 0o644
)

//nolint:gochecknoglobals // config holds the process-wide configuration singleton.
var (
	configData Config
	viperInst  = newViper()
	configFile string
)

// Config holds all configuration settings.
type Config struct {
	// Server configuration.
	Server struct {
		Host                  string
		Port                  int
		MaxConns              int
		MaxConcurrentHandlers int
		ReadTimeout           time.Duration
		WriteTimeout          time.Duration
		IdleTimeout           time.Duration
		KeepAliveInterval     time.Duration
		ShutdownTimeout       time.Duration
	}
	// Plugin configuration.
	Plugin struct {
		Path             string
		ExecutionTimeout time.Duration
		PoolSize         int
	}
	// Logging configuration.
	Log struct {
		Level  string
		Format string
	}
}

func newViper() *viper.Viper {
	inst := viper.New()
	setDefaults(inst)

	inst.SetEnvPrefix("GOHSM")
	inst.AutomaticEnv()
	inst.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))

	return inst
}

// SetConfigFile sets an explicit path for the YAML configuration file.
// An empty path restores the default search locations.
func SetConfigFile(path string) {
	configFile = path
}

// BindPFlag binds a Cobra/pflag flag to key on the single shared Viper instance.
func BindPFlag(key string, flag *pflag.Flag) error {
	if flag == nil {
		return nil
	}

	if err := viperInst.BindPFlag(key, flag); err != nil {
		return fmt.Errorf("bind flag %s: %w", key, err)
	}

	return nil
}

// Initialize loads configuration from defaults, config file, environment variables,
// and any flags bound via BindPFlag into the single shared Viper instance.
func Initialize() error {
	if configFile != "" {
		viperInst.SetConfigFile(configFile)
	} else {
		viperInst.SetConfigFile("")
		viperInst.SetConfigName("config")
		viperInst.SetConfigType("yaml")
		viperInst.AddConfigPath(".")
		viperInst.AddConfigPath("$HOME/.go_hsm")
		viperInst.AddConfigPath("/etc/go_hsm/")

		if err := ensureConfig(); err != nil {
			return fmt.Errorf("error creating config file: %w", err)
		}
	}

	if err := viperInst.ReadInConfig(); err != nil {
		if _, ok := errors.AsType[viper.ConfigFileNotFoundError](err); !ok {
			return fmt.Errorf("error reading config file: %w", err)
		}
	}

	if err := viperInst.Unmarshal(&configData); err != nil {
		return fmt.Errorf("unable to decode into config struct: %w", err)
	}

	return nil
}

func setDefaults(inst *viper.Viper) {
	inst.SetDefault("server.host", "localhost")
	inst.SetDefault("server.port", defaultPort)
	inst.SetDefault("server.maxconns", defaultMaxConns)
	inst.SetDefault("server.maxconcurrenthandlers", defaultMaxConcurrentHandlers)
	inst.SetDefault("server.readtimeout", defaultReadTimeout)
	inst.SetDefault("server.writetimeout", defaultWriteTimeout)
	inst.SetDefault("server.idletimeout", 0*time.Second)
	inst.SetDefault("server.keepaliveinterval", defaultKeepAliveInterval)
	inst.SetDefault("server.shutdowntimeout", defaultShutdownTimeout)

	inst.SetDefault("plugin.path", "plugins")
	inst.SetDefault("plugin.executiontimeout", defaultExecutionTimeout)
	inst.SetDefault("plugin.poolsize", defaultPoolSize)

	inst.SetDefault("log.level", "info")
	inst.SetDefault("log.format", "human")
}

// ensureConfig creates a default config file in $HOME/.go_hsm if none exists.
func ensureConfig() error {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve user home directory: %w", err)
	}

	configDir := filepath.Join(homeDir, ".go_hsm")
	if _, err := os.Stat(configDir); os.IsNotExist(err) {
		if err := os.MkdirAll(configDir, configDirPerm); err != nil {
			return fmt.Errorf("create config directory: %w", err)
		}
	}

	defaultPath := filepath.Join(configDir, "config.yaml")
	if _, err := os.Stat(defaultPath); os.IsNotExist(err) {
		defaultConfig := `# GO HSM Configuration File
server:
  host: localhost
  port: 1500
  maxconns: 1000
  maxconcurrenthandlers: 10000
  readtimeout: 30s
  writetimeout: 30s
  idletimeout: 0s
  keepaliveinterval: 30s
  shutdowntimeout: 5s

plugin:
  path: plugins
  executiontimeout: 2s
  poolsize: 10

log:
  level: info
  format: human
`
		if err := os.WriteFile(defaultPath, []byte(defaultConfig), configFilePerm); err != nil {
			return fmt.Errorf("write default config file: %w", err)
		}
	}

	return nil
}

// Get returns the current configuration.
func Get() *Config {
	return &configData
}

// GetViper returns the single shared viper instance.
func GetViper() *viper.Viper {
	return viperInst
}
