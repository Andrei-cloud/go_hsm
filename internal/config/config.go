package config

import (
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

const (
	// DefaultHeaderLength is the default Thales payShield 9000 HSM message header length in bytes.
	DefaultHeaderLength = 4
	// MinHeaderLength is the minimum supported HSM message header length per payShield 9000 v3.4.
	MinHeaderLength = 1
	// MaxHeaderLength is the maximum supported HSM message header length per payShield 9000 v3.4.
	MaxHeaderLength = 255
	// MaxWireMessageSize is the maximum wire frame body length (header + payload) in a 2-byte big-endian frame.
	MaxWireMessageSize = 65535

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
	lmkIDLen                     = 2
	aes256KeyHexLen              = 64
	reservedVariantLMKID         = "00"
)

var (
	// ErrInvalidHeaderLength is returned when the configured HSM message header length is outside 1..255 bytes.
	ErrInvalidHeaderLength = errors.New("invalid server header length")
	// ErrInvalidMaxMessageSize is returned when the configured maximum wire message size is out of bounds.
	ErrInvalidMaxMessageSize = errors.New("invalid server max message size")
	// ErrInvalidLMKID is returned when a configured key-block LMK slot is not a 2-digit ID in "01"-"99".
	ErrInvalidLMKID = errors.New("invalid key-block LMK identifier")
	// ErrInvalidLMKKey is returned when a configured AES-256 key-block LMK is not 64 hex characters.
	ErrInvalidLMKKey = errors.New("invalid key-block LMK key")
)

//nolint:gochecknoglobals // config holds the process-wide configuration singleton and embedded default YAML.
var (
	//go:embed default_config.yaml
	defaultConfigYAML []byte
	configData        Config
	viperInst         = newViper()
	configFile        string
	executableDirFunc = defaultExecutableDir
)

// Config holds all configuration settings.
type Config struct {
	// Server configuration.
	Server struct {
		Host                  string
		Port                  int
		HeaderLength          int
		MaxMessageSize        int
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
	// LMK configuration.
	LMK struct {
		KeyBlocks map[string]string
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
		configureDefaultSearchPaths(viperInst)
	}

	if err := readOrEnsureConfig(viperInst); err != nil {
		return err
	}

	var loaded Config
	if err := viperInst.Unmarshal(&loaded); err != nil {
		return fmt.Errorf("unable to decode into config struct: %w", err)
	}

	if err := loaded.Validate(); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	configData = loaded

	return nil
}

func configureDefaultSearchPaths(inst *viper.Viper) {
	inst.SetConfigFile("")
	inst.SetConfigName("config")
	inst.SetConfigType("yaml")
	inst.AddConfigPath(".")

	if exeDir := executableDirFunc(); exeDir != "" {
		inst.AddConfigPath(exeDir)
	}

	if homeDir, err := os.UserHomeDir(); err == nil && homeDir != "" {
		inst.AddConfigPath(filepath.Join(homeDir, ".go_hsm"))
	}

	if runtime.GOOS != "windows" {
		inst.AddConfigPath("/etc/go_hsm/")
	}
}

func readOrEnsureConfig(inst *viper.Viper) error {
	err := inst.ReadInConfig()
	if err == nil {
		return nil
	}

	if _, notFound := errors.AsType[viper.ConfigFileNotFoundError](err); !notFound {
		return fmt.Errorf("error reading config file: %w", err)
	}

	if configFile != "" {
		return nil
	}

	if err := ensureConfig(); err != nil {
		return fmt.Errorf("error creating config file: %w", err)
	}

	if err := inst.ReadInConfig(); err != nil {
		if _, notFound := errors.AsType[viper.ConfigFileNotFoundError](err); !notFound {
			return fmt.Errorf("error reading config file: %w", err)
		}
	}

	return nil
}

func defaultExecutableDir() string {
	exePath, err := os.Executable()
	if err != nil {
		return ""
	}

	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	return filepath.Dir(exePath)
}

// ResolvePluginDir returns path if it is empty, absolute, or already exists
// relative to the current working directory. Otherwise, if a directory exists
// at path relative to the executable's directory, that path is returned so
// release bundles work regardless of the caller's working directory.
func ResolvePluginDir(path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}

	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return path
	}

	exeDir := executableDirFunc()
	if exeDir == "" {
		return path
	}

	candidate := filepath.Join(exeDir, path)
	if info, err := os.Stat(candidate); err == nil && info.IsDir() {
		return candidate
	}

	return path
}

// Validate checks that loaded configuration values are within supported ranges.
func (c *Config) Validate() error {
	if err := ValidateHeaderLength(c.Server.HeaderLength); err != nil {
		return err
	}

	if err := ValidateMaxMessageSize(c.Server.MaxMessageSize, c.Server.HeaderLength); err != nil {
		return err
	}

	return ValidateKeyBlockLMKs(c.LMK.KeyBlocks)
}

// ValidateKeyBlockLMKs validates optional custom AES-256 key-block LMK entries.
// Keys must be 2-digit slot IDs in "01"-"99" ("00" is reserved for the variant LMK),
// and values must be 64 hex characters (32 bytes / AES-256).
func ValidateKeyBlockLMKs(keyBlocks map[string]string) error {
	for lmkID, keyHex := range keyBlocks {
		if len(lmkID) != lmkIDLen || lmkID[0] < '0' || lmkID[0] > '9' || lmkID[1] < '0' || lmkID[1] > '9' {
			return fmt.Errorf("%w: %q (must be two digits 01-99)", ErrInvalidLMKID, lmkID)
		}

		if lmkID == reservedVariantLMKID {
			return fmt.Errorf("%w: %q is reserved for variant LMK", ErrInvalidLMKID, lmkID)
		}

		if len(keyHex) != aes256KeyHexLen {
			return fmt.Errorf(
				"%w for slot %s: expected %d hex chars, got %d",
				ErrInvalidLMKKey,
				lmkID,
				aes256KeyHexLen,
				len(keyHex),
			)
		}

		if _, err := hex.DecodeString(keyHex); err != nil {
			return fmt.Errorf("%w for slot %s: %w", ErrInvalidLMKKey, lmkID, err)
		}
	}

	return nil
}

// ValidateHeaderLength checks that length is within the Thales payShield 9000 v3.4 range (1..255 bytes).
func ValidateHeaderLength(length int) error {
	if length < MinHeaderLength || length > MaxHeaderLength {
		return fmt.Errorf(
			"%w: %d (must be between %d and %d)",
			ErrInvalidHeaderLength,
			length,
			MinHeaderLength,
			MaxHeaderLength,
		)
	}

	return nil
}

// ValidateMaxMessageSize checks that size is 0 (default 65535) or between headerLength and 65535 bytes.
func ValidateMaxMessageSize(size, headerLength int) error {
	if size == 0 {
		return nil
	}

	if size < headerLength || size > MaxWireMessageSize {
		return fmt.Errorf(
			"%w: %d (must be 0 for default or between %d and %d)",
			ErrInvalidMaxMessageSize,
			size,
			headerLength,
			MaxWireMessageSize,
		)
	}

	return nil
}

func setDefaults(inst *viper.Viper) {
	inst.SetDefault("server.host", "localhost")
	inst.SetDefault("server.port", defaultPort)
	inst.SetDefault("server.headerlength", DefaultHeaderLength)
	inst.SetDefault("server.maxmessagesize", MaxWireMessageSize)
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

	inst.SetDefault("lmk.keyblocks", map[string]string{})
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
		if err := os.WriteFile(defaultPath, defaultConfigYAML, configFilePerm); err != nil {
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
