// Package server provides server-related CLI commands.
package server

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/andrei-cloud/go_hsm/internal/config"
	"github.com/andrei-cloud/go_hsm/internal/hsm"
	"github.com/andrei-cloud/go_hsm/internal/plugins"
	"github.com/andrei-cloud/go_hsm/internal/server"
	"github.com/andrei-cloud/go_hsm/pkg/common"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
)

const (
	defaultServePort = 1500
	pluginDirPerm    = 0o755
)

// NewServeCommand creates the serve command.
func NewServeCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the HSM server",
		Long:  `Start the Hardware Security Module (HSM) server to process cryptographic commands over TCP.`,
		RunE:  runServe,
	}

	// Add serve command specific flags that can override config.
	cmd.Flags().String("host", "localhost", "Server host")
	cmd.Flags().Int("port", defaultServePort, "Server port")
	cmd.Flags().Int("header-length", config.DefaultHeaderLength, "HSM message header length in bytes (1-255)")

	return cmd
}

// resolveServerAddr returns the host and port to serve on; explicitly set
// CLI flags take precedence over configuration values.
func resolveServerAddr(cmd *cobra.Command, cfg *config.Config) (string, int, error) {
	host, port := cfg.Server.Host, cfg.Server.Port

	if cmd.Flags().Changed("host") {
		flagHost, err := cmd.Flags().GetString("host")
		if err != nil {
			return "", 0, fmt.Errorf("invalid --host flag: %w", err)
		}

		host = flagHost
	}

	if cmd.Flags().Changed("port") {
		flagPort, err := cmd.Flags().GetInt("port")
		if err != nil {
			return "", 0, fmt.Errorf("invalid --port flag: %w", err)
		}

		port = flagPort
	}

	return host, port, nil
}

// resolveHeaderLength returns the configured HSM message header length in bytes;
// an explicitly set --header-length flag takes precedence over configuration values.
func resolveHeaderLength(cmd *cobra.Command, cfg *config.Config) (int, error) {
	if cmd.Flags().Changed("header-length") {
		flagHeaderLength, err := cmd.Flags().GetInt("header-length")
		if err != nil {
			return 0, fmt.Errorf("invalid --header-length flag: %w", err)
		}

		if err := config.ValidateHeaderLength(flagHeaderLength); err != nil {
			return 0, fmt.Errorf("invalid --header-length flag: %w", err)
		}

		return flagHeaderLength, nil
	}

	headerLength := cfg.Server.HeaderLength
	if headerLength == 0 {
		headerLength = config.DefaultHeaderLength
	}

	if err := config.ValidateHeaderLength(headerLength); err != nil {
		return 0, fmt.Errorf("invalid configured header length: %w", err)
	}

	return headerLength, nil
}

// resolvePluginPath returns the plugin directory; an explicitly set
// --plugin-path flag takes precedence over the configured path.
func resolvePluginPath(cmd *cobra.Command, cfg *config.Config) string {
	if flag := cmd.Flag("plugin-path"); flag != nil && flag.Changed {
		return flag.Value.String()
	}

	return config.ResolvePluginDir(cfg.Plugin.Path)
}

// resolveLogSettings returns normalized log level and format, honoring explicit
// persistent CLI flags over the loaded configuration.
func resolveLogSettings(cmd *cobra.Command, cfg *config.Config) (string, string) {
	level := cfg.Log.Level
	format := cfg.Log.Format

	if flag := cmd.Flag("log-level"); flag != nil && flag.Changed {
		level = flag.Value.String()
	}

	if flag := cmd.Flag("log-format"); flag != nil && flag.Changed {
		format = flag.Value.String()
	}

	return strings.TrimSpace(strings.ToLower(level)), strings.TrimSpace(strings.ToLower(format))
}

func runServe(cmd *cobra.Command, _ []string) error {
	cfg := config.Get()
	logLevel, logFormat := resolveLogSettings(cmd, cfg)
	common.InitLogger(logLevel == "debug", logFormat == "human")

	host, port, err := resolveServerAddr(cmd, cfg)
	if err != nil {
		return err
	}

	headerLength, err := resolveHeaderLength(cmd, cfg)
	if err != nil {
		return err
	}

	hsmInstance, err := buildHSMInstance(cfg)
	if err != nil {
		return fmt.Errorf("failed to initialize HSM instance: %w", err)
	}

	pluginPath := resolvePluginPath(cmd, cfg)
	if err := os.MkdirAll(pluginPath, pluginDirPerm); err != nil {
		return fmt.Errorf("failed to create plugin directory: %w", err)
	}

	ctx, cancel := context.WithCancel(cmd.Context())
	defer cancel()

	pluginManager, err := loadPluginManager(ctx, hsmInstance, cfg, pluginPath)
	if err != nil {
		return err
	}

	logPluginMetadata("Loaded plugins metadata:", pluginManager)

	serverAddr := fmt.Sprintf("%s:%d", host, port)
	srv, err := server.NewServer(
		serverAddr,
		pluginManager,
		server.WithConfig(cfg),
		server.WithHeaderLength(headerLength),
		server.WithServerContext(ctx),
	)
	if err != nil {
		_ = pluginManager.Close()

		return fmt.Errorf("failed to initialize server: %w", err)
	}

	stopReload := startReloadLoop(ctx, srv, hsmInstance, cfg, pluginPath)
	defer stopReload()

	return runServerUntilShutdown(ctx, srv, stopReload)
}

func buildHSMInstance(cfg *config.Config) (*hsm.HSM, error) {
	if err := config.ValidateKeyBlockLMKs(cfg.LMK.KeyBlocks); err != nil {
		return nil, fmt.Errorf("validate configured key-block LMKs: %w", err)
	}

	reg, err := hsm.NewDefaultLMKRegistry()
	if err != nil {
		return nil, fmt.Errorf("create default LMK registry: %w", err)
	}

	for lmkID, lmkHex := range cfg.LMK.KeyBlocks {
		if err := reg.RegisterKeyBlockLMK(lmkID, lmkHex); err != nil {
			return nil, fmt.Errorf("register key-block LMK %s: %w", lmkID, err)
		}
	}

	hsmInstance, err := hsm.NewHSMWithRegistry(hsm.FirmwareVersion, false, reg)
	if err != nil {
		return nil, fmt.Errorf("create HSM with LMK registry: %w", err)
	}

	return hsmInstance, nil
}

func runServerUntilShutdown(ctx context.Context, srv *server.Server, stopReload func()) error {
	stopChan := make(chan os.Signal, 1)
	signal.Notify(stopChan, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(stopChan)

	if err := srv.Start(); err != nil {
		stopReload()

		_ = srv.ClosePluginManager()

		return fmt.Errorf("failed to start server: %w", err)
	}

	select {
	case sig := <-stopChan:
		log.Info().Str("signal", sig.String()).Msg("shutting down server...")
	case <-ctx.Done():
		log.Info().Msg("context canceled, shutting down server...")
	}

	stopReload()

	if err := srv.Stop(); err != nil {
		log.Error().Err(err).Msg("error during server shutdown")
	}

	if err := srv.ClosePluginManager(); err != nil {
		log.Error().Err(err).Msg("error closing active plugin manager")
	}

	return nil
}

func loadPluginManager(
	ctx context.Context,
	hsmInstance hsm.HSMInterface,
	cfg *config.Config,
	pluginPath string,
) (*plugins.PluginManager, error) {
	manager := plugins.NewPluginManager(
		ctx,
		hsmInstance,
		plugins.WithExecutionTimeout(cfg.Plugin.ExecutionTimeout),
		plugins.WithPoolSize(cfg.Plugin.PoolSize),
	)

	if err := manager.LoadAll(pluginPath); err != nil {
		_ = manager.Close()

		return nil, fmt.Errorf("failed to load plugins: %w", err)
	}

	return manager, nil
}

func startReloadLoop(
	ctx context.Context,
	srv *server.Server,
	hsmInstance hsm.HSMInterface,
	cfg *config.Config,
	pluginPath string,
) func() {
	reloadChan := make(chan os.Signal, 1)
	signal.Notify(reloadChan, syscall.SIGHUP)

	done := make(chan struct{})
	stopped := make(chan struct{})

	go func() {
		defer close(stopped)

		for {
			select {
			case <-reloadChan:
				log.Info().Msg("reloading plugins...")

				newPM, err := loadPluginManager(ctx, hsmInstance, cfg, pluginPath)
				if err != nil {
					log.Error().Err(err).Msg("failed to reload plugins")

					continue
				}

				srv.SetPluginManager(newPM)
				log.Info().Msg("plugins reloaded")
				logPluginMetadata("Reloaded plugins metadata:", newPM)
			case <-done:
				return
			case <-ctx.Done():
				return
			}
		}
	}()

	var stopOnce sync.Once

	return func() {
		stopOnce.Do(func() {
			signal.Stop(reloadChan)
			close(done)
			<-stopped
		})
	}
}

func logPluginMetadata(header string, pm *plugins.PluginManager) {
	log.Debug().Msg(header)

	for _, cmdName := range pm.ListPlugins() {
		version, description, author := pm.GetPluginMetadata(cmdName)
		log.Debug().
			Str("command", cmdName).
			Str("version", version).
			Str("description", description).
			Str("author", author).
			Msg("plugin details")
	}
}
