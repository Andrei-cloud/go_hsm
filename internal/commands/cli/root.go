// Package cli provides the CLI command structure for go_hsm.
package cli

import (
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/config"
	"github.com/spf13/cobra"
)

// Version is the application version reported by --version.
// Release builds override this value at link time via -ldflags.
//
//nolint:gochecknoglobals // Version is overridden at build time via -ldflags.
var Version = "0.6.0"

// NewRootCommand creates and returns the root command with all subcommands.
func NewRootCommand() (*cobra.Command, error) {
	var cfgFile string

	rootCmd := &cobra.Command{
		Use:     "go_hsm",
		Version: Version,
		Short:   "Hardware Security Module server and utilities",
		Long: `A flexible HSM server and utility tool for PIN block operations 
and other cryptographic functions for payment card processing.`,
		SilenceErrors: true,
		SilenceUsage:  true,
		PersistentPreRunE: func(_ *cobra.Command, _ []string) error {
			config.SetConfigFile(cfgFile)

			if err := config.Initialize(); err != nil {
				return fmt.Errorf("failed to initialize configuration: %w", err)
			}

			return nil
		},
	}

	// Add persistent flags that affect all commands.
	rootCmd.PersistentFlags().
		StringVar(
			&cfgFile,
			"config",
			"",
			"config file (default searches ./config.yaml, binary dir, $HOME/.go_hsm/config.yaml)",
		)

	// Add global flags that can override config file settings.
	rootCmd.PersistentFlags().
		String("log-level", "info", "logging level (debug, info, warn, error)")
	rootCmd.PersistentFlags().String("log-format", "", "logging format (human, json)")
	rootCmd.PersistentFlags().String("plugin-path", "plugins", "path to plugin directory")

	// Bind persistent flags to the single shared config Viper instance.
	if err := config.BindPFlag("log.level", rootCmd.PersistentFlags().Lookup("log-level")); err != nil {
		return nil, fmt.Errorf("bind log-level flag: %w", err)
	}

	if err := config.BindPFlag("log.format", rootCmd.PersistentFlags().Lookup("log-format")); err != nil {
		return nil, fmt.Errorf("bind log-format flag: %w", err)
	}

	if err := config.BindPFlag("plugin.path", rootCmd.PersistentFlags().Lookup("plugin-path")); err != nil {
		return nil, fmt.Errorf("bind plugin-path flag: %w", err)
	}

	// Register all commands.
	if err := RegisterCommands(rootCmd); err != nil {
		return nil, fmt.Errorf("failed to register commands: %w", err)
	}

	return rootCmd, nil
}
