package plugin

import (
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/config"
	"github.com/spf13/cobra"
)

func TestResolveListPluginDir(t *testing.T) {
	cfg := config.Get()
	origPath := cfg.Plugin.Path

	t.Cleanup(func() {
		cfg.Plugin.Path = origPath
	})

	t.Run("defaults to plugins when config path is empty", func(t *testing.T) {
		cfg.Plugin.Path = ""

		cmd := NewListCommand()
		if got := resolveListPluginDir(cmd); got != "plugins" {
			t.Fatalf("resolveListPluginDir() = %q, want %q", got, "plugins")
		}
	})

	t.Run("uses configured path when flag is unset", func(t *testing.T) {
		dir := t.TempDir()
		cfg.Plugin.Path = dir

		root := &cobra.Command{Use: "go_hsm"}
		root.PersistentFlags().String("plugin-path", "plugins", "path to plugin directory")

		listCmd := NewListCommand()
		root.AddCommand(listCmd)

		if got := resolveListPluginDir(listCmd); got != dir {
			t.Fatalf("resolveListPluginDir() = %q, want %q", got, dir)
		}
	})

	t.Run("explicit --plugin-path flag overrides config", func(t *testing.T) {
		cfg.Plugin.Path = t.TempDir()
		flagDir := t.TempDir()

		root := &cobra.Command{Use: "go_hsm"}
		root.PersistentFlags().String("plugin-path", "plugins", "path to plugin directory")

		listCmd := NewListCommand()
		root.AddCommand(listCmd)

		if err := root.PersistentFlags().Set("plugin-path", flagDir); err != nil {
			t.Fatalf("set --plugin-path flag: %v", err)
		}

		if got := resolveListPluginDir(listCmd); got != flagDir {
			t.Fatalf("resolveListPluginDir() = %q, want %q", got, flagDir)
		}
	})
}
