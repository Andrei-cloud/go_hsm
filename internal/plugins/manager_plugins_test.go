package plugins

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/hsm"
)

func expectedPluginCommands(t *testing.T, scaffoldsDir string) []string {
	t.Helper()

	entries, err := os.ReadDir(scaffoldsDir)
	if err != nil {
		t.Fatalf("read plugin scaffold dir %s: %v", scaffoldsDir, err)
	}

	commands := make([]string, 0, len(entries))

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		commands = append(commands, entry.Name())
	}

	if len(commands) == 0 {
		t.Fatalf("no plugin scaffold directories found in %s", scaffoldsDir)
	}

	return commands
}

func assertPluginsMetadataLoaded(t *testing.T, manager *PluginManager, commands []string) {
	t.Helper()

	for _, cmd := range commands {
		version, desc, author := manager.GetPluginMetadata(cmd)
		if version == "N/A" || desc == "N/A" || author == "N/A" {
			t.Errorf(
				"plugin %s failed to load or returned incomplete metadata (version=%q, desc=%q, author=%q)",
				cmd,
				version,
				desc,
				author,
			)
		}
	}
}

func assertSmokeCommand(
	t *testing.T,
	manager *PluginManager,
	cmd string,
	payload []byte,
	wantPrefix string,
	wantSuffix string,
) {
	t.Helper()

	resp, err := manager.ExecuteCommand(cmd, payload)
	if err != nil {
		t.Fatalf("execute %s plugin: %v", cmd, err)
	}

	got := string(resp)
	if !strings.HasPrefix(got, wantPrefix) || !strings.HasSuffix(got, wantSuffix) {
		t.Fatalf(
			"%s response = %q, want prefix %q and suffix %q",
			cmd,
			got,
			wantPrefix,
			wantSuffix,
		)
	}
}

// TestPluginManager_LoadBuiltPlugins verifies that every TinyGo WASM command plugin
// compiles, initializes under wazero with real host functions, exports valid metadata,
// and executes live NC and B2 smoke requests.
//
// Set GO_HSM_REQUIRE_PLUGINS=1 (used in CI after `make plugins`) to fail if built
// `.wasm` artifacts are absent; otherwise the test skips when `plugins/` has not been built.
func TestPluginManager_LoadBuiltPlugins(t *testing.T) {
	pluginsDir := filepath.Join("..", "..", "plugins")
	scaffoldsDir := filepath.Join("..", "commands", "plugins")
	requirePlugins := os.Getenv("GO_HSM_REQUIRE_PLUGINS") == "1"

	matches, err := filepath.Glob(filepath.Join(pluginsDir, "*.wasm"))
	if err != nil {
		t.Fatalf("glob built plugins: %v", err)
	}

	if len(matches) == 0 {
		if requirePlugins {
			t.Fatalf("GO_HSM_REQUIRE_PLUGINS=1 but no .wasm files found in %s", pluginsDir)
		}

		t.Skip("skipping WASM plugin smoke test: no built plugins in ../../plugins")
	}

	commands := expectedPluginCommands(t, scaffoldsDir)

	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("create HSM instance: %v", err)
	}

	ctx := context.Background()

	manager := NewPluginManager(ctx, hsmInstance, WithPoolSize(2))
	defer func() {
		if closeErr := manager.Close(); closeErr != nil {
			t.Errorf("close plugin manager: %v", closeErr)
		}
	}()

	if err := manager.LoadAll(pluginsDir); err != nil {
		t.Fatalf("load plugins from %s: %v", pluginsDir, err)
	}

	assertPluginsMetadataLoaded(t, manager, commands)
	assertSmokeCommand(t, manager, "NC", nil, "ND00", hsm.FirmwareVersion)
	assertSmokeCommand(t, manager, "B2", []byte("0005HELLO"), "B300", "HELLO")
}

// TestPluginManager_CloseConcurrentExecute ensures Close never races with concurrent
// ExecuteCommand calls on the inFlight WaitGroup.
func TestPluginManager_CloseConcurrentExecute(t *testing.T) {
	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("create HSM instance: %v", err)
	}

	const iterations = 50

	for range iterations {
		manager := NewPluginManager(context.Background(), hsmInstance)

		var workers sync.WaitGroup
		for range 8 {
			workers.Go(func() {
				_, _ = manager.ExecuteCommand("NC", nil)
			})
		}

		if closeErr := manager.Close(); closeErr != nil {
			t.Fatalf("close plugin manager: %v", closeErr)
		}

		workers.Wait()
	}
}
