package server

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/andrei-cloud/anet"
	"github.com/andrei-cloud/go_hsm/internal/config"
	"github.com/andrei-cloud/go_hsm/internal/hsm"
	"github.com/andrei-cloud/go_hsm/internal/plugins"
	"github.com/andrei-cloud/go_hsm/internal/server"
	"github.com/spf13/cobra"
)

// TestRunServeKeepsServingUntilCanceled guards against the regression where
// runServe treated anet's non-blocking Start() as blocking: Start returned
// nil immediately, runServe took that as "server stopped" and exited with
// code 0 before the port could serve any traffic.
func TestRunServeKeepsServingUntilCanceled(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve port: %v", err)
	}

	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port

	if err := listener.Close(); err != nil {
		t.Fatalf("failed to release port: %v", err)
	}

	cfg := config.Get()
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.Port = port
	cfg.Plugin.Path = t.TempDir()
	cfg.Plugin.ExecutionTimeout = 2 * time.Second
	cfg.Plugin.PoolSize = 2

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := NewServeCommand()
	cmd.SetContext(ctx)

	serveErr := make(chan error, 1)

	go func() { serveErr <- runServe(cmd, nil) }()

	// The port must accept connections while the server is running.
	dialWhenReady(t, address, serveErr)

	// The command must stay running until the context is canceled.
	select {
	case err := <-serveErr:
		t.Fatalf("runServe exited while server should still be running (err: %v)", err)
	case <-time.After(300 * time.Millisecond):
	}

	cancel()

	waitToReturn(t, serveErr)
}

// TestRunServePortFlagOverridesConfig guards against the config-layering bug
// where --host/--port were bound to the global viper while runServe read
// host/port from config.Get() (populated by a different viper instance), so
// the flags were silently ignored and config.yaml always won.
func TestRunServePortFlagOverridesConfig(t *testing.T) {
	// Reserve two free ports: one for the config value, one for the flag.
	// The server must bind the flag's port, not the config's.
	flagListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve flag port: %v", err)
	}

	flagAddress := flagListener.Addr().String()
	flagPort := flagListener.Addr().(*net.TCPAddr).Port

	if err := flagListener.Close(); err != nil {
		t.Fatalf("failed to release flag port: %v", err)
	}

	cfgListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve config port: %v", err)
	}

	cfgPort := cfgListener.Addr().(*net.TCPAddr).Port

	if err := cfgListener.Close(); err != nil {
		t.Fatalf("failed to release config port: %v", err)
	}

	if flagPort == cfgPort {
		t.Fatalf("reserved identical ports: %d", flagPort)
	}

	cfg := config.Get()
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.Port = cfgPort
	cfg.Plugin.Path = t.TempDir()
	cfg.Plugin.ExecutionTimeout = 2 * time.Second
	cfg.Plugin.PoolSize = 2

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := NewServeCommand()

	if err := cmd.Flags().Set("port", strconv.Itoa(flagPort)); err != nil {
		t.Fatalf("failed to set --port flag: %v", err)
	}

	cmd.SetContext(ctx)

	serveErr := make(chan error, 1)

	go func() { serveErr <- runServe(cmd, nil) }()

	// Must become reachable on the flag's port, not the config's.
	dialWhenReady(t, flagAddress, serveErr)

	select {
	case err := <-serveErr:
		t.Fatalf("runServe exited while server should still be running (err: %v)", err)
	case <-time.After(300 * time.Millisecond):
	}

	cancel()

	waitToReturn(t, serveErr)
}

// dialWhenReady dials address until a connection is accepted, failing the
// test if runServe returns, or if nothing accepts within the deadline.
func dialWhenReady(t *testing.T, address string, serveErr chan error) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)

	for {
		conn, dialErr := net.Dial("tcp", address)
		if dialErr == nil {
			if closeErr := conn.Close(); closeErr != nil {
				t.Fatalf("failed to close probe connection: %v", closeErr)
			}

			return
		}

		select {
		case err := <-serveErr:
			t.Fatalf("runServe returned before serving on %s (err: %v)", address, err)
		default:
		}

		if time.Now().After(deadline) {
			t.Fatalf("server never accepted a connection on %s: %v", address, dialErr)
		}

		time.Sleep(20 * time.Millisecond)
	}
}

// waitToReturn waits for runServe to return after cancellation without error.
func waitToReturn(t *testing.T, serveErr chan error) {
	t.Helper()

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("runServe returned error after cancel: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("runServe did not return after context cancellation")
	}
}

// TestPluginPathFlagOverridesConfig guards against the config-layering bug
// where --plugin-path was bound to the global viper while runServe read the
// plugin directory from config.Get(), so the flag was silently ignored.
func TestPluginPathFlagOverridesConfig(t *testing.T) {
	cfg := config.Get()
	configured := cfg.Plugin.Path
	cfg.Plugin.Path = "from-config"

	t.Cleanup(func() { cfg.Plugin.Path = configured })

	// A stand-in for the root command, which owns the persistent flag.
	root := &cobra.Command{Use: "go_hsm"}
	root.PersistentFlags().String("plugin-path", "plugins", "path to plugin directory")

	serve := NewServeCommand()
	root.AddCommand(serve)

	if got := resolvePluginPath(serve, cfg); got != "from-config" {
		t.Fatalf("without the flag, plugin path %q, want the configured one", got)
	}

	if err := root.PersistentFlags().Set("plugin-path", "from-flag"); err != nil {
		t.Fatalf("failed to set --plugin-path flag: %v", err)
	}

	if got := resolvePluginPath(serve, cfg); got != "from-flag" {
		t.Fatalf("plugin path %q, want the flag's", got)
	}
}

func TestStartReloadLoopStopIsIdempotent(t *testing.T) {
	ctx := t.Context()

	hsmInst, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("NewHSM failed: %v", err)
	}

	pm := plugins.NewPluginManager(ctx, hsmInst)
	defer func() { _ = pm.Close() }()

	srv, err := server.NewServer("127.0.0.1:0", pm)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}

	stopReload := startReloadLoop(ctx, srv, hsmInst, config.Get(), t.TempDir())
	stopReload()
	stopReload()
}

func TestResolveHeaderLength(t *testing.T) {
	tests := []struct {
		name      string
		cfgHeader int
		flagValue string
		want      int
	}{
		{
			name:      "uninitialized config falls back to default",
			cfgHeader: 0,
			flagValue: "",
			want:      config.DefaultHeaderLength,
		},
		{
			name:      "uses configured header length when flag unset",
			cfgHeader: 12,
			flagValue: "",
			want:      12,
		},
		{
			name:      "flag overrides configured header length",
			cfgHeader: 12,
			flagValue: "8",
			want:      8,
		},
		{
			name:      "explicit default flag still overrides configured value",
			cfgHeader: 12,
			flagValue: "4",
			want:      4,
		},
	}

	for _, testCase := range tests {
		t.Run(testCase.name, func(t *testing.T) {
			var cfg config.Config

			cfg.Server.HeaderLength = testCase.cfgHeader
			cmd := NewServeCommand()

			if testCase.flagValue != "" {
				if err := cmd.Flags().Set("header-length", testCase.flagValue); err != nil {
					t.Fatalf("failed to set --header-length: %v", err)
				}
			}

			got, err := resolveHeaderLength(cmd, &cfg)
			if err != nil {
				t.Fatalf("resolveHeaderLength() unexpected error: %v", err)
			}

			if got != testCase.want {
				t.Fatalf("resolveHeaderLength() = %d, want %d", got, testCase.want)
			}
		})
	}
}

func TestResolveHeaderLengthInvalid(t *testing.T) {
	for _, invalid := range []int{0, -1, 256} {
		t.Run("invalid flag "+strconv.Itoa(invalid), func(t *testing.T) {
			var cfg config.Config

			cfg.Server.HeaderLength = 4
			cmd := NewServeCommand()

			if err := cmd.Flags().Set("header-length", strconv.Itoa(invalid)); err != nil {
				t.Fatalf("failed to set --header-length: %v", err)
			}

			_, err := resolveHeaderLength(cmd, &cfg)
			if !errors.Is(err, config.ErrInvalidHeaderLength) {
				t.Fatalf("resolveHeaderLength() error = %v, want %v", err, config.ErrInvalidHeaderLength)
			}
		})
	}

	for _, invalid := range []int{-1, 256} {
		t.Run("invalid config "+strconv.Itoa(invalid), func(t *testing.T) {
			var cfg config.Config

			cfg.Server.HeaderLength = invalid
			cmd := NewServeCommand()

			_, err := resolveHeaderLength(cmd, &cfg)
			if !errors.Is(err, config.ErrInvalidHeaderLength) {
				t.Fatalf("resolveHeaderLength() error = %v, want %v", err, config.ErrInvalidHeaderLength)
			}
		})
	}
}

func TestRunServeHeaderLengthFlagOverridesConfig(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve port: %v", err)
	}

	address := listener.Addr().String()
	port := listener.Addr().(*net.TCPAddr).Port

	if err := listener.Close(); err != nil {
		t.Fatalf("failed to release port: %v", err)
	}

	cfg := config.Get()
	origHeaderLen := cfg.Server.HeaderLength
	cfg.Server.Host = "127.0.0.1"
	cfg.Server.Port = port
	cfg.Server.HeaderLength = 12
	cfg.Plugin.Path = t.TempDir()
	cfg.Plugin.ExecutionTimeout = 2 * time.Second
	cfg.Plugin.PoolSize = 2

	t.Cleanup(func() { cfg.Server.HeaderLength = origHeaderLen })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cmd := NewServeCommand()
	if err := cmd.Flags().Set("header-length", "8"); err != nil {
		t.Fatalf("failed to set --header-length flag: %v", err)
	}

	cmd.SetContext(ctx)

	serveErr := make(chan error, 1)

	go func() { serveErr <- runServe(cmd, nil) }()

	dialWhenReady(t, address, serveErr)

	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to server at %s: %v", address, err)
	}
	defer conn.Close()

	frameCfg := anet.FrameConfig{HeaderSize: 8}
	if err := frameCfg.Write(conn, []byte("SW000001ZZ")); err != nil {
		t.Fatalf("failed to write request frame: %v", err)
	}

	resp, err := frameCfg.Read(conn)
	if err != nil {
		t.Fatalf("failed to read response frame: %v", err)
	}

	if string(resp) != "SW000001ZA68" {
		t.Fatalf("response = %q, want %q", string(resp), "SW000001ZA68")
	}

	cancel()

	waitToReturn(t, serveErr)
}

func TestRunServeInvalidHeaderLengthFailsFast(t *testing.T) {
	for _, invalid := range []string{"0", "-1", "256"} {
		t.Run("header-length="+invalid, func(t *testing.T) {
			cmd := NewServeCommand()
			if err := cmd.Flags().Set("header-length", invalid); err != nil {
				t.Fatalf("failed to set --header-length: %v", err)
			}

			cmd.SetContext(t.Context())

			err := runServe(cmd, nil)
			if !errors.Is(err, config.ErrInvalidHeaderLength) {
				t.Fatalf("runServe() error = %v, want %v", err, config.ErrInvalidHeaderLength)
			}
		})
	}
}

func TestBuildHSMInstanceWithCustomKeyBlockLMKs(t *testing.T) {
	var cfg config.Config

	cfg.LMK.KeyBlocks = map[string]string{
		"02": "FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210",
	}

	inst, err := buildHSMInstance(&cfg)
	if err != nil {
		t.Fatalf("buildHSMInstance() error = %v", err)
	}

	lmkType, found02 := inst.LMKType("02")
	if !found02 || lmkType != hsm.LMKTypeKeyBlock {
		t.Fatalf("LMKType(02) = (%v, %v), want LMKTypeKeyBlock", lmkType, found02)
	}

	lmkType01, found01 := inst.LMKType("01")
	if !found01 || lmkType01 != hsm.LMKTypeKeyBlock {
		t.Fatalf("LMKType(01) = (%v, %v), want LMKTypeKeyBlock", lmkType01, found01)
	}

	lmkType00, found00 := inst.LMKType("00")
	if !found00 || lmkType00 != hsm.LMKTypeVariant {
		t.Fatalf("LMKType(00) = (%v, %v), want LMKTypeVariant", lmkType00, found00)
	}

	cfg.LMK.KeyBlocks = map[string]string{"00": "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"}
	if _, err := buildHSMInstance(&cfg); !errors.Is(err, config.ErrInvalidLMKID) {
		t.Fatalf("buildHSMInstance(reserved 00) error = %v, want ErrInvalidLMKID", err)
	}
}
