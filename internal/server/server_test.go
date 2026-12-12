package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/andrei-cloud/anet"
	anetserver "github.com/andrei-cloud/anet/server"
	"github.com/andrei-cloud/go_hsm/internal/config"
	"github.com/andrei-cloud/go_hsm/internal/hsm"
	"github.com/andrei-cloud/go_hsm/internal/plugins"
)

func TestServer_IncrementCode(t *testing.T) {
	s := &Server{}

	tests := []struct {
		input    string
		expected string
	}{
		{"A0", "A1"},
		{"NC", "ND"},
		{"AZ", "AA"},
		{"B9", "B:"},
		{"A", "A"},
		{"", ""},
	}

	for _, tt := range tests {
		result := s.incrementCode(tt.input)
		if result != tt.expected {
			t.Errorf("incrementCode(%q) = %q; expected %q", tt.input, result, tt.expected)
		}
	}
}

func TestServer_HandleMalformedAndUnknown(t *testing.T) {
	ctx := context.Background()
	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("failed to create HSM: %v", err)
	}

	pm := plugins.NewPluginManager(ctx, hsmInstance)
	defer pm.Close()

	srv, err := NewServer("127.0.0.1:18501", pm)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	// Test malformed request (len < 2)
	conn := &anetserver.ServerConn{
		Conn: &fakeNetConn{},
	}
	_, err = srv.handle(conn, []byte("A"))
	if err == nil {
		t.Errorf("expected error for data len < 2, got nil")
	}

	// Test unknown command
	resp, err := srv.handle(conn, []byte("ZZtestdata"))
	if err != nil {
		t.Fatalf("unexpected error on unknown command: %v", err)
	}
	if string(resp) != "ZA68" {
		t.Errorf("expected ZA68, got %q", string(resp))
	}

	// NC has no special-case handling in server; without a loaded plugin it returns ND68.
	resp, err = srv.handle(conn, []byte("NC"))
	if err != nil {
		t.Fatalf("unexpected error on NC without plugin: %v", err)
	}

	if string(resp) != "ND68" {
		t.Errorf("expected ND68, got %q", string(resp))
	}
}

func assertPluginManagerClosed(t *testing.T, manager *plugins.PluginManager, wait time.Duration) {
	t.Helper()

	deadline := time.Now().Add(wait)

	for {
		_, err := manager.ExecuteCommand("NC", nil)
		if err != nil && err.Error() == "plugin manager is closed" {
			return
		}

		if !time.Now().Before(deadline) {
			t.Fatalf("expected plugin manager to be closed, got err=%v", err)
		}

		time.Sleep(10 * time.Millisecond)
	}
}

func TestServer_SetAndClosePluginManager(t *testing.T) {
	ctx := context.Background()

	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("failed to create HSM: %v", err)
	}

	pm1 := plugins.NewPluginManager(ctx, hsmInstance)
	pm2 := plugins.NewPluginManager(ctx, hsmInstance)

	srv, err := NewServer("127.0.0.1:0", pm1)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	if srv.PluginManager() != pm1 {
		t.Fatalf("initial PluginManager mismatch")
	}

	srv.SetPluginManager(pm2)

	if srv.PluginManager() != pm2 {
		t.Fatalf("reloaded PluginManager mismatch")
	}

	assertPluginManagerClosed(t, pm1, 2*time.Second)

	if err := srv.ClosePluginManager(); err != nil {
		t.Fatalf("ClosePluginManager failed: %v", err)
	}

	if srv.PluginManager() != nil {
		t.Fatalf("expected nil PluginManager after ClosePluginManager")
	}

	assertPluginManagerClosed(t, pm2, 0)
}

func TestServer_ActiveConnsTracking(t *testing.T) {
	s := &Server{}
	if s.ActiveConns() != 0 {
		t.Errorf("expected 0 active conns, got %d", s.ActiveConns())
	}
}

func TestServer_FullTCPCycle(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("failed to create HSM: %v", err)
	}

	pm := plugins.NewPluginManager(ctx, hsmInstance)
	defer pm.Close()

	cfg := config.Get()
	addr := "127.0.0.1:18502"

	srv, err := NewServer(addr, pm, WithConfig(cfg), WithServerContext(ctx))
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	go func() {
		_ = srv.Start()
	}()

	// Poll until server is listening
	var conn net.Conn
	for i := 0; i < 50; i++ {
		time.Sleep(20 * time.Millisecond)
		conn, err = net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("failed to connect to server at %s: %v", addr, err)
	}
	defer conn.Close()

	// Send unknown command with 4-byte header "0000" + command "ZZ" + payload "123456"
	req := []byte("0000ZZ123456")
	if err := anet.Write(conn, req); err != nil {
		t.Fatalf("failed to send request: %v", err)
	}

	resp, err := anet.Read(conn)
	if err != nil {
		t.Fatalf("failed to read response: %v", err)
	}

	expected := "0000ZA68"
	if string(resp) != expected {
		t.Errorf("expected response %q, got %q", expected, string(resp))
	}

	_ = srv.Stop()
}

type fakeNetConn struct {
	net.Conn
}

func (f *fakeNetConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{
		IP:   net.ParseIP("127.0.0.1"),
		Port: 12345,
	}
}

func reserveTestAddress(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve test port: %v", err)
	}

	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatalf("failed to release test port: %v", err)
	}

	return addr
}

func startTestServer(t *testing.T, opts ...ServerOption) (*Server, string) {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())

	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		cancel()
		t.Fatalf("failed to create HSM: %v", err)
	}

	manager := plugins.NewPluginManager(ctx, hsmInstance)
	addr := reserveTestAddress(t)

	allOpts := append([]ServerOption{WithServerContext(ctx)}, opts...)

	srv, err := NewServer(addr, manager, allOpts...)
	if err != nil {
		cancel()

		_ = manager.Close()

		t.Fatalf("NewServer() failed: %v", err)
	}

	if err := srv.Start(); err != nil {
		cancel()

		_ = manager.Close()

		t.Fatalf("srv.Start() failed: %v", err)
	}

	t.Cleanup(func() {
		cancel()

		_ = srv.Stop()
		_ = manager.Close()
	})

	return srv, addr
}

func TestServer_HeaderLengthConfiguration(t *testing.T) {
	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("failed to create HSM: %v", err)
	}

	manager := plugins.NewPluginManager(t.Context(), hsmInstance)
	defer manager.Close()

	t.Run("defaults to 4 when unconfigured", func(t *testing.T) {
		srv, err := NewServer("127.0.0.1:0", manager)
		if err != nil {
			t.Fatalf("NewServer() unexpected error: %v", err)
		}

		if srv.HeaderLength() != config.DefaultHeaderLength {
			t.Fatalf("HeaderLength() = %d, want %d", srv.HeaderLength(), config.DefaultHeaderLength)
		}
	})

	t.Run("uninitialized config zero value defaults to 4", func(t *testing.T) {
		var zeroCfg config.Config

		srv, err := NewServer("127.0.0.1:0", manager, WithConfig(&zeroCfg))
		if err != nil {
			t.Fatalf("NewServer() unexpected error: %v", err)
		}

		if srv.HeaderLength() != config.DefaultHeaderLength {
			t.Fatalf("HeaderLength() = %d, want %d", srv.HeaderLength(), config.DefaultHeaderLength)
		}
	})

	t.Run("config header length applied and option overrides config", func(t *testing.T) {
		var cfg config.Config

		cfg.Server.HeaderLength = 12
		cfg.Server.MaxMessageSize = 32768

		srvFromCfg, err := NewServer("127.0.0.1:0", manager, WithConfig(&cfg))
		if err != nil {
			t.Fatalf("NewServer(WithConfig) unexpected error: %v", err)
		}

		if srvFromCfg.HeaderLength() != 12 {
			t.Fatalf("HeaderLength() = %d, want 12", srvFromCfg.HeaderLength())
		}

		srvFromOpt, err := NewServer("127.0.0.1:0", manager, WithConfig(&cfg), WithHeaderLength(8))
		if err != nil {
			t.Fatalf("NewServer(WithHeaderLength) unexpected error: %v", err)
		}

		if srvFromOpt.HeaderLength() != 8 {
			t.Fatalf("HeaderLength() = %d, want 8", srvFromOpt.HeaderLength())
		}
	})
}

func TestServer_HeaderLengthInvalidConfig(t *testing.T) {
	hsmInstance, err := hsm.NewHSM(hsm.FirmwareVersion, false)
	if err != nil {
		t.Fatalf("failed to create HSM: %v", err)
	}

	manager := plugins.NewPluginManager(t.Context(), hsmInstance)
	defer manager.Close()

	invalidOpts := []struct {
		name    string
		opts    []ServerOption
		wantErr error
	}{
		{
			name:    "WithHeaderLength(0)",
			opts:    []ServerOption{WithHeaderLength(0)},
			wantErr: config.ErrInvalidHeaderLength,
		},
		{
			name:    "WithHeaderLength(-1)",
			opts:    []ServerOption{WithHeaderLength(-1)},
			wantErr: config.ErrInvalidHeaderLength,
		},
		{
			name:    "WithHeaderLength(256)",
			opts:    []ServerOption{WithHeaderLength(256)},
			wantErr: config.ErrInvalidHeaderLength,
		},
		{
			name: "config header length negative",
			opts: []ServerOption{WithConfig(func() *config.Config {
				var cfg config.Config

				cfg.Server.HeaderLength = -1

				return &cfg
			}())},
			wantErr: config.ErrInvalidHeaderLength,
		},
		{
			name: "config header length above 255",
			opts: []ServerOption{WithConfig(func() *config.Config {
				var cfg config.Config

				cfg.Server.HeaderLength = 256

				return &cfg
			}())},
			wantErr: config.ErrInvalidHeaderLength,
		},
		{
			name: "config max message size smaller than effective header length",
			opts: []ServerOption{
				WithConfig(func() *config.Config {
					var cfg config.Config

					cfg.Server.MaxMessageSize = 8

					return &cfg
				}()),
				WithHeaderLength(12),
			},
			wantErr: config.ErrInvalidMaxMessageSize,
		},
		{
			name: "config max message size above uint16 max",
			opts: []ServerOption{WithConfig(func() *config.Config {
				var cfg config.Config

				cfg.Server.MaxMessageSize = 65536

				return &cfg
			}())},
			wantErr: config.ErrInvalidMaxMessageSize,
		},
	}

	for _, testCase := range invalidOpts {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := NewServer("127.0.0.1:0", manager, testCase.opts...)
			if !errors.Is(err, testCase.wantErr) {
				t.Fatalf("NewServer() error = %v, want %v", err, testCase.wantErr)
			}
		})
	}
}

func TestServer_ConfigurableHeaderLengthsTCP(t *testing.T) {
	header255 := bytes.Repeat([]byte{'H'}, 255)
	header255[0] = 0x00
	header255[1] = 0x19
	header255[254] = 0xFF

	cases := []struct {
		name      string
		headerLen int
		headers   [][]byte
	}{
		{
			name:      "len_1_ascii_and_binary",
			headerLen: 1,
			headers:   [][]byte{[]byte("A"), {0x00}, {0xFF}},
		},
		{
			name:      "len_4_ascii_ebcdic_binary",
			headerLen: 4,
			headers: [][]byte{
				[]byte("1234"),
				{0xF1, 0xF2, 0xF3, 0xF4},
				{0x00, 0x00, 0x00, 0x01},
			},
		},
		{
			name:      "len_8_ascii_and_binary",
			headerLen: 8,
			headers: [][]byte{
				[]byte("SW000042"),
				{0x00, 0x19, 0xF1, 0xF2, 0x7F, 0x80, 0xFE, 0xFF},
			},
		},
		{
			name:      "len_12_pos_header",
			headerLen: 12,
			headers:   [][]byte{[]byte("POS000000042")},
		},
		{
			name:      "len_16_binary",
			headerLen: 16,
			headers:   [][]byte{bytes.Repeat([]byte{0xA5, 0x19}, 8)},
		},
		{
			name:      "len_255_max_payshield",
			headerLen: 255,
			headers:   [][]byte{header255},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			srv, addr := startTestServer(t, WithHeaderLength(testCase.headerLen))
			if srv.HeaderLength() != testCase.headerLen {
				t.Fatalf("srv.HeaderLength() = %d, want %d", srv.HeaderLength(), testCase.headerLen)
			}

			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				t.Fatalf("dial %s: %v", addr, err)
			}
			defer conn.Close()

			frameCfg := anet.FrameConfig{HeaderSize: testCase.headerLen} //nolint:exhaustruct_v5 // default framing fields.
			for idx, hdr := range testCase.headers {
				req := append(append([]byte(nil), hdr...), []byte("ZZpayload")...)
				if err := frameCfg.Write(conn, req); err != nil {
					t.Fatalf("header[%d] write failed: %v", idx, err)
				}

				resp, err := frameCfg.Read(conn)
				if err != nil {
					t.Fatalf("header[%d] read failed: %v", idx, err)
				}

				want := append(append([]byte(nil), hdr...), []byte("ZA68")...)
				if !bytes.Equal(resp, want) {
					t.Fatalf("header[%d] response = %x, want %x", idx, resp, want)
				}
			}
		})
	}
}

func TestServer_RejectsFrameShorterThanHeaderLength(t *testing.T) {
	_, addr := startTestServer(t, WithHeaderLength(8))

	badConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer badConn.Close()

	// Write a 4-byte wire frame body to a server expecting an 8-byte header.
	if err := anet.Write(badConn, []byte("1234")); err != nil {
		t.Fatalf("write short frame: %v", err)
	}

	_ = badConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if resp, err := anet.Read(badConn); err == nil {
		t.Fatalf("expected error on frame shorter than header length, got response %x", resp)
	}

	// Verify server remains healthy for subsequent valid connections.
	goodConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial valid conn %s: %v", addr, err)
	}
	defer goodConn.Close()

	frameCfg := anet.FrameConfig{HeaderSize: 8} //nolint:exhaustruct_v5 // default framing fields.
	if err := frameCfg.Write(goodConn, []byte("HDR00001ZZ")); err != nil {
		t.Fatalf("write valid frame: %v", err)
	}

	resp, err := frameCfg.Read(goodConn)
	if err != nil {
		t.Fatalf("read valid response: %v", err)
	}

	if string(resp) != "HDR00001ZA68" {
		t.Fatalf("valid response = %q, want %q", string(resp), "HDR00001ZA68")
	}
}

func TestServer_MaxMessageSizeEnforcementTCP(t *testing.T) {
	var cfg config.Config

	cfg.Server.HeaderLength = 4
	cfg.Server.MaxMessageSize = 16

	_, addr := startTestServer(t, WithConfig(&cfg))

	// A 16-byte wire body (4-byte header + 12-byte command/payload) fits within MaxMessageSize.
	okConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer okConn.Close()

	if err := anet.Write(okConn, []byte("1234ZZ0123456789")); err != nil {
		t.Fatalf("write within max message size: %v", err)
	}

	resp, err := anet.Read(okConn)
	if err != nil {
		t.Fatalf("read response within max message size: %v", err)
	}

	if string(resp) != "1234ZA68" {
		t.Fatalf("response = %q, want %q", string(resp), "1234ZA68")
	}

	// A 17-byte wire body exceeds MaxMessageSize (16) and must be rejected cleanly.
	overConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	defer overConn.Close()

	if err := anet.Write(overConn, []byte("1234ZZ01234567890")); err != nil {
		t.Fatalf("write oversized frame: %v", err)
	}

	_ = overConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if resp, err := anet.Read(overConn); err == nil {
		t.Fatalf("expected error on frame exceeding max message size, got response %x", resp)
	}
}

func TestServer_BrokerInteropCustomHeader(t *testing.T) {
	_, addr := startTestServer(t, WithHeaderLength(8))

	frameCfg := anet.FrameConfig{ //nolint:exhaustruct_v5 // default length encoding and max size.
		HeaderSize:     8,
		HeaderEncoding: anet.HeaderASCIIDecimal,
		HeaderPrefix:   []byte("SW"),
	}

	for _, multiplex := range []bool{false, true} {
		name := "queued"
		workers := 4

		if multiplex {
			name = "multiplex"
			workers = 0
		}

		t.Run(name, func(t *testing.T) {
			factory := func(targetAddr string) (anet.PoolItem, error) {
				return net.DialTimeout("tcp", targetAddr, 2*time.Second)
			}

			pool := anet.NewPool(4, factory, addr, nil)
			defer pool.Close()

			brokerCfg := anet.DefaultBrokerConfig()
			brokerCfg.Multiplex = multiplex
			brokerCfg.Frame = frameCfg

			broker := anet.NewBroker([]anet.Pool{pool}, workers, nil, brokerCfg)
			brokerDone := make(chan struct{})

			go func() {
				defer close(brokerDone)

				_ = broker.Start()
			}()

			defer func() {
				broker.Close()
				<-brokerDone
			}()

			const total = 32

			var waitGroup sync.WaitGroup

			errCh := make(chan error, total)

			for idx := range total {
				waitGroup.Go(func() {
					req := []byte(fmt.Sprintf("ZZ%04d", idx))

					resp, err := broker.Send(&req)
					if err != nil {
						errCh <- fmt.Errorf("req %d send: %w", idx, err)

						return
					}

					if string(resp) != "ZA68" {
						errCh <- fmt.Errorf("req %d resp = %q, want ZA68", idx, string(resp))
					}
				})
			}

			waitGroup.Wait()
			close(errCh)

			for sendErr := range errCh {
				t.Error(sendErr)
			}
		})
	}
}
