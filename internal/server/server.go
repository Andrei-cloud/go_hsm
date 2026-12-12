// Package server wraps the TCP server and HSM logic for processing HSM commands.
package server

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	anetserver "github.com/andrei-cloud/anet/server"
	"github.com/andrei-cloud/go_hsm/internal/config"
	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/internal/plugins"
	"github.com/andrei-cloud/go_hsm/pkg/common"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

const (
	defaultServerMaxConns              = 1000
	defaultServerMaxConcurrentHandlers = 10000
	defaultServerReadTimeout           = 30 * time.Second
	defaultServerWriteTimeout          = 30 * time.Second
	defaultServerKeepAliveInterval     = 30 * time.Second
	defaultServerShutdownTimeout       = 5 * time.Second
	minCommandLength                   = 2
)

var (
	errMalformedRequest     = errors.New("malformed request")
	errPluginManagerMissing = errors.New("plugin manager load failed")
)

// logAdapter implements anet.Logger using zerolog.
type logAdapter struct{}

func (l logAdapter) Print(v ...any) {
	log.Info().Msg(fmt.Sprint(v...))
}

func (l logAdapter) Printf(format string, v ...any) {
	log.Info().Msgf(format, v...)
}

func (l logAdapter) Infof(format string, v ...any) {
	log.Info().Msgf(format, v...)
}

func (l logAdapter) Warnf(format string, v ...any) {
	log.Warn().Msgf(format, v...)
}

func (l logAdapter) Errorf(format string, v ...any) {
	log.Error().Msgf(format, v...)
}

// ServerOption defines functional options for Server.
type ServerOption func(*Server)

// WithServerContext sets the parent context for the server lifecycle.
func WithServerContext(ctx context.Context) ServerOption {
	return func(s *Server) {
		if ctx != nil {
			s.ctx = ctx
		}
	}
}

// WithConfig sets server network configuration from config.Config.
func WithConfig(cfg *config.Config) ServerOption {
	return func(s *Server) {
		if cfg != nil {
			s.cfg = cfg
		}
	}
}

// Server handles HSM requests over TCP by delegating to WASM plugins.
type Server struct {
	ctx           context.Context //nolint:containedctx // Server lifecycle context passed to plugin executions.
	address       string
	cfg           *config.Config
	srv           *anetserver.Server
	pluginManager atomic.Pointer[plugins.PluginManager]
	requestSeq    atomic.Uint64
	activeConns   atomic.Int32
}

// NewServer configures and returns a new Server listening on the given address using the provided PluginManager.
func NewServer(address string, pm *plugins.PluginManager, opts ...ServerOption) (*Server, error) {
	srv := &Server{ //nolint:exhaustruct_v5 // optional fields populated below via options and atomic stores.
		ctx:     context.Background(),
		address: address,
	}

	for _, opt := range opts {
		opt(srv)
	}

	srv.pluginManager.Store(pm)

	serverCfg := buildAnetServerConfig(srv.cfg)
	handler := anetserver.HandlerFunc(srv.handle)

	netSrv, err := anetserver.NewServer(address, handler, serverCfg)
	if err != nil {
		return nil, fmt.Errorf("server setup failed: %w", err)
	}

	srv.srv = netSrv

	return srv, nil
}

// Start begins listening for connections and processing requests.
func (s *Server) Start() error {
	log.Info().Str("address", s.address).Msg("server started")

	if err := s.srv.Start(); err != nil {
		return fmt.Errorf("start tcp server: %w", err)
	}

	return nil
}

// Stop gracefully shuts down the server.
func (s *Server) Stop() error {
	if err := s.srv.Stop(); err != nil {
		return fmt.Errorf("stop tcp server: %w", err)
	}

	return nil
}

// ActiveConns returns the current number of active connections being processed.
func (s *Server) ActiveConns() int32 {
	return s.activeConns.Load()
}

// PluginManager returns the currently active PluginManager.
func (s *Server) PluginManager() *plugins.PluginManager {
	return s.pluginManager.Load()
}

// SetPluginManager atomically replaces the active PluginManager and drains/closes
// the previous one asynchronously so in-flight requests can finish cleanly.
func (s *Server) SetPluginManager(newPM *plugins.PluginManager) {
	old := s.pluginManager.Swap(newPM)
	if old == nil || old == newPM {
		return
	}

	go func() {
		if err := old.Close(); err != nil {
			log.Error().Err(err).Msg("failed to close old plugin manager")
		}
	}()
}

// ClosePluginManager closes the currently active PluginManager, if any.
func (s *Server) ClosePluginManager() error {
	current := s.pluginManager.Swap(nil)
	if current == nil {
		return nil
	}

	if err := current.Close(); err != nil {
		return fmt.Errorf("close active plugin manager: %w", err)
	}

	return nil
}

func (s *Server) nextRequestID() string {
	seq := s.requestSeq.Add(1)

	return fmt.Sprintf("%016x-%08x", time.Now().UnixNano(), seq)
}

// incrementCode returns the next command code by incrementing the second character.
func (s *Server) incrementCode(cmd string) string {
	buf := []byte(cmd)
	if len(buf) < minCommandLength {
		return cmd
	}

	if buf[1] == 'Z' {
		buf[1] = 'A'
	} else {
		buf[1]++
	}

	return string(buf)
}

// errorResponse constructs an error response with code 68.
func (s *Server) errorResponse(cmd string) []byte {
	return []byte(s.incrementCode(cmd) + errorcodes.Err68.CodeOnly())
}

// handle routes an incoming framed HSM request to the matching WASM plugin.
func (s *Server) handle(conn *anetserver.ServerConn, data []byte) ([]byte, error) {
	s.activeConns.Add(1)
	defer s.activeConns.Add(-1)

	if len(data) < minCommandLength {
		return nil, errMalformedRequest
	}

	requestID := s.nextRequestID()
	if isLogLevelEnabled(zerolog.DebugLevel) {
		log.Debug().
			Str("event", "handle_start").
			Str("client_ip", remoteAddr(conn)).
			Str("request_id", requestID).
			Msg("starting request handling")
	}

	cmd := string(data[:minCommandLength])
	payload := data[minCommandLength:]

	manager := s.pluginManager.Load()
	if manager == nil {
		log.Error().
			Str("event", "plugin_manager_load_error").
			Str("request_id", requestID).
			Msg("failed to load plugin manager")

		return nil, errPluginManagerMissing
	}

	ctx := plugins.WithRequestID(srvContextOrDefault(s), requestID)
	resp, execErr := manager.ExecuteCommandWithContext(ctx, cmd, payload)

	if execErr != nil {
		resp = s.errorResponse(cmd)
		logExecutionError(conn, cmd, execErr)
	}

	logRequestOutcome(conn, cmd, requestID, data, resp, execErr)

	return resp, nil
}

func buildAnetServerConfig(cfg *config.Config) *anetserver.ServerConfig {
	serverCfg := &anetserver.ServerConfig{
		MaxConns:              defaultServerMaxConns,
		MaxConcurrentHandlers: defaultServerMaxConcurrentHandlers,
		ReadTimeout:           defaultServerReadTimeout,
		WriteTimeout:          defaultServerWriteTimeout,
		IdleTimeout:           0 * time.Second,
		KeepAliveInterval:     defaultServerKeepAliveInterval,
		ShutdownTimeout:       defaultServerShutdownTimeout,
		Logger:                logAdapter{},
	}

	if cfg == nil {
		return serverCfg
	}

	applyPositiveInt(&serverCfg.MaxConns, cfg.Server.MaxConns)
	applyPositiveInt(&serverCfg.MaxConcurrentHandlers, cfg.Server.MaxConcurrentHandlers)
	applyPositiveDuration(&serverCfg.ReadTimeout, cfg.Server.ReadTimeout)
	applyPositiveDuration(&serverCfg.WriteTimeout, cfg.Server.WriteTimeout)
	applyPositiveDuration(&serverCfg.IdleTimeout, cfg.Server.IdleTimeout)
	applyPositiveDuration(&serverCfg.KeepAliveInterval, cfg.Server.KeepAliveInterval)
	applyPositiveDuration(&serverCfg.ShutdownTimeout, cfg.Server.ShutdownTimeout)

	return serverCfg
}

func applyPositiveInt(dst *int, val int) {
	if val > 0 {
		*dst = val
	}
}

func applyPositiveDuration(dst *time.Duration, val time.Duration) {
	if val > 0 {
		*dst = val
	}
}

func remoteAddr(conn *anetserver.ServerConn) string {
	if conn != nil && conn.Conn != nil && conn.Conn.RemoteAddr() != nil {
		return conn.Conn.RemoteAddr().String()
	}

	return ""
}

func isLogLevelEnabled(level zerolog.Level) bool {
	return zerolog.GlobalLevel() <= level && log.Logger.GetLevel() <= level
}

func logExecutionError(conn *anetserver.ServerConn, cmd string, execErr error) {
	if !isLogLevelEnabled(zerolog.WarnLevel) {
		return
	}

	client := remoteAddr(conn)
	if errors.Is(execErr, plugins.ErrUnknownCommand) {
		log.Warn().
			Str("event", "unknown_command").
			Str("client_ip", client).
			Str("command", cmd).
			Msg("Command not recognized, responding with error code")

		return
	}

	log.Error().
		Str("event", "plugin_error").
		Str("client_ip", client).
		Str("command", cmd).
		Err(execErr).
		Msg("Plugin execution failed")
}

func logRequestOutcome(
	conn *anetserver.ServerConn,
	cmd, requestID string,
	req, resp []byte,
	execErr error,
) {
	if execErr == nil && !isLogLevelEnabled(zerolog.InfoLevel) {
		return
	}

	client := remoteAddr(conn)
	reqStr := common.FormatData(req)
	respStr := common.FormatData(resp)

	if execErr != nil {
		log.Error().
			Str("event", "request_processed").
			Str("client_ip", client).
			Str("command", cmd).
			Str("request_id", requestID).
			Str("request", reqStr).
			Str("response", respStr).
			Err(execErr).
			Msg("command execution failed")

		return
	}

	log.Info().
		Str("event", "request_processed").
		Str("client_ip", client).
		Str("command", cmd).
		Str("request_id", requestID).
		Str("request", reqStr).
		Str("response", respStr).
		Msg("command processed")
}

func srvContextOrDefault(s *Server) context.Context {
	if s != nil && s.ctx != nil {
		return s.ctx
	}

	return context.Background()
}
