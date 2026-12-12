package plugins

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/hsm"
	"github.com/andrei-cloud/go_hsm/pkg/hsmplugin"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// encodeSection wraps payload in a WASM section (id + uleb128 length + payload).
// Payload must be < 128 bytes.
func encodeSection(id byte, payload []byte) []byte {
	out := make([]byte, 0, 2+len(payload))
	out = append(out, id, byte(len(payload))) //nolint:gosec // test helper payloads are < 128 bytes.

	return append(out, payload...)
}

// buildTestGuestWASM constructs a minimal valid WASM 1.0 module exporting memory,
// Alloc (returning ptr<<32|size with a bump pointer starting at 1024), and thin
// wrappers calling env.FirmwareVersion, env.RandomBytes, and env.log_info.
func buildTestGuestWASM() []byte {
	const (
		secType   = 1
		secImport = 2
		secFunc   = 3
		secMemory = 5
		secGlobal = 6
		secExport = 7
		secCode   = 10
	)

	typeSec := encodeSection(secType, []byte{
		3,
		0x60, 0, 1, 0x7E,
		0x60, 1, 0x7F, 1, 0x7E,
		0x60, 2, 0x7F, 0x7F, 0,
	})

	imp := []byte{3}
	imp = appendImportFunc(imp, "env", "FirmwareVersion", 0)
	imp = appendImportFunc(imp, "env", "RandomBytes", 1)
	imp = appendImportFunc(imp, "env", "log_info", 2)
	importSec := encodeSection(secImport, imp)

	funcSec := encodeSection(secFunc, []byte{4, 1, 0, 1, 2})
	memSec := encodeSection(secMemory, []byte{1, 0x00, 1})
	globalSec := encodeSection(secGlobal, []byte{
		1,
		0x7F, 0x01,
		0x41, 0x80, 0x08, // i32.const 1024
		0x0B,
	})

	exp := []byte{5}
	exp = appendExport(exp, "memory", 0x02, 0)
	exp = appendExport(exp, "Alloc", 0x00, 3)
	exp = appendExport(exp, "call_firmware_version", 0x00, 4)
	exp = appendExport(exp, "call_random_bytes", 0x00, 5)
	exp = appendExport(exp, "call_log_info", 0x00, 6)
	exportSec := encodeSection(secExport, exp)

	allocBody := []byte{
		1, 1, 0x7F,
		0x23, 0,
		0x22, 1,
		0x20, 0,
		0x6A,
		0x24, 0,
		0x20, 1,
		0xAD,
		0x42, 0x20,
		0x86,
		0x20, 0,
		0xAD,
		0x84,
		0x0B,
	}
	fwBody := []byte{0, 0x10, 0, 0x0B}
	randBody := []byte{0, 0x20, 0, 0x10, 1, 0x0B}
	logBody := []byte{0, 0x20, 0, 0x20, 1, 0x10, 2, 0x0B}

	code := []byte{4}

	for _, body := range [][]byte{allocBody, fwBody, randBody, logBody} {
		code = append(code, byte(len(body))) //nolint:gosec // test function bodies are < 128 bytes.
		code = append(code, body...)
	}

	codeSec := encodeSection(secCode, code)

	sections := [][]byte{typeSec, importSec, funcSec, memSec, globalSec, exportSec, codeSec}

	totalLen := 8
	for _, sec := range sections {
		totalLen += len(sec)
	}

	wasm := make([]byte, 0, totalLen)
	wasm = append(wasm, 0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00)

	for _, sec := range sections {
		wasm = append(wasm, sec...)
	}

	return wasm
}

func appendImportFunc(dst []byte, mod, name string, typeIdx byte) []byte {
	dst = append(dst, byte(len(mod))) //nolint:gosec // short test ASCII identifier.
	dst = append(dst, mod...)
	dst = append(dst, byte(len(name))) //nolint:gosec // short test ASCII identifier.
	dst = append(dst, name...)

	return append(dst, 0x00, typeIdx)
}

func appendExport(dst []byte, name string, kind, idx byte) []byte {
	dst = append(dst, byte(len(name))) //nolint:gosec // short test ASCII identifier.
	dst = append(dst, name...)

	return append(dst, kind, idx)
}

type testGuestEnv struct {
	runtime wazero.Runtime
	guest   api.Module
}

func setupTestGuest(t *testing.T, firmwareVersion string) testGuestEnv {
	t.Helper()

	ctx := context.Background()

	hsmInst, err := hsm.NewHSM(firmwareVersion, false)
	if err != nil {
		t.Fatalf("NewHSM failed: %v", err)
	}

	runtime := wazero.NewRuntime(ctx)

	t.Cleanup(func() { _ = runtime.Close(ctx) })

	hostFuncs := NewHostFunctions(runtime, hsmInst)
	if err := hostFuncs.Register(ctx); err != nil {
		t.Fatalf("HostFunctions.Register failed: %v", err)
	}

	guest, err := runtime.Instantiate(ctx, buildTestGuestWASM())
	if err != nil {
		t.Fatalf("failed to instantiate test guest WASM: %v", err)
	}

	t.Cleanup(func() { _ = guest.Close(ctx) })

	return testGuestEnv{runtime: runtime, guest: guest}
}

func TestRequestIDContext(t *testing.T) {
	t.Parallel()

	if got := RequestIDFromContext(context.Background()); got != "" {
		t.Fatalf("expected empty request ID on bare context, got %q", got)
	}

	ctx := WithRequestID(context.Background(), "req-42")
	if got := RequestIDFromContext(ctx); got != "req-42" {
		t.Fatalf("RequestIDFromContext = %q, want %q", got, "req-42")
	}
}

func TestHostFunctions_DeadStubsRemoved(t *testing.T) {
	t.Parallel()

	env := setupTestGuest(t, "7000-TEST")

	envMod := env.runtime.Module("env")
	if envMod == nil {
		t.Fatal("expected env host module to be registered")
	}

	defs := envMod.ExportedFunctionDefinitions()
	if _, ok := defs["json_parse"]; ok {
		t.Fatal("dead json_parse host function should not be exported")
	}

	if _, ok := defs["json_stringify"]; ok {
		t.Fatal("dead json_stringify host function should not be exported")
	}
}

func TestHostFunctions_AllocBufferEmptyPayload(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	env := setupTestGuest(t, "7000-TEST")

	ptr, err := AllocBuffer(ctx, env.guest, env.guest.ExportedFunction("Alloc"), nil)
	if err != nil {
		t.Fatalf("AllocBuffer(nil) returned error: %v", err)
	}

	if ptr != 0 {
		t.Fatalf("AllocBuffer(nil) ptr = %d, want 0", ptr)
	}
}

func TestHostFunctions_FirmwareVersion(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	env := setupTestGuest(t, "7000-TEST")

	res, err := env.guest.ExportedFunction("call_firmware_version").Call(ctx)
	if err != nil {
		t.Fatalf("call_firmware_version failed: %v", err)
	}

	ptr, size := hsmplugin.UnpackResult(res[0])
	if ptr < 1024 {
		t.Fatalf("expected guest pointer >= 1024 (high 32 bits of Alloc), got %d", ptr)
	}

	data, err := ReadBuffer(env.guest, hsmplugin.Buffer(res[0]))
	if err != nil {
		t.Fatalf("ReadBuffer failed: %v", err)
	}

	if int(size) != len("7000-TEST") || string(data) != "7000-TEST" {
		t.Fatalf("firmware version = %q (size %d), want %q", string(data), size, "7000-TEST")
	}
}

func TestHostFunctions_RandomBytes(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	env := setupTestGuest(t, "7000-TEST")

	res, err := env.guest.ExportedFunction("call_random_bytes").Call(ctx, 16)
	if err != nil {
		t.Fatalf("call_random_bytes failed: %v", err)
	}

	ptr, size := hsmplugin.UnpackResult(res[0])
	if ptr < 1024 {
		t.Fatalf("expected guest pointer >= 1024, got %d", ptr)
	}

	if size != 16 {
		t.Fatalf("random bytes size = %d, want 16", size)
	}
}

func TestHostFunctions_LogInfoPropagatesRequestID(t *testing.T) {
	ctx := context.Background()
	env := setupTestGuest(t, "7000-TEST")

	var buf bytes.Buffer

	origLogger := log.Logger
	log.Logger = zerolog.New(&buf).Level(zerolog.InfoLevel)

	t.Cleanup(func() { log.Logger = origLogger })

	msg := []byte("hello from guest")

	ptr, err := AllocBuffer(ctx, env.guest, env.guest.ExportedFunction("Alloc"), msg)
	if err != nil {
		t.Fatalf("AllocBuffer failed: %v", err)
	}

	reqCtx := WithRequestID(ctx, "req-xyz-99")
	if _, err := env.guest.ExportedFunction("call_log_info").Call(reqCtx, uint64(ptr), uint64(len(msg))); err != nil {
		t.Fatalf("call_log_info failed: %v", err)
	}

	logged := buf.String()
	if !strings.Contains(logged, `"request_id":"req-xyz-99"`) || !strings.Contains(logged, "hello from guest") {
		t.Fatalf("unexpected log output: %s", logged)
	}
}
