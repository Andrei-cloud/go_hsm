package plugins

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/internal/hsm"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/hsmplugin"
	"github.com/rs/zerolog/log"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// maxRandomBytes bounds one RandomBytes call: padding and nonces, never bulk data.
const maxRandomBytes = 4096

var (
	errNilModule        = errors.New("nil module")
	errNoExportedMemory = errors.New("no memory exported")
	errMemoryRead       = errors.New("failed to read memory")
)

// HostFunctions provides WASM host functions for plugins to use.
type HostFunctions struct {
	runtime wazero.Runtime
	builder wazero.HostModuleBuilder
	hsm     hsm.HSMInterface
}

// NewHostFunctions creates a new host functions provider.
func NewHostFunctions(runtime wazero.Runtime, hsmInstance hsm.HSMInterface) *HostFunctions {
	return &HostFunctions{
		runtime: runtime,
		builder: runtime.NewHostModuleBuilder("env"),
		hsm:     hsmInstance,
	}
}

// Register adds all host functions to the WASM runtime with zero-reflection direct calls.
func (h *HostFunctions) Register(ctx context.Context) error {
	h.registerLogFunctions()
	h.registerCryptoFunctions()

	if _, err := h.builder.Instantiate(ctx); err != nil {
		return fmt.Errorf("failed to instantiate host functions module: %w", err)
	}

	return nil
}

func (h *HostFunctions) registerLogFunctions() {
	logParams := []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			h.logDebug(ctx, mod, api.DecodeU32(stack[0]), api.DecodeU32(stack[1]))
		}), logParams, []api.ValueType{}).
		Export("log_debug")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			h.logInfo(ctx, mod, api.DecodeU32(stack[0]), api.DecodeU32(stack[1]))
		}), logParams, []api.ValueType{}).
		Export("log_info")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			h.logError(ctx, mod, api.DecodeU32(stack[0]), api.DecodeU32(stack[1]))
		}), logParams, []api.ValueType{}).
		Export("log_error")
}

func (h *HostFunctions) registerCryptoFunctions() {
	lmkParams := []api.ValueType{
		api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32,
	}
	u64Result := []api.ValueType{api.ValueTypeI64}

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.encryptUnderLMK(
				ctx, mod,
				api.DecodeU32(stack[0]), api.DecodeU32(stack[1]),
				api.DecodeU32(stack[2]), api.DecodeU32(stack[3]),
				api.DecodeU32(stack[4]),
			)
		}), lmkParams, u64Result).
		Export("EncryptUnderLMK")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.decryptUnderLMK(
				ctx, mod,
				api.DecodeU32(stack[0]), api.DecodeU32(stack[1]),
				api.DecodeU32(stack[2]), api.DecodeU32(stack[3]),
				api.DecodeU32(stack[4]),
			)
		}), lmkParams, u64Result).
		Export("DecryptUnderLMK")

	pinParams := []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.pinUnderLMK(ctx, mod, stack, true)
		}), pinParams, u64Result).
		Export("EncryptPINUnderLMK")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.pinUnderLMK(ctx, mod, stack, false)
		}), pinParams, u64Result).
		Export("DecryptPINUnderLMK")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.generateRandomKey(ctx, mod, api.DecodeU32(stack[0]))
		}), []api.ValueType{api.ValueTypeI32}, u64Result).
		Export("RandomKey")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.randomBytes(ctx, mod, api.DecodeU32(stack[0]))
		}), []api.ValueType{api.ValueTypeI32}, u64Result).
		Export("RandomBytes")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.firmwareVersion(ctx, mod)
		}), []api.ValueType{}, u64Result).
		Export("FirmwareVersion")
}

// readMemory safely reads bytes from WASM module memory.
func readMemory(mod api.Module, ptr, size uint32) ([]byte, error) {
	if mod == nil {
		return nil, errNilModule
	}

	memory := mod.Memory()
	if memory == nil {
		return nil, errNoExportedMemory
	}

	data, ok := memory.Read(ptr, size)
	if !ok {
		return nil, fmt.Errorf("%w at %d[%d]", errMemoryRead, ptr, size)
	}

	return data, nil
}

// writeResultToGuest allocates guest linear memory via Alloc, writes data into it,
// and returns the packed ptr<<32|len Buffer value (or 0 on failure).
func writeResultToGuest(ctx context.Context, mod api.Module, data []byte, label string) uint64 {
	if len(data) == 0 || len(data) > math.MaxUint32 {
		return 0
	}

	allocFn := mod.ExportedFunction("Alloc")
	if allocFn == nil {
		log.Error().Str("label", label).Msg("guest module missing Alloc export")

		return 0
	}

	ptr, err := AllocBuffer(ctx, mod, allocFn, data)
	if err != nil {
		log.Error().Err(err).Str("label", label).Msg("failed to write result to guest memory")

		return 0
	}

	return hsmplugin.PackResult(ptr, uint32(len(data))) //nolint:gosec // length verified <= math.MaxUint32 above.
}

func (h *HostFunctions) logDebug(ctx context.Context, mod api.Module, ptr, size uint32) {
	data, err := readMemory(mod, ptr, size)
	if err != nil {
		log.Error().Err(err).Msg("failed to read debug log message")

		return
	}

	log.Debug().
		Str("source", "wasm").
		Str("request_id", RequestIDFromContext(ctx)).
		Msg(string(data))
}

func (h *HostFunctions) logInfo(ctx context.Context, mod api.Module, ptr, size uint32) {
	data, err := readMemory(mod, ptr, size)
	if err != nil {
		log.Error().Err(err).Msg("failed to read info log message")

		return
	}

	log.Info().
		Str("source", "wasm").
		Str("request_id", RequestIDFromContext(ctx)).
		Msg(string(data))
}

func (h *HostFunctions) logError(ctx context.Context, mod api.Module, ptr, size uint32) {
	data, err := readMemory(mod, ptr, size)
	if err != nil {
		log.Error().Err(err).Msg("failed to read error log message")

		return
	}

	log.Error().
		Str("source", "wasm").
		Str("request_id", RequestIDFromContext(ctx)).
		Msg(string(data))
}

func (h *HostFunctions) hsmCryptoOperation(
	ctx context.Context,
	mod api.Module,
	dataPtr, dataLen, typePtr, typeLen, schemeTagRaw uint32,
	isEncrypt bool,
) uint64 {
	data, err := readMemory(mod, dataPtr, dataLen)
	if err != nil {
		log.Error().Err(err).Msg("failed to read data for crypto operation")

		return 0
	}

	keyType, err := readMemory(mod, typePtr, typeLen)
	if err != nil {
		log.Error().Err(err).Msg("failed to read key type")

		return 0
	}

	schemeTag := byte(schemeTagRaw)

	var result []byte
	if isEncrypt {
		result, err = h.hsm.EncryptKeyWithVariantScheme(data, string(keyType), schemeTag)
	} else {
		result, err = h.hsm.DecryptKeyWithVariantScheme(data, string(keyType), schemeTag)
	}

	if err != nil {
		log.Error().Err(err).Msg("failed to perform crypto operation")

		return 0
	}

	defer clear(result)

	return writeResultToGuest(ctx, mod, result, "crypto result")
}

func (h *HostFunctions) encryptUnderLMK(
	ctx context.Context,
	mod api.Module,
	dataPtr, dataLen, typePtr, typeLen, schemeTagRaw uint32,
) uint64 {
	return h.hsmCryptoOperation(ctx, mod, dataPtr, dataLen, typePtr, typeLen, schemeTagRaw, true)
}

func (h *HostFunctions) decryptUnderLMK(
	ctx context.Context,
	mod api.Module,
	dataPtr, dataLen, typePtr, typeLen, schemeTagRaw uint32,
) uint64 {
	return h.hsmCryptoOperation(ctx, mod, dataPtr, dataLen, typePtr, typeLen, schemeTagRaw, false)
}

func (h *HostFunctions) generateRandomKey(ctx context.Context, mod api.Module, length uint32) uint64 {
	key, err := h.hsm.GenerateRandomKey(int(length))
	if err != nil {
		log.Error().Err(err).Msg("failed to generate random key")

		return 0
	}
	defer clear(key)

	return writeResultToGuest(ctx, mod, key, "random key")
}

// randomBytes answers a plugin's RandomBytes call with length bytes from
// crypto/rand, written into the plugin's memory. Unlike RandomKey it applies no
// key length rule and no DES parity, so it serves padding and other plain
// random data. It returns 0 for a length of 0 or above maxRandomBytes, or on
// failure.
func (h *HostFunctions) randomBytes(ctx context.Context, mod api.Module, length uint32) uint64 {
	if length == 0 || length > maxRandomBytes {
		log.Error().Uint32("length", length).Msg("random bytes length out of range")

		return 0
	}

	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		log.Error().Err(err).Msg("failed to read random bytes")

		return 0
	}
	defer clear(buf)

	return writeResultToGuest(ctx, mod, buf, "random bytes")
}

// firmwareVersion answers a plugin's FirmwareVersion call with the HSM firmware string.
func (h *HostFunctions) firmwareVersion(ctx context.Context, mod api.Module) uint64 {
	ver := []byte(h.hsm.FirmwareVersion())
	if len(ver) == 0 {
		log.Error().Msg("firmware version is empty")

		return 0
	}

	return writeResultToGuest(ctx, mod, ver, "firmware version")
}

// pinUnderLMK answers EncryptPINUnderLMK (encrypt) or DecryptPINUnderLMK. The guest
// passes the PIN (clear or under the LMK) and the 12-digit account number. The result
// written back starts with a two-character status, so the guest can answer the right
// error code: "00" followed by the PIN, or an HSM error code alone ("14" for a PIN
// under the LMK that is invalid for this account, "24" for a PIN length out of range,
// "15" for bad input, "68" otherwise).
func (h *HostFunctions) pinUnderLMK(ctx context.Context, mod api.Module, stack []uint64, encrypt bool) uint64 {
	view, err := readMemory(mod, api.DecodeU32(stack[0]), api.DecodeU32(stack[1]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read PIN for PIN under LMK")

		return writeResultToGuest(ctx, mod, []byte(errorcodes.Err15.CodeOnly()), "pin under lmk")
	}

	// readMemory returns a view into guest linear memory; copy the sensitive PIN
	// into a host slice so clearing it zeroes host memory, not the guest's.
	value := make([]byte, len(view))
	copy(value, view)

	defer clear(value)

	account, err := readMemory(mod, api.DecodeU32(stack[2]), api.DecodeU32(stack[3]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read account number for PIN under LMK")

		return writeResultToGuest(ctx, mod, []byte(errorcodes.Err15.CodeOnly()), "pin under lmk")
	}

	var out string
	if encrypt {
		out, err = h.hsm.EncryptPINUnderLMK(string(value), string(account))
	} else {
		out, err = h.hsm.DecryptPINUnderLMK(string(value), string(account))
	}

	if err != nil {
		log.Error().Err(err).Bool("encrypt", encrypt).Msg("PIN under LMK failed")

		return writeResultToGuest(ctx, mod, []byte(pinUnderLMKErrorCode(err)), "pin under lmk")
	}

	result := []byte(pinUnderLMKOK + out)
	defer clear(result)

	return writeResultToGuest(ctx, mod, result, "pin under lmk")
}

// pinUnderLMKOK is the status prefix of a successful PIN under LMK result.
const pinUnderLMKOK = "00"

// pinUnderLMKErrorCode maps a PIN under LMK failure to its HSM error code.
func pinUnderLMKErrorCode(err error) string {
	switch {
	case errors.Is(err, cryptoutils.ErrPINUnderLMKInvalid):
		return errorcodes.Err14.CodeOnly()
	case errors.Is(err, cryptoutils.ErrPINUnderLMKLength):
		return errorcodes.Err24.CodeOnly()
	case errors.Is(err, cryptoutils.ErrPINUnderLMKAccount):
		return errorcodes.Err15.CodeOnly()
	default:
		return errorcodes.Err68.CodeOnly()
	}
}
