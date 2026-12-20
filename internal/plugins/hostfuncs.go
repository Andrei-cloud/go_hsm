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
	"github.com/andrei-cloud/go_hsm/pkg/keyblocklmk"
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
	h.registerKeyBlockFunctions()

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

func (h *HostFunctions) registerKeyBlockFunctions() {
	u64Result := []api.ValueType{api.ValueTypeI64}
	twoBufParams := []api.ValueType{api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32, api.ValueTypeI32}
	threeBufParams := []api.ValueType{
		api.ValueTypeI32, api.ValueTypeI32,
		api.ValueTypeI32, api.ValueTypeI32,
		api.ValueTypeI32, api.ValueTypeI32,
	}
	oneBufParams := []api.ValueType{api.ValueTypeI32, api.ValueTypeI32}

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.wrapLMKKeyBlock(ctx, mod, stack)
		}), threeBufParams, u64Result).
		Export("WrapLMKKeyBlock")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.unwrapLMKKeyBlock(ctx, mod, stack)
		}), twoBufParams, u64Result).
		Export("UnwrapLMKKeyBlock")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.pinUnderKeyBlockLMK(ctx, mod, stack, true)
		}), threeBufParams, u64Result).
		Export("EncryptPINUnderKeyBlockLMK")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.pinUnderKeyBlockLMK(ctx, mod, stack, false)
		}), threeBufParams, u64Result).
		Export("DecryptPINUnderKeyBlockLMK")

	h.builder.NewFunctionBuilder().
		WithGoModuleFunction(api.GoModuleFunc(func(ctx context.Context, mod api.Module, stack []uint64) {
			stack[0] = h.lmkTypeForID(ctx, mod, api.DecodeU32(stack[0]), api.DecodeU32(stack[1]))
		}), oneBufParams, u64Result).
		Export("LMKTypeForID")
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

// wrapLMKKeyBlock answers WrapLMKKeyBlock(headerAndOptPtr, headerAndOptLen, keyPtr, keyLen, lmkIDPtr, lmkIDLen).
// Returns "00" + wrapped ASCII key block ('S...'), or a 2-character payShield error code.
func (h *HostFunctions) wrapLMKKeyBlock(ctx context.Context, mod api.Module, stack []uint64) uint64 {
	hdrView, err := readMemory(mod, api.DecodeU32(stack[0]), api.DecodeU32(stack[1]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read key block header template")

		return writeStatusCode(ctx, mod, errorcodes.Err83.CodeOnly(), "wrap key block")
	}

	keyView, err := readMemory(mod, api.DecodeU32(stack[2]), api.DecodeU32(stack[3]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read clear key for key block wrap")

		return writeStatusCode(ctx, mod, errorcodes.Err15.CodeOnly(), "wrap key block")
	}

	clearKey := make([]byte, len(keyView))
	copy(clearKey, keyView)

	defer clear(clearKey)

	lmkIDBytes, err := readOptionalMemory(mod, api.DecodeU32(stack[4]), api.DecodeU32(stack[5]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read LMK ID for key block wrap")

		return writeStatusCode(ctx, mod, errorcodes.Err13.CodeOnly(), "wrap key block")
	}

	header, optBlocks, err := parseWrapTemplate(hdrView)
	if err != nil {
		log.Error().Err(err).Msg("invalid key block header template")

		return writeStatusCode(ctx, mod, errorcodes.Err83.CodeOnly(), "wrap key block")
	}

	wrapped, err := h.hsm.WrapKeyBlock(header, optBlocks, clearKey, string(lmkIDBytes))
	if err != nil {
		log.Error().Err(err).Msg("key block wrap failed")

		return writeStatusCode(ctx, mod, keyBlockErrorCode(err, true), "wrap key block")
	}

	result := make([]byte, 0, len(pinUnderLMKOK)+len(wrapped))
	result = append(result, pinUnderLMKOK...)
	result = append(result, wrapped...)

	return writeResultToGuest(ctx, mod, result, "wrap key block")
}

// unwrapLMKKeyBlock answers UnwrapLMKKeyBlock(blockPtr, blockLen, lmkIDPtr, lmkIDLen).
// Returns "00" + 16-byte raw ASCII header + clear key bytes, or a 2-character payShield error code.
func (h *HostFunctions) unwrapLMKKeyBlock(ctx context.Context, mod api.Module, stack []uint64) uint64 {
	blockView, err := readMemory(mod, api.DecodeU32(stack[0]), api.DecodeU32(stack[1]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read key block for unwrap")

		return writeStatusCode(ctx, mod, errorcodes.Err83.CodeOnly(), "unwrap key block")
	}

	lmkIDBytes, err := readOptionalMemory(mod, api.DecodeU32(stack[2]), api.DecodeU32(stack[3]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read LMK ID for unwrap")

		return writeStatusCode(ctx, mod, errorcodes.Err13.CodeOnly(), "unwrap key block")
	}

	unwrapped, err := h.hsm.UnwrapKeyBlock(blockView, string(lmkIDBytes))
	if err != nil {
		log.Error().Err(err).Msg("key block unwrap failed")

		return writeStatusCode(ctx, mod, keyBlockErrorCode(err, false), "unwrap key block")
	}
	defer clear(unwrapped.ClearKey)

	result := make([]byte, 0, len(pinUnderLMKOK)+len(unwrapped.RawHeader)+len(unwrapped.ClearKey))
	result = append(result, pinUnderLMKOK...)
	result = append(result, unwrapped.RawHeader...)
	result = append(result, unwrapped.ClearKey...)

	defer clear(result)

	return writeResultToGuest(ctx, mod, result, "unwrap key block")
}

// pinUnderKeyBlockLMK answers EncryptPINUnderKeyBlockLMK (encrypt) or DecryptPINUnderKeyBlockLMK.
// Parameters: valuePtr, valueLen, accountPtr, accountLen, lmkIDPtr, lmkIDLen.
// Returns "00" + output ('J' + 32H or clear PIN) or a 2-character HSM error code.
func (h *HostFunctions) pinUnderKeyBlockLMK(
	ctx context.Context,
	mod api.Module,
	stack []uint64,
	encrypt bool,
) uint64 {
	view, err := readMemory(mod, api.DecodeU32(stack[0]), api.DecodeU32(stack[1]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read PIN for key block PIN under LMK")

		return writeStatusCode(ctx, mod, errorcodes.Err15.CodeOnly(), "pin under key block lmk")
	}

	value := make([]byte, len(view))
	copy(value, view)

	defer clear(value)

	account, err := readMemory(mod, api.DecodeU32(stack[2]), api.DecodeU32(stack[3]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read account for key block PIN under LMK")

		return writeStatusCode(ctx, mod, errorcodes.Err15.CodeOnly(), "pin under key block lmk")
	}

	lmkID, err := readOptionalMemory(mod, api.DecodeU32(stack[4]), api.DecodeU32(stack[5]))
	if err != nil {
		log.Error().Err(err).Msg("failed to read LMK ID for key block PIN under LMK")

		return writeStatusCode(ctx, mod, errorcodes.Err13.CodeOnly(), "pin under key block lmk")
	}

	var out string
	if encrypt {
		out, err = h.hsm.EncryptPINUnderKeyBlockLMK(string(value), string(account), string(lmkID))
	} else {
		out, err = h.hsm.DecryptPINUnderKeyBlockLMK(string(value), string(account), string(lmkID))
	}

	if err != nil {
		log.Error().Err(err).Bool("encrypt", encrypt).Msg("PIN under key block LMK failed")

		return writeStatusCode(ctx, mod, pinUnderLMKErrorCode(err), "pin under key block lmk")
	}

	result := []byte(pinUnderLMKOK + out)
	defer clear(result)

	return writeResultToGuest(ctx, mod, result, "pin under key block lmk")
}

// lmkTypeForID answers LMKTypeForID(lmkIDPtr, lmkIDLen) with "00V" (variant), "00K" (key-block),
// or "13" (invalid / unregistered LMK ID).
func (h *HostFunctions) lmkTypeForID(ctx context.Context, mod api.Module, ptr, size uint32) uint64 {
	idBytes, err := readMemory(mod, ptr, size)
	if err != nil {
		return writeStatusCode(ctx, mod, errorcodes.Err13.CodeOnly(), "lmk type")
	}

	lmkType, found := h.hsm.LMKType(string(idBytes))
	if !found {
		return writeStatusCode(ctx, mod, errorcodes.Err13.CodeOnly(), "lmk type")
	}

	if lmkType == hsm.LMKTypeKeyBlock {
		return writeResultToGuest(ctx, mod, []byte(pinUnderLMKOK+"K"), "lmk type")
	}

	return writeResultToGuest(ctx, mod, []byte(pinUnderLMKOK+"V"), "lmk type")
}

func readOptionalMemory(mod api.Module, ptr, size uint32) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}

	return readMemory(mod, ptr, size)
}

func writeStatusCode(ctx context.Context, mod api.Module, code, label string) uint64 {
	return writeResultToGuest(ctx, mod, []byte(code), label)
}

func parseWrapTemplate(raw []byte) (keyblocklmk.Header, []keyblocklmk.OptionalBlock, error) {
	if len(raw) < keyblocklmk.HeaderSize {
		return keyblocklmk.Header{}, nil, fmt.Errorf("%w: template too short", keyblocklmk.ErrKeyBlockFormat)
	}

	header, _, err := keyblocklmk.ParseHeader(raw[:keyblocklmk.HeaderSize])
	if err != nil {
		return keyblocklmk.Header{}, nil, fmt.Errorf("parse header template: %w", err)
	}

	var optBlocks []keyblocklmk.OptionalBlock

	if len(raw) > keyblocklmk.HeaderSize {
		blocks, consumed, optErr := keyblocklmk.ParseOptionalBlocks(
			raw[keyblocklmk.HeaderSize:],
			int(header.OptionalBlocks),
		)
		if optErr != nil {
			return keyblocklmk.Header{}, nil, fmt.Errorf("parse optional blocks: %w", optErr)
		}

		if keyblocklmk.HeaderSize+consumed != len(raw) {
			return keyblocklmk.Header{}, nil, fmt.Errorf("%w: trailing template bytes", keyblocklmk.ErrKeyBlockFormat)
		}

		optBlocks = blocks
	}

	return header, optBlocks, nil
}

func keyBlockErrorCode(err error, isWrap bool) string {
	switch {
	case errors.Is(err, keyblocklmk.ErrMACVerificationFailed):
		return errorcodes.ErrA4.CodeOnly()
	case errors.Is(err, keyblocklmk.ErrKeyBlockFormat):
		return errorcodes.Err83.CodeOnly()
	case errors.Is(err, hsm.ErrInvalidLMKID):
		return errorcodes.Err13.CodeOnly()
	case errors.Is(err, hsm.ErrIncompatibleKeyBlockLMKID):
		return errorcodes.ErrA3.CodeOnly()
	case isWrap:
		return errorcodes.ErrB2.CodeOnly()
	default:
		return errorcodes.Err68.CodeOnly()
	}
}

// pinUnderLMKOK is the status prefix of a successful PIN under LMK result.
const pinUnderLMKOK = "00"

// pinUnderLMKErrorCode maps a PIN under LMK failure to its HSM error code.
func pinUnderLMKErrorCode(err error) string {
	switch {
	case errors.Is(err, cryptoutils.ErrPINUnderLMKTag):
		return errorcodes.Err46.CodeOnly()
	case errors.Is(err, cryptoutils.ErrPINUnderLMKInvalid):
		return errorcodes.Err14.CodeOnly()
	case errors.Is(err, cryptoutils.ErrPINUnderLMKLength):
		return errorcodes.Err24.CodeOnly()
	case errors.Is(err, cryptoutils.ErrPINUnderLMKAccount):
		return errorcodes.Err15.CodeOnly()
	case errors.Is(err, hsm.ErrInvalidLMKID):
		return errorcodes.Err13.CodeOnly()
	case errors.Is(err, hsm.ErrIncompatibleKeyBlockLMKID):
		return errorcodes.ErrA3.CodeOnly()
	default:
		return errorcodes.Err68.CodeOnly()
	}
}
