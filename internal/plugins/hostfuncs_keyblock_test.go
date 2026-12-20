package plugins

import (
	"bytes"
	"context"
	"encoding/hex"
	"testing"

	"github.com/andrei-cloud/go_hsm/internal/hsm"
	"github.com/andrei-cloud/go_hsm/pkg/hsmplugin"
	"github.com/stretchr/testify/require"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// buildKeyBlockTestGuestWASM builds a minimal WASM 1.0 module exporting memory, Alloc,
// and thin wrappers calling env.WrapLMKKeyBlock, env.UnwrapLMKKeyBlock,
// env.EncryptPINUnderKeyBlockLMK, env.DecryptPINUnderKeyBlockLMK, and env.LMKTypeForID.
func buildKeyBlockTestGuestWASM() []byte {
	const (
		secType   = 1
		secImport = 2
		secFunc   = 3
		secMemory = 5
		secGlobal = 6
		secExport = 7
		secCode   = 10
	)

	// Type signatures:
	// 0: (i32) -> (i64)                            [Alloc]
	// 1: (i32,i32,i32,i32,i32,i32) -> (i64)        [WrapLMKKeyBlock, Encrypt/DecryptPINUnderKeyBlockLMK]
	// 2: (i32,i32,i32,i32) -> (i64)                [UnwrapLMKKeyBlock]
	// 3: (i32,i32) -> (i64)                        [LMKTypeForID]
	typeSec := encodeSection(secType, []byte{
		4,
		0x60, 1, 0x7F, 1, 0x7E,
		0x60, 6, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 0x7F, 1, 0x7E,
		0x60, 4, 0x7F, 0x7F, 0x7F, 0x7F, 1, 0x7E,
		0x60, 2, 0x7F, 0x7F, 1, 0x7E,
	})

	// Imports (func indices 0..4):
	imp := []byte{5}
	imp = appendImportFunc(imp, "env", "WrapLMKKeyBlock", 1)
	imp = appendImportFunc(imp, "env", "UnwrapLMKKeyBlock", 2)
	imp = appendImportFunc(imp, "env", "EncryptPINUnderKeyBlockLMK", 1)
	imp = appendImportFunc(imp, "env", "DecryptPINUnderKeyBlockLMK", 1)
	imp = appendImportFunc(imp, "env", "LMKTypeForID", 3)
	importSec := encodeSectionULEB(secImport, imp)

	// Local funcs (indices 5..10): Alloc(0), wrap(1), unwrap(2), encPin(1), decPin(1), lmkType(3)
	funcSec := encodeSection(secFunc, []byte{6, 0, 1, 2, 1, 1, 3})
	memSec := encodeSection(secMemory, []byte{1, 0x00, 1})
	globalSec := encodeSection(secGlobal, []byte{
		1,
		0x7F, 0x01,
		0x41, 0x80, 0x08, // i32.const 1024
		0x0B,
	})

	exp := []byte{7}
	exp = appendExport(exp, "memory", 0x02, 0)
	exp = appendExport(exp, "Alloc", 0x00, 5)
	exp = appendExport(exp, "call_wrap", 0x00, 6)
	exp = appendExport(exp, "call_unwrap", 0x00, 7)
	exp = appendExport(exp, "call_enc_pin", 0x00, 8)
	exp = appendExport(exp, "call_dec_pin", 0x00, 9)
	exp = appendExport(exp, "call_lmk_type", 0x00, 10)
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
	wrapBody := []byte{0, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x20, 5, 0x10, 0, 0x0B}
	unwrapBody := []byte{0, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x10, 1, 0x0B}
	encPinBody := []byte{0, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x20, 5, 0x10, 2, 0x0B}
	decPinBody := []byte{0, 0x20, 0, 0x20, 1, 0x20, 2, 0x20, 3, 0x20, 4, 0x20, 5, 0x10, 3, 0x0B}
	lmkTypeBody := []byte{0, 0x20, 0, 0x20, 1, 0x10, 4, 0x0B}

	code := []byte{6}
	for _, body := range [][]byte{allocBody, wrapBody, unwrapBody, encPinBody, decPinBody, lmkTypeBody} {
		code = append(code, byte(len(body))) //nolint:gosec // tiny test function bodies.
		code = append(code, body...)
	}

	codeSec := encodeSection(secCode, code)
	sections := [][]byte{typeSec, importSec, funcSec, memSec, globalSec, exportSec, codeSec}

	wasm := []byte{0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00}
	for _, sec := range sections {
		wasm = append(wasm, sec...)
	}

	return wasm
}

func encodeSectionULEB(id byte, payload []byte) []byte {
	out := []byte{id}
	length := len(payload)

	for {
		chunk := byte(length & 0x7F)
		length >>= 7

		if length != 0 {
			chunk |= 0x80
		}

		out = append(out, chunk)

		if length == 0 {
			break
		}
	}

	return append(out, payload...)
}

func setupKeyBlockGuest(t *testing.T) testGuestEnv {
	t.Helper()

	ctx := context.Background()

	reg, err := hsm.NewDefaultLMKRegistry()
	require.NoError(t, err)
	require.NoError(t, reg.RegisterKeyBlockLMK("02", "0102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20"))

	hsmInst, err := hsm.NewHSMWithRegistry("7000-TEST", false, reg)
	require.NoError(t, err)

	runtime := wazero.NewRuntime(ctx)

	t.Cleanup(func() { _ = runtime.Close(ctx) })

	hostFuncs := NewHostFunctions(runtime, hsmInst)
	require.NoError(t, hostFuncs.Register(ctx))

	guest, err := runtime.Instantiate(ctx, buildKeyBlockTestGuestWASM())
	require.NoError(t, err)
	t.Cleanup(func() { _ = guest.Close(ctx) })

	return testGuestEnv{runtime: runtime, guest: guest}
}

func writeGuestBuf(ctx context.Context, t *testing.T, guest api.Module, data []byte) (uint64, uint64) {
	t.Helper()

	if len(data) == 0 {
		return 0, 0
	}

	ptr, err := AllocBuffer(ctx, guest, guest.ExportedFunction("Alloc"), data)
	require.NoError(t, err)

	return uint64(ptr), uint64(len(data))
}

func TestHostFunctions_KeyBlockWrapUnwrapAndErrors(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	guest := setupKeyBlockGuest(t).guest

	clearKey, err := hex.DecodeString("0123456789ABCDEFFEDCBA9876543210")
	require.NoError(t, err)

	// Wrap under LMK 01 with 1 optional block ("0005L").
	template := []byte("10000P0TB00N0101" + "0005L")
	hdrPtr, hdrLen := writeGuestBuf(ctx, t, guest, template)
	keyPtr, keyLen := writeGuestBuf(ctx, t, guest, clearKey)
	idPtr, idLen := writeGuestBuf(ctx, t, guest, []byte("01"))

	res, err := guest.ExportedFunction("call_wrap").Call(ctx, hdrPtr, hdrLen, keyPtr, keyLen, idPtr, idLen)
	require.NoError(t, err)

	wrapResp, err := ReadBuffer(guest, hsmplugin.Buffer(res[0]))
	require.NoError(t, err)
	require.Equal(t, "00", string(wrapResp[:2]))

	wrappedBlock := wrapResp[2:]
	require.Equal(t, "S10101P0TB00N01010005L", string(wrappedBlock[:22]))

	// Unwrap with matching LMK ID "01".
	blkPtr, blkLen := writeGuestBuf(ctx, t, guest, wrappedBlock)
	res, err = guest.ExportedFunction("call_unwrap").Call(ctx, blkPtr, blkLen, idPtr, idLen)
	require.NoError(t, err)

	unwrapResp, err := ReadBuffer(guest, hsmplugin.Buffer(res[0]))
	require.NoError(t, err)
	require.Equal(t, "00", string(unwrapResp[:2]))
	require.Equal(t, "10101P0TB00N0101", string(unwrapResp[2:18]))
	require.True(t, bytes.Equal(clearKey, unwrapResp[18:]))

	// Unwrap with mismatched LMK ID "02" -> "A3".
	id02Ptr, id02Len := writeGuestBuf(ctx, t, guest, []byte("02"))
	res, err = guest.ExportedFunction("call_unwrap").Call(ctx, blkPtr, blkLen, id02Ptr, id02Len)
	require.NoError(t, err)
	errResp, err := ReadBuffer(guest, hsmplugin.Buffer(res[0]))
	require.NoError(t, err)
	require.Equal(t, "A3", string(errResp))

	// Unwrap with unknown LMK ID "99" -> "13".
	id99Ptr, id99Len := writeGuestBuf(ctx, t, guest, []byte("99"))
	res, err = guest.ExportedFunction("call_unwrap").Call(ctx, blkPtr, blkLen, id99Ptr, id99Len)
	require.NoError(t, err)
	errResp, err = ReadBuffer(guest, hsmplugin.Buffer(res[0]))
	require.NoError(t, err)
	require.Equal(t, "13", string(errResp))

	// Unwrap tampered MAC -> "A4".
	tampered := append([]byte(nil), wrappedBlock...)
	if tampered[len(tampered)-1] == '0' {
		tampered[len(tampered)-1] = '1'
	} else {
		tampered[len(tampered)-1] = '0'
	}

	tPtr, tLen := writeGuestBuf(ctx, t, guest, tampered)
	res, err = guest.ExportedFunction("call_unwrap").Call(ctx, tPtr, tLen, 0, 0)
	require.NoError(t, err)
	errResp, err = ReadBuffer(guest, hsmplugin.Buffer(res[0]))
	require.NoError(t, err)
	require.Equal(t, "A4", string(errResp))

	// Unwrap malformed block -> "83".
	badPtr, badLen := writeGuestBuf(ctx, t, guest, []byte("Sbad"))
	res, err = guest.ExportedFunction("call_unwrap").Call(ctx, badPtr, badLen, 0, 0)
	require.NoError(t, err)
	errResp, err = ReadBuffer(guest, hsmplugin.Buffer(res[0]))
	require.NoError(t, err)
	require.Equal(t, "83", string(errResp))
}

func TestHostFunctions_PINUnderKeyBlockLMKAndLMKType(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	guest := setupKeyBlockGuest(t).guest

	// LMKTypeForID checks.
	for _, check := range []struct {
		id   string
		want string
	}{
		{"00", "00V"},
		{"01", "00K"},
		{"02", "00K"},
		{"99", "13"},
	} {
		ptr, size := writeGuestBuf(ctx, t, guest, []byte(check.id))
		res, err := guest.ExportedFunction("call_lmk_type").Call(ctx, ptr, size)
		require.NoError(t, err)

		got, err := ReadBuffer(guest, hsmplugin.Buffer(res[0]))
		require.NoError(t, err)
		require.Equal(t, check.want, string(got))
	}

	// Encrypt and decrypt PIN under Key-Block LMK 01 ('J' + 32H).
	pinPtr, pinLen := writeGuestBuf(ctx, t, guest, []byte("4321"))
	accPtr, accLen := writeGuestBuf(ctx, t, guest, []byte("400000123456"))
	id01Ptr, id01Len := writeGuestBuf(ctx, t, guest, []byte("01"))

	res, err := guest.ExportedFunction("call_enc_pin").Call(ctx, pinPtr, pinLen, accPtr, accLen, id01Ptr, id01Len)
	require.NoError(t, err)

	encResp, err := ReadBuffer(guest, hsmplugin.Buffer(res[0]))
	require.NoError(t, err)
	require.Equal(t, "00", string(encResp[:2]))

	encPIN := encResp[2:]
	require.Len(t, encPIN, 33)
	require.Equal(t, byte('J'), encPIN[0])

	encPtr, encLen := writeGuestBuf(ctx, t, guest, encPIN)
	res, err = guest.ExportedFunction("call_dec_pin").Call(ctx, encPtr, encLen, accPtr, accLen, id01Ptr, id01Len)
	require.NoError(t, err)

	decResp, err := ReadBuffer(guest, hsmplugin.Buffer(res[0]))
	require.NoError(t, err)
	require.Equal(t, "004321", string(decResp))

	// Invalid tag on decrypt -> "46".
	badTagPtr, badTagLen := writeGuestBuf(ctx, t, guest, []byte("12345"))
	res, err = guest.ExportedFunction("call_dec_pin").Call(ctx, badTagPtr, badTagLen, accPtr, accLen, id01Ptr, id01Len)
	require.NoError(t, err)

	tagResp, err := ReadBuffer(guest, hsmplugin.Buffer(res[0]))
	require.NoError(t, err)
	require.Equal(t, "46", string(tagResp))
}
