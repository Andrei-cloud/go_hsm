//go:build wasm

package logic

//go:wasm-module env
//export EncryptUnderLMK
func wasmEncryptUnderLMK(
	plainKeyPtr, plainKeyLen, keyTypeStrPtr, keyTypeStrLen, schemeTagRaw uint32,
) uint64

//go:wasm-module env
//export DecryptUnderLMK
func wasmDecryptUnderLMK(
	encryptedKeyPtr, encryptedKeyLen, keyTypeStrPtr, keyTypeStrLen, schemeTagRaw uint32,
) uint64

//go:wasm-module env
//export log_info
func wasmLogInfo(s string)

//go:wasm-module env
//export log_error
func wasmLogError(s string)

//go:wasm-module env
//export log_debug
func wasmLogDebug(s string)

//go:wasm-module env
//export RandomKey
func wasmRandomKey(length uint32) uint64

//go:wasm-module env
//export RandomBytes
func wasmRandomBytes(length uint32) uint64

//go:wasm-module env
//export FirmwareVersion
func wasmFirmwareVersion() uint64

//go:wasm-module env
//export EncryptPINUnderLMK
func wasmEncryptPINUnderLMK(pinPtr, pinLen, accountPtr, accountLen uint32) uint64

//go:wasm-module env
//export DecryptPINUnderLMK
func wasmDecryptPINUnderLMK(encPtr, encLen, accountPtr, accountLen uint32) uint64

//go:wasm-module env
//export WrapLMKKeyBlock
func wasmWrapLMKKeyBlock(
	headerPtr, headerLen, keyPtr, keyLen, lmkIDPtr, lmkIDLen uint32,
) uint64

//go:wasm-module env
//export UnwrapLMKKeyBlock
func wasmUnwrapLMKKeyBlock(
	blockPtr, blockLen, lmkIDPtr, lmkIDLen uint32,
) uint64

//go:wasm-module env
//export EncryptPINUnderKeyBlockLMK
func wasmEncryptPINUnderKeyBlockLMK(
	pinPtr, pinLen, accountPtr, accountLen, lmkIDPtr, lmkIDLen uint32,
) uint64

//go:wasm-module env
//export DecryptPINUnderKeyBlockLMK
func wasmDecryptPINUnderKeyBlockLMK(
	encPtr, encLen, accountPtr, accountLen, lmkIDPtr, lmkIDLen uint32,
) uint64

//go:wasm-module env
//export LMKTypeForID
func wasmLMKTypeForID(lmkIDPtr, lmkIDLen uint32) uint64
