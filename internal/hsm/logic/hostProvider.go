package logic

import (
	"crypto/des"
	"errors"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/common"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/hsmplugin"
)

var (
	errFirmwareVersionUnavailable = errors.New("failed to get firmware version")
	errEmptyFirmwareVersion       = errors.New("empty firmware version")
	errReadRandomBytes            = errors.New("failed to read random bytes")
	errRandomBytesMismatch        = errors.New("random bytes length mismatch")
)

// randomBytes asks the host for length uniform bytes from its CSPRNG without DES parity.
func randomBytes(length int) ([]byte, error) {
	buf := wasmRandomBytes(uint32(length)) //nolint:gosec // small key/padding lengths.
	if buf == 0 {
		return nil, errReadRandomBytes
	}

	raw := hsmplugin.Buffer(buf).ToBytes()
	if len(raw) != length {
		return nil, errRandomBytesMismatch
	}

	return append([]byte(nil), raw...), nil
}

func randomKey(length int) ([]byte, error) {
	buf := wasmRandomKey(uint32(length))
	if buf == 0 {
		return nil, errors.New("failed to generate random key")
	}

	// Convert the buffer to a byte slice
	key := hsmplugin.Buffer(buf).ToBytes()
	if len(key) != length {
		return nil, errors.New("generated key length mismatch")
	}

	return key, nil
}

// firmwareVersion queries the host for the HSM firmware version string.
func firmwareVersion() (string, error) {
	buf := wasmFirmwareVersion()
	if buf == 0 {
		return "", errFirmwareVersionUnavailable
	}

	raw := hsmplugin.Buffer(buf).ToBytes()
	if len(raw) == 0 {
		return "", errEmptyFirmwareVersion
	}

	return string(append([]byte(nil), raw...)), nil
}

// encryptUnderLMK calls the host export to encrypt data under LMK.
func encryptUnderLMK(plainKey []byte, keyType string, schemeTag byte) ([]byte, error) {
	// map Z scheme to X9.17 for single-length DES under LMK
	if schemeTag == 'Z' {
		schemeTag = 'X'
	}

	plainKeyPtr, plainKeyLen := hsmplugin.ToBuffer(plainKey).AddressSize()
	keyTypeStrPtr, keyTypeStrLen := hsmplugin.ToBuffer([]byte(keyType)).AddressSize()

	r := wasmEncryptUnderLMK(
		plainKeyPtr,
		plainKeyLen,
		keyTypeStrPtr,
		keyTypeStrLen,
		uint32(schemeTag),
	)
	if r == 0 {
		return nil, errors.New("failed to encrypt key under LMK")
	}

	// read bytes from WASM memory and make a deep copy
	buf := hsmplugin.Buffer(r).ToBytes()
	copyBuf := append([]byte(nil), buf...)

	return copyBuf, nil
}

// decryptUnderLMK calls the host export to decrypt data under LMK.
func decryptUnderLMK(encryptedKey []byte, keyType string, schemeTag byte) ([]byte, error) {
	// map Z scheme to X9.17 for single-length DES under LMK
	if schemeTag == 'Z' {
		schemeTag = 'X'
	}

	encryptedKeyPtr, encryptedKeyLen := hsmplugin.ToBuffer(encryptedKey).AddressSize()
	keyTypeStrPtr, keyTypeStrLen := hsmplugin.ToBuffer([]byte(keyType)).AddressSize()
	r := wasmDecryptUnderLMK(
		encryptedKeyPtr,
		encryptedKeyLen,
		keyTypeStrPtr,
		keyTypeStrLen,
		uint32(schemeTag),
	)
	if r == 0 {
		return nil, errors.New("failed to decrypt key under LMK")
	}

	// read bytes from WASM memory and make a deep copy
	buf := hsmplugin.Buffer(r).ToBytes()
	copyBuf := append([]byte(nil), buf...)

	return copyBuf, nil
}

// logInfo invokes the host log_info export.
func logInfo(msg string) {
	wasmLogInfo(common.FormatData([]byte(msg)))
}

// logError invokes the host log_error export.
func logError(msg string) {
	wasmLogError(common.FormatData([]byte(msg)))
}

// logDebug invokes the host log_debug export.
func logDebug(msg string) {
	wasmLogDebug(common.FormatData([]byte(msg)))
}

// getKeyLength returns the key length in bytes based on the encryption scheme tag.
func getKeyLength(scheme byte) int {
	switch scheme {
	case 'U', 'X':
		return 16 // double-length DES
	case 'T', 'Y':
		return 24 // triple-length DES
	default:
		return 8 // single-length DES (Z or blank)
	}
}

// encryptKeyUnderZMK encrypts clearKey using the provided ZMK.
// It assumes the ZMK key type is "000" and derives the scheme ('U' or 'T') from the length of zmkBytes.
func encryptKeyUnderZMK(clearKey, zmkBytes []byte) ([]byte, error) {
	const zmkKeyType = "000" // Standard Thales key type for ZMK.
	var zmkSchemeTag byte

	switch len(zmkBytes) {
	case 16: // Double-length key.
		zmkSchemeTag = 'U'
	case 24: // Triple-length key.
		zmkSchemeTag = 'T'
	default:
		return nil, errors.New("invalid zmk length, must be 16 or 24 bytes")
	}

	rawZmk, err := LMKProviderInstance.DecryptUnderLMK(zmkBytes, zmkKeyType, zmkSchemeTag)
	if err != nil {
		return nil, errors.Join(errors.New("decrypt zmk"), err)
	}

	zmkBlock, err := des.NewTripleDESCipher(cryptoutils.PrepareTripleDESKey(rawZmk))
	if err != nil {
		return nil, errors.Join(errors.New("create zmk cipher"), err)
	}

	// Encrypt under ZMK
	zmkEncryptedKey := make([]byte, len(clearKey))
	for i := 0; i < len(clearKey); i += 8 {
		zmkBlock.Encrypt(zmkEncryptedKey[i:i+8], clearKey[i:i+8])
	}

	return zmkEncryptedKey, nil
}

// appendEncryptedKeyToResponse appends the encrypted key to response with proper formatting.
func appendEncryptedKeyToResponse(resp []byte, keyScheme byte, encryptedKey []byte) []byte {
	resp = append(resp, keyScheme)
	keyLength := getKeyLength(keyScheme)
	return append(resp, cryptoutils.Raw2B(encryptedKey[:keyLength])...)
}

// pinUnderLMKStatusLen is the length of the status prefix the host puts before a
// PIN under LMK result ("00" on success, otherwise the HSM error code).
const pinUnderLMKStatusLen = 2

// encryptPINUnderLMK asks the host to encrypt a clear PIN under LMK pair 02-03.
func encryptPINUnderLMK(pin, account string) (string, error) {
	pinPtr, pinLen := hsmplugin.ToBuffer([]byte(pin)).AddressSize()
	accPtr, accLen := hsmplugin.ToBuffer([]byte(account)).AddressSize()

	return pinUnderLMKResult(wasmEncryptPINUnderLMK(pinPtr, pinLen, accPtr, accLen))
}

// decryptPINUnderLMK asks the host to open a PIN encrypted under LMK pair 02-03.
func decryptPINUnderLMK(enc, account string) (string, error) {
	encPtr, encLen := hsmplugin.ToBuffer([]byte(enc)).AddressSize()
	accPtr, accLen := hsmplugin.ToBuffer([]byte(account)).AddressSize()

	return pinUnderLMKResult(wasmDecryptPINUnderLMK(encPtr, encLen, accPtr, accLen))
}

// pinUnderLMKResult reads a status-prefixed host result: "00" + PIN, or an error code.
func pinUnderLMKResult(buf uint64) (string, error) {
	if buf == 0 {
		return "", errorcodes.Err68
	}

	raw := hsmplugin.Buffer(buf).ToBytes()
	if len(raw) < pinUnderLMKStatusLen {
		return "", errorcodes.Err68
	}

	status := string(raw[:pinUnderLMKStatusLen])
	if status != "00" {
		return "", pinUnderLMKError(status)
	}

	return string(append([]byte(nil), raw[pinUnderLMKStatusLen:]...)), nil
}

// pinUnderLMKError maps a host status code to its HSM error (no package-level map:
// TinyGo plugins).
func pinUnderLMKError(code string) error {
	return hostStatusError(code)
}

// hostStatusError maps a 2-character host status code to its HSMError.
// Uses a slice scan rather than a package-level map for TinyGo -scheduler=none safety.
func hostStatusError(code string) error {
	for _, hsmErr := range []errorcodes.HSMError{
		errorcodes.Err13,
		errorcodes.Err14,
		errorcodes.Err15,
		errorcodes.Err24,
		errorcodes.Err46,
		errorcodes.Err83,
		errorcodes.ErrA1,
		errorcodes.ErrA2,
		errorcodes.ErrA3,
		errorcodes.ErrA4,
		errorcodes.ErrB2,
	} {
		if hsmErr.CodeOnly() == code {
			return hsmErr
		}
	}

	return errorcodes.Err68
}

func optionalStringBuffer(str string) (uint32, uint32) {
	if str == "" {
		return 0, 0
	}

	return hsmplugin.ToBuffer([]byte(str)).AddressSize()
}

func statusPrefixedBytes(buf uint64) ([]byte, error) {
	if buf == 0 {
		return nil, errorcodes.Err68
	}

	raw := hsmplugin.Buffer(buf).ToBytes()
	if len(raw) < pinUnderLMKStatusLen {
		return nil, errorcodes.Err68
	}

	status := string(raw[:pinUnderLMKStatusLen])
	if status != "00" {
		return nil, hostStatusError(status)
	}

	return append([]byte(nil), raw[pinUnderLMKStatusLen:]...), nil
}

// wrapLMKKeyBlock calls the host WrapLMKKeyBlock import to wrap clearKey with headerTemplate.
func wrapLMKKeyBlock(headerTemplate, clearKey []byte, lmkID string) ([]byte, error) {
	hdrPtr, hdrLen := hsmplugin.ToBuffer(headerTemplate).AddressSize()
	keyPtr, keyLen := hsmplugin.ToBuffer(clearKey).AddressSize()
	idPtr, idLen := optionalStringBuffer(lmkID)

	return statusPrefixedBytes(wasmWrapLMKKeyBlock(hdrPtr, hdrLen, keyPtr, keyLen, idPtr, idLen))
}

// unwrapLMKKeyBlock calls the host UnwrapLMKKeyBlock import and returns the 16-byte raw ASCII
// header and clear key bytes.
func unwrapLMKKeyBlock(keyBlock []byte, lmkID string) ([]byte, []byte, error) {
	blkPtr, blkLen := hsmplugin.ToBuffer(keyBlock).AddressSize()
	idPtr, idLen := optionalStringBuffer(lmkID)

	payload, err := statusPrefixedBytes(wasmUnwrapLMKKeyBlock(blkPtr, blkLen, idPtr, idLen))
	if err != nil {
		return nil, nil, err
	}

	if len(payload) < thalesKeyBlockHeaderLen+1 {
		return nil, nil, errorcodes.Err83
	}

	rawHeader := append([]byte(nil), payload[:thalesKeyBlockHeaderLen]...)
	clearKey := append([]byte(nil), payload[thalesKeyBlockHeaderLen:]...)

	return rawHeader, clearKey, nil
}

// encryptPINUnderKeyBlockLMK asks the host to encrypt a clear PIN under an AES key-block LMK.
func encryptPINUnderKeyBlockLMK(pin, account, lmkID string) (string, error) {
	pinPtr, pinLen := hsmplugin.ToBuffer([]byte(pin)).AddressSize()
	accPtr, accLen := hsmplugin.ToBuffer([]byte(account)).AddressSize()
	idPtr, idLen := optionalStringBuffer(lmkID)

	return pinUnderLMKResult(wasmEncryptPINUnderKeyBlockLMK(pinPtr, pinLen, accPtr, accLen, idPtr, idLen))
}

// decryptPINUnderKeyBlockLMK asks the host to open a 'J' + 32H PIN under an AES key-block LMK.
func decryptPINUnderKeyBlockLMK(enc, account, lmkID string) (string, error) {
	encPtr, encLen := hsmplugin.ToBuffer([]byte(enc)).AddressSize()
	accPtr, accLen := hsmplugin.ToBuffer([]byte(account)).AddressSize()
	idPtr, idLen := optionalStringBuffer(lmkID)

	return pinUnderLMKResult(wasmDecryptPINUnderKeyBlockLMK(encPtr, encLen, accPtr, accLen, idPtr, idLen))
}

// lmkTypeForID queries the host for whether lmkID is a Variant ('V') or Key-Block ('K') LMK.
func lmkTypeForID(lmkID string) (byte, error) {
	idPtr, idLen := optionalStringBuffer(lmkID)

	payload, err := statusPrefixedBytes(wasmLMKTypeForID(idPtr, idLen))
	if err != nil {
		return 0, err
	}

	if len(payload) != 1 {
		return 0, errorcodes.Err68
	}

	return payload[0], nil
}
