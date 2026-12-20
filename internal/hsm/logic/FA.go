package logic

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const faZPKKeyType = "001"

type faOptions struct {
	lmkScheme byte
	kcvLen    int
	lmkID     string
	kbAttrs   *KeyBlockAttributes
}

// ExecuteFA translates a ZPK from encryption under a ZMK to encryption under either a Variant LMK
// or a Thales Key-Block LMK ('S').
//
// Request: ZMK_LMK + ZPK_ZMK(U/T/X/Y/untagged 32H or 'R'+TR-31) [+ ';'<LMKScheme>[<KCVType>]]
// [+ '%'<LMKID>] [+ '#'<KeyBlockAttrs>].
// Response: "FB00" + ZPK_LMK + KCV(6H or 16H).
func ExecuteFA(input []byte) ([]byte, error) {
	logInfo("FA: starting ZPK translation from ZMK to LMK")

	zmkKey, rest, err := readFAZMK(input)
	if err != nil {
		return nil, err
	}

	clearZPK, inScheme, tr31Hdr, rest, err := readFAZPK(zmkKey.ClearKey, rest)
	if err != nil {
		return nil, err
	}

	opts, err := parseFAOptions(rest, zmkKey.IsKeyBlock, inScheme)
	if err != nil {
		return nil, err
	}

	isKB, effLMKID, err := validateFAContext(zmkKey, opts)
	if err != nil {
		return nil, err
	}

	encodedZPK, err := protectFAZPK(clearZPK, tr31Hdr, opts, isKB, effLMKID)
	if err != nil {
		return nil, err
	}

	kcv, err := cryptoutils.KeyCV(cryptoutils.Raw2B(clearZPK), opts.kcvLen)
	if err != nil {
		logError("FA: KCV calculation failed")

		return nil, errorcodes.Err20
	}

	resp := append([]byte("FB00"), encodedZPK...)
	resp = append(resp, kcv...)
	logDebug(fmt.Sprintf("FA: response length: %d", len(resp)))

	return resp, nil
}

func readFAZMK(data []byte) (UnwrappedLMKKey, []byte, error) {
	if len(data) == 0 {
		logError("FA: missing ZMK data")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	if data[0] == thalesKeyBlockScheme || data[0] == 'U' || data[0] == 'T' {
		zmkKey, rest, err := readZMK("FA", "BD", data)
		if err != nil {
			return UnwrappedLMKKey{}, nil, err
		}

		if isAllZero(zmkKey.ClearKey) {
			logError("FA: all zero ZMK detected")

			return UnwrappedLMKKey{}, nil, errorcodes.Err11
		}

		return zmkKey, rest, nil
	}

	return readLegacyFAZMK(data)
}

func readLegacyFAZMK(data []byte) (UnwrappedLMKKey, []byte, error) {
	// Legacy untagged double-length (32H) variant ZMK.
	const doubleHexLen = doubleKeyLength * hexDigitsPerByte
	if len(data) < doubleHexLen {
		logError("FA: insufficient data for ZMK without scheme")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	zmkBytes, err := hex.DecodeString(string(data[:doubleHexLen]))
	if err != nil {
		logError("FA: invalid ZMK hex format")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	clearZMK, err := LMKProviderInstance.DecryptUnderLMK(zmkBytes, zmkKeyType, 'U')
	if err != nil {
		logError("FA: ZMK decryption failed")

		return UnwrappedLMKKey{}, nil, errorcodes.Err68
	}

	if isAllZero(clearZMK) {
		logError("FA: all zero ZMK detected")

		return UnwrappedLMKKey{}, nil, errorcodes.Err11
	}

	if !cryptoutils.CheckKeyParity(clearZMK) {
		logError("FA: ZMK parity check failed")

		return UnwrappedLMKKey{}, nil, errorcodes.Err10
	}

	return UnwrappedLMKKey{ClearKey: clearZMK, Scheme: 'U'}, data[doubleHexLen:], nil
}

func readFAZPK(clearZMK, data []byte) ([]byte, byte, *KeyBlockHeader, []byte, error) {
	if len(data) == 0 {
		logError("FA: missing ZPK data")

		return nil, 0, nil, nil, errorcodes.Err15
	}

	if data[0] == keyBlockScheme {
		return readFATR31ZPK(clearZMK, data)
	}

	return readFAECBZPK(clearZMK, data)
}

func readFATR31ZPK(clearZMK, data []byte) ([]byte, byte, *KeyBlockHeader, []byte, error) {
	block, rest, err := readKeyBlock("FA", data)
	if err != nil {
		return nil, 0, nil, nil, err
	}

	clearZPK, hdr, err := openKeyBlockWithHeader("FA", clearZMK, block)
	if err != nil {
		return nil, 0, nil, nil, err
	}

	if hdr.KeyUsage != "P0" && hdr.KeyUsage != "72" {
		logError("FA: TR-31 ZPK key usage not permitted: " + hdr.KeyUsage)

		return nil, 0, nil, nil, errorcodes.ErrA6
	}

	if strings.IndexByte("BDE", hdr.ModeOfUse) < 0 {
		logError("FA: TR-31 ZPK mode of use not permitted")

		return nil, 0, nil, nil, errorcodes.ErrA8
	}

	if isAllZero(clearZPK) {
		logError("FA: all zero ZPK detected")

		return nil, 0, nil, nil, errorcodes.Err11
	}

	if !cryptoutils.CheckKeyParity(clearZPK) {
		logError("FA: ZPK parity check failed")

		return nil, 0, nil, nil, errorcodes.Err10
	}

	return clearZPK, defaultVariantSchemeForLen(len(clearZPK)), &hdr, rest, nil
}

func readFAECBZPK(clearZMK, data []byte) ([]byte, byte, *KeyBlockHeader, []byte, error) {
	scheme, zpkBytes, rest, err := decodeFAZPKBytes(data)
	if err != nil {
		return nil, 0, nil, nil, err
	}

	if isAllZero(zpkBytes) {
		logError("FA: all zero ZPK input detected")

		return nil, 0, nil, nil, errorcodes.Err11
	}

	clearZPK, err := underZMK(clearZMK, zpkBytes, false)
	if err != nil {
		logError("FA: failed to decrypt ZPK under ZMK")

		return nil, 0, nil, nil, errorcodes.Err15
	}

	if isAllZero(clearZPK) {
		logError("FA: all zero ZPK detected")

		return nil, 0, nil, nil, errorcodes.Err11
	}

	if !cryptoutils.CheckKeyParity(clearZPK) {
		logError("FA: ZPK parity check failed")

		return nil, 0, nil, nil, errorcodes.Err10
	}

	return clearZPK, scheme, nil, rest, nil
}

func decodeFAZPKBytes(data []byte) (byte, []byte, []byte, error) {
	scheme := byte('U')
	start := 0
	byteLen := doubleKeyLength

	switch data[0] {
	case 'U', 'X':
		scheme = 'U'
		start = 1
	case 'T', 'Y':
		scheme = 'T'
		start = 1
		byteLen = tripleKeyLength
	}

	end := start + byteLen*hexDigitsPerByte
	if len(data) < end {
		logError("FA: insufficient data for ZPK")

		return 0, nil, nil, errorcodes.Err15
	}

	zpkBytes, err := hex.DecodeString(string(data[start:end]))
	if err != nil {
		logError("FA: invalid ZPK hex format")

		return 0, nil, nil, errorcodes.Err15
	}

	return scheme, zpkBytes, data[end:], nil
}

func defaultVariantSchemeForLen(keyLen int) byte {
	if keyLen == tripleKeyLength {
		return 'T'
	}

	return 'U'
}

func parseFAOptions(rest []byte, zmkIsKB bool, defaultScheme byte) (faOptions, error) {
	opts := faOptions{
		lmkScheme: defaultScheme,
		kcvLen:    kcvDigits,
	}

	if zmkIsKB {
		opts.lmkScheme = thalesKeyBlockScheme
	}

	if len(rest) > 0 && rest[0] == ';' {
		var err error

		rest, err = parseFASemicolonFields(rest[1:], &opts)
		if err != nil {
			return faOptions{}, err
		}
	}

	lmkID, attrs, err := parseLMKIDAndKeyBlockAttrs("FA", rest, false)
	if err != nil {
		return faOptions{}, err
	}

	opts.lmkID = lmkID
	opts.kbAttrs = attrs

	return opts, nil
}

func parseFASemicolonFields(rest []byte, opts *faOptions) ([]byte, error) {
	if len(rest) == 0 {
		logError("FA: missing LMK scheme after ';'")

		return nil, errorcodes.Err15
	}

	if rest[0] != '0' {
		opts.lmkScheme = rest[0]
	}

	rest = rest[1:]

	if len(rest) > 0 && rest[0] != kbLMKIDFlag && rest[0] != kbAttrDelimiter {
		switch rest[0] {
		case '0':
			opts.kcvLen = kcvLongDigits
		case '1':
			opts.kcvLen = kcvDigits
		default:
			logError("FA: invalid KCV type flag")

			return nil, errorcodes.Err15
		}

		rest = rest[1:]
	}

	return rest, nil
}

func validateFAContext(zmkKey UnwrappedLMKKey, opts faOptions) (bool, string, error) {
	isKB, effLMKID, err := validateLMKContext("FA", opts.lmkID, zmkKey)
	if err != nil {
		return false, "", err
	}

	if isKB {
		if opts.lmkScheme != thalesKeyBlockScheme {
			logError("FA: key-block ZMK requires key-block LMK output scheme 'S'")

			return false, "", errorcodes.ErrA1
		}

		if opts.kbAttrs != nil && opts.kbAttrs.KeyUsage != "P0" && opts.kbAttrs.KeyUsage != "72" {
			logError("FA: ZPK key usage must be P0 or 72")

			return false, "", errorcodes.ErrA6
		}

		return true, effLMKID, nil
	}

	if opts.lmkScheme == thalesKeyBlockScheme {
		logError("FA: variant ZMK cannot produce key-block LMK output")

		return false, "", errorcodes.ErrA1
	}

	if opts.kbAttrs != nil {
		logError("FA: '#' attributes not allowed under variant LMK")

		return false, "", errorcodes.Err15
	}

	return false, effLMKID, nil
}

func protectFAZPK(
	clearZPK []byte,
	tr31Hdr *KeyBlockHeader,
	opts faOptions,
	isKB bool,
	effLMKID string,
) ([]byte, error) {
	if isKB {
		return wrapFAKeyBlockZPK(clearZPK, tr31Hdr, opts.kbAttrs, effLMKID)
	}

	if _, err := readLMKScheme("FA", []byte{opts.lmkScheme}, len(clearZPK)); err != nil {
		return nil, err
	}

	lmkEncryptedZPK, err := LMKProviderInstance.EncryptUnderLMK(clearZPK, faZPKKeyType, opts.lmkScheme)
	if err != nil {
		logError("FA: ZPK encryption under LMK failed")

		return nil, errorcodes.Err68
	}

	return appendEncryptedKeyToResponse(nil, opts.lmkScheme, lmkEncryptedZPK), nil
}

func wrapFAKeyBlockZPK(
	clearZPK []byte,
	tr31Hdr *KeyBlockHeader,
	kbAttrs *KeyBlockAttributes,
	effLMKID string,
) ([]byte, error) {
	var (
		hdr     KeyBlockHeader
		rawOpts []byte
		err     error
	)

	if tr31Hdr == nil && kbAttrs == nil {
		alg, algErr := algorithmForDESKeyLength(len(clearZPK))
		if algErr != nil {
			return nil, algErr
		}

		hdr = KeyBlockHeader{
			Version:       thalesKeyBlockVersion1,
			KeyUsage:      "72",
			Algorithm:     alg,
			ModeOfUse:     'B',
			KeyVersionNum: "00",
			Exportability: 'N',
			LMKID:         effLMKID,
		}
	} else {
		hdr, rawOpts, err = resolveImportedKeyBlockHeader("FA", clearZPK, tr31Hdr, kbAttrs, effLMKID)
		if err != nil {
			return nil, err
		}
	}

	template, err := buildKeyBlockTemplate(hdr, rawOpts)
	if err != nil {
		return nil, err
	}

	return LMKProviderInstance.WrapLMKKeyBlock(template, clearZPK, effLMKID)
}
