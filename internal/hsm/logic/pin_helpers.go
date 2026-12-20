package logic

import (
	"crypto/des" //nolint:gosec // 3DES is mandated by the Thales payShield and ISO 9564-1 protocols.
	"encoding/hex"
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

const (
	hexDigitsPerByte  = 2
	pinBlockByteLen   = 8
	pinBlockHexLen    = pinBlockByteLen * hexDigitsPerByte
	pinFormatCodeLen  = 2
	pinLengthFieldLen = 2
	panDigitsLen      = 12
	docutelPadLen     = 9
	visaUDKLen        = 16
	visaOldPinLen     = 4
	visaOldPinUDKLen  = visaOldPinLen + visaUDKLen
)

// readTaggedLMKKey parses a scheme-prefixed variant-LMK key ('U', 'T', or 'X'),
// decrypts it under LMK using keyType, and returns the clear key and remaining input.
func readTaggedLMKKey(cmd string, data []byte, keyType string) ([]byte, []byte, error) {
	if len(data) < 1 {
		logError(cmd + ": missing key scheme")

		return nil, nil, errorcodes.Err15
	}

	scheme := data[0]
	if scheme != 'U' && scheme != 'T' && scheme != 'X' {
		logError(cmd + ": invalid key scheme")

		return nil, nil, errorcodes.Err15
	}

	hexLen := getKeyLength(scheme) * hexDigitsPerByte
	if len(data) < 1+hexLen {
		logError(cmd + ": insufficient data for key")

		return nil, nil, errorcodes.Err15
	}

	encBytes, err := hex.DecodeString(string(data[1 : 1+hexLen]))
	if err != nil {
		logError(cmd + ": invalid key hex format")

		return nil, nil, errorcodes.Err15
	}

	clearKey, err := LMKProviderInstance.DecryptUnderLMK(encBytes, keyType, scheme)
	if err != nil {
		logError(cmd + ": failed to decrypt key under LMK")

		return nil, nil, errorcodes.Err68
	}

	return clearKey, data[1+hexLen:], nil
}

// cryptPinBlock encrypts or decrypts a single 8-byte PIN block under clearKey using 3DES.
func cryptPinBlock(clearKey, block []byte, encrypt bool) ([]byte, error) {
	if len(block) != pinBlockByteLen {
		return nil, errorcodes.Err15
	}

	//nolint:gosec // 3DES is mandated by the Thales payShield and ISO 9564-1 protocols.
	cipherBlock, err := des.NewTripleDESCipher(cryptoutils.PrepareTripleDESKey(clearKey))
	if err != nil {
		return nil, fmt.Errorf("pin block cipher: %w", err)
	}

	out := make([]byte, pinBlockByteLen)
	if encrypt {
		cipherBlock.Encrypt(out, block)
	} else {
		cipherBlock.Decrypt(out, block)
	}

	return out, nil
}

// effectiveParamKind returns the auxiliary parameter kind needed when translating
// between srcFormat and dstFormat.
func effectiveParamKind(srcFormat, dstFormat pinblock.PinBlockFormat) pinblock.FormatParamKind {
	if kind := srcFormat.ParamKind(); kind != pinblock.ParamNone {
		return kind
	}

	return dstFormat.ParamKind()
}

func readRequiredPrefix(cmd, missingMsg string, data []byte, length int) (string, []byte, error) {
	if len(data) < length {
		logError(cmd + ": " + missingMsg)

		return "", nil, errorcodes.Err15
	}

	return string(data[:length]), data[length:], nil
}

// parsePinBlockExtraData extracts format-specific trailing data (PAN, Docutel pad,
// or Visa UDK/old PIN) required by either srcFormat or dstFormat and returns what follows.
func parsePinBlockExtraData(
	cmd string,
	srcFormat, dstFormat pinblock.PinBlockFormat,
	data []byte,
) (string, []byte, error) {
	switch effectiveParamKind(srcFormat, dstFormat) {
	case pinblock.ParamPAN:
		return readRequiredPrefix(cmd, "missing PAN for PAN-based format", data, panDigitsLen)
	case pinblock.ParamDocutelPad:
		return readRequiredPrefix(cmd, "missing padding for Docutel format", data, docutelPadLen)
	case pinblock.ParamVisaUDK:
		return readRequiredPrefix(cmd, "missing UDK for Visa format 41", data, visaUDKLen)
	case pinblock.ParamVisaOldPinUDK:
		raw, rest, err := readRequiredPrefix(cmd, "missing old PIN/UDK for Visa format 42", data, visaOldPinUDKLen)
		if err != nil {
			return "", nil, err
		}

		return raw[:visaOldPinLen] + "|" + raw[visaOldPinLen:], rest, nil
	case pinblock.ParamNone:
		return "", data, nil
	default:
		return "", data, nil
	}
}

// translatePinBlock decrypts pinBlockHex under srcKey, decodes the clear PIN from srcFormat,
// re-encodes it into dstFormat, and encrypts the resulting block under dstKey.
func translatePinBlock(
	cmd string,
	srcKey, dstKey []byte,
	pinBlockHex string,
	srcFormat, dstFormat pinblock.PinBlockFormat,
	extra string,
) (string, []byte, error) {
	inPin, err := hex.DecodeString(pinBlockHex)
	if err != nil || len(inPin) != pinBlockByteLen {
		logError(cmd + ": failed to decode PIN block hex")

		return "", nil, errorcodes.Err15
	}

	plain, err := cryptPinBlock(srcKey, inPin, false)
	if err != nil {
		logError(fmt.Sprintf("%s: source key cipher error: %v", cmd, err))

		return "", nil, err
	}

	clearPin, err := pinblock.DecodePinBlock(hex.EncodeToString(plain), extra, srcFormat)
	if err != nil {
		logError(fmt.Sprintf("%s: failed to decode PIN block: %v", cmd, err))

		return "", nil, errorcodes.Err20
	}

	newBlockHex, err := pinblock.EncodePinBlock(clearPin, extra, dstFormat)
	if err != nil {
		logError(fmt.Sprintf("%s: failed to encode PIN block: %v", cmd, err))

		return "", nil, errorcodes.Err15
	}

	newBlockBytes, err := hex.DecodeString(newBlockHex)
	if err != nil || len(newBlockBytes) != pinBlockByteLen {
		logError(cmd + ": failed to decode new PIN block hex")

		return "", nil, errorcodes.Err15
	}

	out, err := cryptPinBlock(dstKey, newBlockBytes, true)
	if err != nil {
		logError(fmt.Sprintf("%s: destination key cipher error: %v", cmd, err))

		return "", nil, err
	}

	return clearPin, out, nil
}

// pinTranslationFieldsMinLen is the shortest tail translatePinFields accepts:
// maximum PIN length, PIN block and the two format codes.
const pinTranslationFieldsMinLen = pinLengthFieldLen + pinBlockHexLen + pinFormatCodeLen*2

// translatePinFields handles the request fields that follow the two keys in the PIN
// translation commands (CA, CC): maximum PIN length (2N, not enforced), the source
// PIN block (16H), the source and destination format codes (2N each), the extra data
// those formats need (PAN, Docutel padding), and an optional '%' + LMK identifier.
func translatePinFields(cmd string, srcKey, dstKey UnwrappedLMKKey, data []byte) ([]byte, error) {
	if len(data) < pinTranslationFieldsMinLen {
		logError(cmd + ": Insufficient data for PIN block fields")

		return nil, errorcodes.Err15
	}

	data = data[pinLengthFieldLen:] // skip max PIN length field
	pinHex := string(data[:pinBlockHexLen])
	data = data[pinBlockHexLen:]

	fmtSrc := string(data[:pinFormatCodeLen])
	fmtDst := string(data[pinFormatCodeLen : pinFormatCodeLen*2])
	data = data[pinFormatCodeLen*2:]

	srcFormat, err := pinblock.ParseThalesFormat(fmtSrc)
	if err != nil {
		logError(cmd + ": Invalid source format code: " + fmtSrc)

		return nil, errorcodes.Err23
	}

	dstFormat, err := pinblock.ParseThalesFormat(fmtDst)
	if err != nil {
		logError(cmd + ": Invalid destination format code: " + fmtDst)

		return nil, errorcodes.Err23
	}

	extra, rest, err := parsePinBlockExtraData(cmd, srcFormat, dstFormat, data)
	if err != nil {
		return nil, err
	}

	lmkID, _, err := parseOptionalLMKID(cmd, rest)
	if err != nil {
		return nil, err
	}

	if _, _, err := validateLMKContext(cmd, lmkID, srcKey, dstKey); err != nil {
		return nil, err
	}

	clearPin, out, err := translatePinBlock(cmd, srcKey.ClearKey, dstKey.ClearKey, pinHex, srcFormat, dstFormat, extra)
	if err != nil {
		return nil, err
	}

	body := make([]byte, 0, pinLengthFieldLen+pinBlockHexLen+pinFormatCodeLen)
	body = fmt.Appendf(body, "%02d", len(clearPin))
	body = append(body, cryptoutils.Raw2B(out)...)

	return append(body, fmtDst...), nil
}
