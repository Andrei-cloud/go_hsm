// Package logic provides business logic for HSM commands.
package logic

import (
	"fmt"
	"slices"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const (
	buMinInputLen   = 3
	buDefaultKCVLen = 16
	buShortKCVLen   = 6
)

// ExecuteBU processes the BU (Generate a Key Check Value) command under Variant LMK or Key Block LMK.
//
// Request: KeyTypeCode(2H: "00"-"9E" variant or "FF" key block) + KeyLengthFlag(1N) + Key
// [+ ';'<Reserved(1N)><KCVType(1N: '0'=16H, '1'=6H)>] [+ '%'<LMKID(2N)>].
// Response: "BV00" + KCV (16H or 6H).
func ExecuteBU(input []byte) ([]byte, error) {
	if len(input) < buMinInputLen {
		return nil, errorcodes.Err15
	}

	keyTypeCode := string(input[0:2])
	keyLengthFlag := input[2]
	remainder := input[3:]

	logInfo("BU: Starting key check value generation.")
	logDebug(
		fmt.Sprintf(
			"BU: Command input - key type: %s, length flag: %c", keyTypeCode, keyLengthFlag,
		),
	)

	if keyTypeCode == kbKeyTypeCodeBU {
		return executeBUKeyBlock(keyLengthFlag, remainder)
	}

	return executeBUVariant(keyTypeCode, remainder)
}

func executeBUKeyBlock(keyLengthFlag byte, remainder []byte) ([]byte, error) {
	if keyLengthFlag < '0' || keyLengthFlag > '5' {
		logError("BU: Invalid key length flag")

		return nil, errorcodes.Err05
	}

	policy := LMKKeyPolicy{
		AllowedAlgs: "DTA",
		ParityErr:   errorcodes.Err01,
	}

	key, tail, err := readLMKKey("BU", "key block", remainder, policy, "")
	if err != nil {
		return nil, err
	}

	kcvLen, lmkID, err := parseBUTail(tail)
	if err != nil {
		return nil, err
	}

	if _, _, err := validateLMKContext("BU", lmkID, key); err != nil {
		return nil, err
	}

	kcv, err := calculateBUKCV(key.Header.Algorithm, key.ClearKey, kcvLen)
	if err != nil {
		return nil, err
	}

	return slices.Concat([]byte("BV00"), kcv), nil
}

func executeBUVariant(keyTypeCode string, remainder []byte) ([]byte, error) {
	keyType, err := parseBUVariantKeyType(keyTypeCode)
	if err != nil {
		return nil, err
	}

	if len(remainder) > 0 && remainder[0] == thalesKeyBlockScheme {
		return nil, errorcodes.ErrA1
	}

	if len(remainder) < 1+doubleKeyLength*hexDigitsPerByte {
		logError("BU: Input data too short")

		return nil, errorcodes.Err15
	}

	policy := LMKKeyPolicy{
		VariantKeyType: keyType,
		ParityErr:      errorcodes.Err01,
		BadSchemeErr:   errorcodes.Err26,
	}

	key, tail, err := readLMKKey("BU", "key", remainder, policy, "")
	if err != nil {
		return nil, err
	}

	kcvLen, lmkID, err := parseBUTail(tail)
	if err != nil {
		return nil, err
	}

	if _, _, err := validateLMKContext("BU", lmkID, key); err != nil {
		return nil, err
	}

	kcv, err := calculateBUKCV('T', key.ClearKey, kcvLen)
	if err != nil {
		return nil, err
	}

	return slices.Concat([]byte("BV00"), kcv), nil
}

func parseBUVariantKeyType(keyTypeCode string) (string, error) {
	if keyTypeCode[0] < '0' || keyTypeCode[0] > '9' ||
		keyTypeCode[1] < '0' || keyTypeCode[1] > 'D' {
		logError("BU: Invalid key type code")

		return "", errorcodes.Err26
	}

	return fmt.Sprintf("%c0%c", keyTypeCode[0], keyTypeCode[1]), nil
}

func parseBUTail(tail []byte) (int, string, error) {
	kcvLen := buDefaultKCVLen

	if len(tail) > 0 && tail[0] == ';' {
		if len(tail) < buMinInputLen {
			logError("BU: incomplete KCV option fields")

			return 0, "", errorcodes.Err15
		}

		switch tail[2] {
		case '0':
			kcvLen = buDefaultKCVLen
		case '1':
			kcvLen = buShortKCVLen
		default:
			logError("BU: invalid KCV type")

			return 0, "", errorcodes.Err15
		}

		tail = tail[buMinInputLen:]
	}

	lmkID, rest, err := parseOptionalLMKID("BU", tail)
	if err != nil {
		return 0, "", err
	}

	if len(rest) > 0 {
		logError("BU: unexpected trailing data")

		return 0, "", errorcodes.Err15
	}

	return kcvLen, lmkID, nil
}

func calculateBUKCV(alg byte, clearKey []byte, kcvLen int) ([]byte, error) {
	if alg == 'A' {
		kcv, err := cryptoutils.AESKeyCV(clearKey, kcvLen)
		if err != nil {
			logError("BU: Failed to calculate AES KCV")

			return nil, errorcodes.Err68
		}

		return kcv, nil
	}

	kcv, err := cryptoutils.KeyCV(cryptoutils.Raw2B(clearKey), kcvLen)
	if err != nil {
		logError("BU: Failed to calculate KCV")

		return nil, errorcodes.Err68
	}

	return kcv, nil
}
