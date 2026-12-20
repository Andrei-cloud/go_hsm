package logic

import (
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const jgHeadLen = pinFormatCodeLen + panDigitsLen

// ExecuteJG translates a PIN from encryption under the LMK (Variant decimal format or
// AES Key-Block LMK 'J' + 32H format) to a PIN block under a ZPK.
func ExecuteJG(input []byte) ([]byte, error) {
	logInfo("JG: translating a PIN from the LMK to a PIN block")

	zpkKey, data, err := readPINKey("JG", input, zpkPinKeyType, []string{"P0", "72"}, "BE", errorcodes.Err11)
	if err != nil {
		return nil, err
	}

	if len(data) < jgHeadLen {
		logError("JG: insufficient data for format code and account number")

		return nil, errorcodes.Err15
	}

	formatCode := string(data[:pinFormatCodeLen])
	account := string(data[pinFormatCodeLen:jgHeadLen])

	enc, lmkID, err := parseJGEncryptedPINAndLMKID(string(data[jgHeadLen:]))
	if err != nil {
		return nil, err
	}

	isKB, effLMKID, err := validateLMKContext("JG", lmkID, zpkKey)
	if err != nil {
		return nil, err
	}

	pin, err := decryptJGPIN(enc, account, effLMKID, isKB)
	if err != nil {
		logError("JG: PIN under the LMK does not decrypt")

		return nil, err
	}

	block, err := sealPinBlockFromLMK("JG", zpkKey.ClearKey, pin, formatCode, account)
	if err != nil {
		return nil, err
	}

	return []byte("JH00" + block), nil
}

func parseJGEncryptedPINAndLMKID(tail string) (string, string, error) {
	var lmkID string

	enc := tail
	if idx := strings.IndexByte(enc, '%'); idx >= 0 {
		candidate := enc[idx+1:]
		if len(candidate) != lmkIDLen || !isDecimal(candidate) {
			logError("JG: malformed LMK identifier")

			return "", "", errorcodes.Err15
		}

		lmkID = candidate
		enc = enc[:idx]
	}

	if enc == "" {
		logError("JG: missing PIN under the LMK")

		return "", "", errorcodes.Err15
	}

	return enc, lmkID, nil
}

func decryptJGPIN(enc, account, effLMKID string, isKB bool) (string, error) {
	if isKB {
		return LMKProviderInstance.DecryptPINUnderKeyBlockLMK(enc, account, effLMKID)
	}

	if enc[0] == cryptoutils.KeyBlockPINTag {
		return "", errorcodes.Err46
	}

	return LMKProviderInstance.DecryptPINUnderLMK(enc, account)
}
