package logic

import (
	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

// ExecuteJE translates a PIN from a PIN block under a ZPK to encryption under the LMK
// (Variant LMK decimal encoding, or AES Key-Block LMK 'J' + 32H format).
func ExecuteJE(input []byte) ([]byte, error) {
	return pinBlockToLMK("JE", "JF", zpkPinKeyType, []string{"P0", "72"}, input)
}

// ExecuteJC is JE for a PIN block under a TPK; it answers "JD00" + the PIN under the LMK.
func ExecuteJC(input []byte) ([]byte, error) {
	return pinBlockToLMK("JC", "JD", tpkPinKeyType, []string{"P0", "71"}, input)
}

func pinBlockToLMK(cmd, respCode, keyType string, allowedUsages []string, input []byte) ([]byte, error) {
	logInfo(cmd + ": translating a PIN block to encryption under the LMK")

	pinKey, data, err := readPINKey(cmd, input, keyType, allowedUsages, "BD", errorcodes.Err10)
	if err != nil {
		return nil, err
	}

	if len(data) < pinLMKFieldsLen {
		logError(cmd + ": insufficient data for PIN block fields")

		return nil, errorcodes.Err15
	}

	blockHex := string(data[:pinBlockHexLen])
	formatCode := string(data[pinBlockHexLen : pinBlockHexLen+pinFormatCodeLen])
	account := string(data[pinBlockHexLen+pinFormatCodeLen : pinLMKFieldsLen])

	lmkID, rest, err := parseOptionalLMKID(cmd, data[pinLMKFieldsLen:])
	if err != nil {
		return nil, err
	}

	if len(rest) > 0 {
		logError(cmd + ": unexpected trailing data")

		return nil, errorcodes.Err15
	}

	isKB, effLMKID, err := validateLMKContext(cmd, lmkID, pinKey)
	if err != nil {
		return nil, err
	}

	pin, err := openPinBlockForLMK(cmd, pinKey.ClearKey, blockHex, formatCode, account)
	if err != nil {
		return nil, err
	}

	var enc string
	if isKB {
		enc, err = LMKProviderInstance.EncryptPINUnderKeyBlockLMK(pin, account, effLMKID)
	} else {
		enc, err = LMKProviderInstance.EncryptPINUnderLMK(pin, account)
	}

	if err != nil {
		logError(cmd + ": PIN encryption under the LMK failed")

		return nil, err
	}

	return []byte(respCode + "00" + enc), nil
}
