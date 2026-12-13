package logic

import (
	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

// ExecuteJE translates a PIN from a PIN block under a ZPK to encryption under the LMK.
//
// Request: ZPK ('U' + 32H, 'T' + 48H or 'X' + 32H under the LMK), PIN block (16H), its
// format code (2N) and the account number (12N).
// Response: "JF00" + the PIN under the LMK (PIN length + 1 digits).
//
// The PIN under the LMK uses go_hsm's own encoding (see cryptoutils.EncryptPINUnderLMK):
// it round-trips through JG inside go_hsm but is not byte-compatible with a payShield.
func ExecuteJE(input []byte) ([]byte, error) {
	return pinBlockToLMK("JE", "JF", zpkPinKeyType, input)
}

// ExecuteJC is JE for a PIN block under a TPK; it answers "JD00" + the PIN under the LMK.
func ExecuteJC(input []byte) ([]byte, error) {
	return pinBlockToLMK("JC", "JD", tpkPinKeyType, input)
}

func pinBlockToLMK(cmd, respCode, keyType string, input []byte) ([]byte, error) {
	logInfo(cmd + ": translating a PIN block to encryption under the LMK")

	key, data, err := readPINKey(cmd, input, keyType, errorcodes.Err10)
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

	pin, err := openPinBlockForLMK(cmd, key, blockHex, formatCode, account)
	if err != nil {
		return nil, err
	}

	enc, err := LMKProviderInstance.EncryptPINUnderLMK(pin, account)
	if err != nil {
		logError(cmd + ": PIN encryption under the LMK failed")

		return nil, err
	}

	return []byte(respCode + "00" + enc), nil
}
