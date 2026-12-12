package logic

import (
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

const jgHeadLen = pinFormatCodeLen + panDigitsLen

// ExecuteJG translates a PIN from encryption under the LMK to a PIN block under a ZPK.
//
// Request: ZPK ('U' + 32H, 'T' + 48H or 'X' + 32H under the LMK), the destination PIN
// block format code (2N), the account number (12N) and the PIN under the LMK (PIN
// length + 1 digits, as JE/JC return it).
// Response: "JH00" + the PIN block (16H).
// A PIN under the LMK that does not open for this account number answers 14.
func ExecuteJG(input []byte) ([]byte, error) {
	logInfo("JG: translating a PIN from the LMK to a PIN block")

	key, data, err := readPINKey("JG", input, zpkPinKeyType, errorcodes.Err11)
	if err != nil {
		return nil, err
	}

	if len(data) < jgHeadLen {
		logError("JG: insufficient data for format code and account number")

		return nil, errorcodes.Err15
	}

	formatCode := string(data[:pinFormatCodeLen])
	account := string(data[pinFormatCodeLen:jgHeadLen])

	// The PIN under the LMK is the rest of the message, optionally followed by a
	// '%' + 2N LMK identifier. Only that delimiter is stripped; any other trailing
	// bytes stay in the field so DecryptPINUnderLMK rejects them (14) rather than
	// being silently dropped.
	enc := string(data[jgHeadLen:])
	if enc == "" {
		logError("JG: missing PIN under the LMK")

		return nil, errorcodes.Err15
	}

	if i := strings.IndexByte(enc, '%'); i >= 0 {
		if id := enc[i+1:]; len(id) != lmkIDLen || !isDecimal(id) {
			logError("JG: malformed LMK identifier")

			return nil, errorcodes.Err15
		}

		enc = enc[:i]
	}

	pin, err := LMKProviderInstance.DecryptPINUnderLMK(enc, account)
	if err != nil {
		logError("JG: PIN under the LMK does not decrypt")

		return nil, err
	}

	block, err := sealPinBlockFromLMK("JG", key, pin, formatCode, account)
	if err != nil {
		return nil, err
	}

	return []byte("JH00" + block), nil
}
