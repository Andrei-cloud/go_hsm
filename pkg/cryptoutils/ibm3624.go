package cryptoutils

import (
	"crypto/des" //nolint:gosec // 3DES is mandated by the IBM 3624 PIN method.
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

const (
	ibm3624ValidationHexLen = 16
	ibm3624DecTableLen      = 16
	ibm3624BlockLen         = 8
	decimalDigits           = "0123456789"
	decimalBase             = 10
	hexDigitsUpper          = "0123456789ABCDEF"

	ibm3624MinDistinctDigits = 8 // payShield default: a decimalisation table needs at least 8 distinct digits
	ibm3624MaxDigitRepeat    = 4 // payShield default: no digit may appear more than four times
)

var (
	errIBM3624Validation = errors.New("ibm 3624: validation data must be 16 hex digits")
	// ErrIBM3624DecTable is returned for a decimalisation table that is not 16 decimal
	// digits, or that fails the payShield default checks (at least 8 distinct digits,
	// none used more than four times). Callers map it to a decimalisation-table error.
	ErrIBM3624DecTable = errors.New("ibm 3624: invalid decimalisation table")
	errIBM3624Digits   = errors.New("ibm 3624: PIN and offset must be decimal digits")
	errIBM3624Length   = errors.New("ibm 3624: PIN longer than the intermediate PIN")
	errIBM3624CheckLen = errors.New("ibm 3624: check length out of range")
)

// IBM3624IntermediatePIN returns the IBM 3624 intermediate PIN: the validation data
// (16 hex digits) enciphered under the PIN verification key with TDES ECB, each digit
// of the result replaced by the digit of decTable at that position. All 16 digits are
// returned; the PIN methods use its leftmost digits.
func IBM3624IntermediatePIN(pvk []byte, validationData, decTable string) (string, error) {
	if len(validationData) != ibm3624ValidationHexLen {
		return "", errIBM3624Validation
	}

	block, err := hex.DecodeString(validationData)
	if err != nil {
		return "", errIBM3624Validation
	}

	if len(decTable) != ibm3624DecTableLen || !isDecimal(decTable) || !validDecimalisationTable(decTable) {
		return "", ErrIBM3624DecTable
	}

	cipher, err := des.NewTripleDESCipher(PrepareTripleDESKey(pvk)) //nolint:gosec // IBM 3624 uses TDES.
	if err != nil {
		return "", fmt.Errorf("ibm 3624: pvk: %w", err)
	}

	enc := make([]byte, ibm3624BlockLen)
	cipher.Encrypt(enc, block)

	var out strings.Builder

	for _, d := range strings.ToUpper(hex.EncodeToString(enc)) {
		out.WriteByte(decTable[strings.IndexRune(hexDigitsUpper, d)])
	}

	return out.String(), nil
}

// IBM3624Offset returns the IBM 3624 offset of pin: digit by digit, pin minus the
// leftmost len(pin) digits of the intermediate PIN, modulo 10 without borrows.
func IBM3624Offset(pin, intermediate string) (string, error) {
	if !isDecimal(pin) || !isDecimal(intermediate) {
		return "", errIBM3624Digits
	}

	if len(pin) > len(intermediate) {
		return "", errIBM3624Length
	}

	out := make([]byte, len(pin))
	for i := range pin {
		out[i] = '0' + (pin[i]-intermediate[i]+decimalBase)%decimalBase
	}

	return string(out), nil
}

// IBM3624VerifyOffset reports whether pin verifies against offset by the IBM 3624
// method: the leftmost len(pin) digits of the intermediate PIN plus the offset, digit
// by digit modulo 10, must equal pin in its rightmost checkLen digits. The offset must
// have as many digits as the PIN; otherwise the PIN does not verify.
func IBM3624VerifyOffset(pin, offset, intermediate string, checkLen int) (bool, error) {
	if !isDecimal(pin) || !isDecimal(offset) || !isDecimal(intermediate) {
		return false, errIBM3624Digits
	}

	if checkLen < 1 || checkLen > len(intermediate) {
		return false, errIBM3624CheckLen
	}

	if len(offset) != len(pin) || len(pin) < checkLen || len(pin) > len(intermediate) {
		return false, nil
	}

	sum := make([]byte, len(pin))
	for i := range pin {
		sum[i] = '0' + (intermediate[i]-'0'+offset[i]-'0')%decimalBase
	}

	return subtle.ConstantTimeCompare(sum[len(sum)-checkLen:], []byte(pin[len(pin)-checkLen:])) == 1, nil
}

func isDecimal(s string) bool {
	return s != "" && strings.Trim(s, decimalDigits) == ""
}

// validDecimalisationTable reports whether a 16-digit decimalisation table passes the
// payShield default checks: at least 8 distinct digits and no digit used more than four
// times. It assumes decTable is already 16 decimal digits.
func validDecimalisationTable(decTable string) bool {
	var counts [decimalBase]int

	for i := range decTable {
		counts[decTable[i]-'0']++
	}

	distinct := 0

	for _, count := range counts {
		if count > ibm3624MaxDigitRepeat {
			return false
		}

		if count > 0 {
			distinct++
		}
	}

	return distinct >= ibm3624MinDistinctDigits
}
