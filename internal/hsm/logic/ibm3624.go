package logic

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

const (
	pvkKeyType = "002" // PVK, LMK pair 14-15

	ibmCheckLenLen   = 2
	ibmAccountLen    = 12
	ibmDecTableLen   = 16
	ibmValidationLen = 12
	ibmOffsetLen     = 12
	ibmFieldsLen     = ibmCheckLenLen + ibmAccountLen + ibmDecTableLen + ibmValidationLen
	ibmAccountDigits = 5 // account digits that replace the 'N' character of the validation data
	minPINLength     = 4
	maxPINLength     = 12

	ibmLMKIDFlag = '%'
	ibmLMKIDLen  = 2
	ibmHexDigits = "0123456789ABCDEF"
)

// ibmFields are the IBM 3624 request fields that follow the PIN block format code.
type ibmFields struct {
	checkLen   int
	account    string
	decTable   string
	validation string
}

// readLMKKeyChecked reads a key under the LMK (16H, 'U' + 32H or 'T' + 48H), decrypts
// it as keyType and checks its parity, answering parityErr on a parity error.
func readLMKKeyChecked(cmd, name string, data []byte, keyType string, parityErr error) ([]byte, []byte, error) {
	scheme, enc, rest, err := readKeyUnderLMK(data)
	if err != nil {
		logError(cmd + ": invalid " + name)

		return nil, nil, err
	}

	clearKey, err := LMKProviderInstance.DecryptUnderLMK(enc, keyType, scheme)
	if err != nil {
		logError(cmd + ": " + name + " decryption failed")

		return nil, nil, errorcodes.Err68
	}

	if !cryptoutils.CheckKeyParity(clearKey) {
		logError(cmd + ": " + name + " parity error")

		return nil, nil, parityErr
	}

	return clearKey, rest, nil
}

// readIBMFields reads the check length (2N, 04-12), account number (12N), decimalisation
// table (16N) and PIN validation data (12A) and returns what follows.
func readIBMFields(cmd string, data []byte) (ibmFields, []byte, error) {
	if len(data) < ibmFieldsLen {
		logError(cmd + ": insufficient data for IBM 3624 fields")

		return ibmFields{}, nil, errorcodes.Err15
	}

	checkLen, err := strconv.Atoi(string(data[:ibmCheckLenLen]))
	if err != nil || checkLen < minPINLength || checkLen > maxPINLength {
		logError(cmd + ": invalid check length")

		return ibmFields{}, nil, errorcodes.Err15
	}

	data = data[ibmCheckLenLen:]
	fields := ibmFields{
		checkLen:   checkLen,
		account:    string(data[:ibmAccountLen]),
		decTable:   string(data[ibmAccountLen : ibmAccountLen+ibmDecTableLen]),
		validation: string(data[ibmAccountLen+ibmDecTableLen : ibmFieldsLen-ibmCheckLenLen]),
	}

	return fields, data[ibmFieldsLen-ibmCheckLenLen:], nil
}

// ibmValidationBlock turns the 12-character PIN validation data into the 16 hex digits
// the IBM 3624 method enciphers. The field is 11 hex digits and a single 'N', which the
// HSM replaces with the account number's last five digits (11 + 5 = 16 hex digits). Any
// other shape — no 'N', more than one, or a non-hex character — is rejected with Err15.
func ibmValidationBlock(validation, account string) (string, error) {
	mark := strings.IndexByte(validation, 'N')
	if mark < 0 || strings.IndexByte(validation[mark+1:], 'N') >= 0 {
		return "", errorcodes.Err15
	}

	if rest := validation[:mark] + validation[mark+1:]; strings.Trim(strings.ToUpper(rest), ibmHexDigits) != "" {
		return "", errorcodes.Err15
	}

	return validation[:mark] + account[len(account)-ibmAccountDigits:] + validation[mark+1:], nil
}

// openIBMPin decrypts a PIN block under key, decodes it in the given Thales format
// with the account number, and checks the PIN length (4-12).
func openIBMPin(cmd string, key []byte, blockHex, formatCode, account string) (string, error) {
	format, err := pinblock.ParseThalesFormat(formatCode)
	if err != nil {
		logError(cmd + ": invalid PIN block format " + formatCode)

		return "", errorcodes.Err23
	}

	block, err := hex.DecodeString(blockHex)
	if err != nil || len(block) != pinBlockByteLen {
		logError(cmd + ": PIN block is not hex")

		return "", errorcodes.Err15
	}

	plain, err := cryptPinBlock(key, block, false)
	if err != nil {
		return "", err
	}

	pin, err := pinblock.DecodePinBlock(fmt.Sprintf("%X", plain), account, format)
	if err != nil {
		logError(fmt.Sprintf("%s: PIN block does not decode: %v", cmd, err))

		return "", errorcodes.Err20
	}

	if len(pin) < minPINLength || len(pin) > maxPINLength {
		logError(cmd + ": PIN length out of range")

		return "", errorcodes.Err24
	}

	return pin, nil
}

// ibmIntermediate computes the IBM 3624 intermediate PIN for the request fields.
func ibmIntermediate(cmd string, pvk []byte, fields ibmFields) (string, error) {
	validation, err := ibmValidationBlock(fields.validation, fields.account)
	if err != nil {
		logError(cmd + ": invalid PIN validation data")

		return "", err
	}

	natural, err := cryptoutils.IBM3624IntermediatePIN(pvk, validation, fields.decTable)
	if err != nil {
		logError(fmt.Sprintf("%s: %v", cmd, err))

		if errors.Is(err, cryptoutils.ErrIBM3624DecTable) {
			return "", errorcodes.Err25
		}

		return "", errorcodes.Err15
	}

	return natural, nil
}

// skipIBMLMKID accepts an optional '%' + LMK identifier (2N) after the request and
// rejects any other trailing data, as the key-scheme commands do.
func skipIBMLMKID(cmd string, data []byte) error {
	if len(data) == 0 {
		return nil
	}

	id := string(data)
	if len(id) == 1+ibmLMKIDLen && id[0] == ibmLMKIDFlag && isAllDigits(id[1:]) {
		return nil
	}

	logError(cmd + ": unexpected trailing data")

	return errorcodes.Err15
}

// isAllDigits reports whether digits is non-empty and every byte is an ASCII digit.
func isAllDigits(digits string) bool {
	if digits == "" {
		return false
	}

	for i := range digits {
		if digits[i] < '0' || digits[i] > '9' {
			return false
		}
	}

	return true
}
