package logic

import (
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

const (
	zpkPinKeyType = "001" // ZPK, LMK pair 06-07
	tpkPinKeyType = "002" // TPK, LMK pair 14-15

	pinLMKFieldsLen = pinBlockHexLen + pinFormatCodeLen + panDigitsLen

	lmkIDLen = 2 // digits of the optional '%' + 2N LMK identifier
)

// pinLMKFormat parses a PIN block format code for the J* commands. Only formats
// whose extra data is the 12-digit account number (or none) are accepted; others
// answer 23.
func pinLMKFormat(cmd, code string) (pinblock.PinBlockFormat, error) {
	format, err := pinblock.ParseThalesFormat(code)
	if err != nil || (format.ParamKind() != pinblock.ParamPAN && format.ParamKind() != pinblock.ParamNone) {
		logError(cmd + ": unsupported PIN block format " + code)

		return format, errorcodes.Err23
	}

	return format, nil
}

// openPinBlockForLMK decrypts a PIN block under clearKey and decodes the clear PIN.
func openPinBlockForLMK(cmd string, clearKey []byte, blockHex, formatCode, account string) (string, error) {
	format, err := pinLMKFormat(cmd, formatCode)
	if err != nil {
		return "", err
	}

	block, err := hex.DecodeString(blockHex)
	if err != nil || len(block) != pinBlockByteLen {
		logError(cmd + ": PIN block is not 16 hex digits")

		return "", errorcodes.Err15
	}

	plain, err := cryptPinBlock(clearKey, block, false)
	if err != nil {
		return "", errorcodes.Err15
	}

	pin, err := pinblock.DecodePinBlock(strings.ToUpper(hex.EncodeToString(plain)), account, format)
	if err != nil {
		logError(fmt.Sprintf("%s: PIN block does not decode: %v", cmd, err))

		return "", errorcodes.Err20
	}

	return pin, nil
}

// sealPinBlockFromLMK encodes pin in the given format and encrypts it under clearKey.
func sealPinBlockFromLMK(cmd string, clearKey []byte, pin, formatCode, account string) (string, error) {
	format, err := pinLMKFormat(cmd, formatCode)
	if err != nil {
		return "", err
	}

	plainHex, err := pinblock.EncodePinBlock(pin, account, format)
	if err != nil {
		logError(fmt.Sprintf("%s: PIN block does not encode: %v", cmd, err))

		return "", errorcodes.Err24
	}

	plain, err := hex.DecodeString(plainHex)
	if err != nil {
		return "", errorcodes.Err68
	}

	enc, err := cryptPinBlock(clearKey, plain, true)
	if err != nil {
		return "", errorcodes.Err15
	}

	return strings.ToUpper(hex.EncodeToString(enc)), nil
}

// readPINKey reads a ZPK or TPK under the LMK ('U', 'T' or 'X' scheme) and checks
// parity. parityErr is returned on a parity failure: the source key error (10) for
// JE/JC, the destination key error (11) for JG, matching CA/CC.
func readPINKey(cmd string, data []byte, keyType string, parityErr error) ([]byte, []byte, error) {
	key, rest, err := readTaggedLMKKey(cmd, data, keyType)
	if err != nil {
		return nil, nil, err
	}

	if !cryptoutils.CheckKeyParity(key) {
		logError(cmd + ": PIN key parity error")

		return nil, nil, parityErr
	}

	return key, rest, nil
}

// isDecimal reports whether digits is non-empty and every byte is an ASCII digit.
func isDecimal(digits string) bool {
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
