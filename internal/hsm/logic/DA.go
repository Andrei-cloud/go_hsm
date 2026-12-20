package logic

import (
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const (
	tpkKeyType = "002" // TPK, LMK pair 14-15

	ibmVerifyHeadLen = pinLengthFieldLen + pinBlockHexLen + pinFormatCodeLen
)

// ExecuteDA verifies a terminal PIN by the IBM 3624 offset method under Variant LMK or Key Block LMK ('S').
func ExecuteDA(input []byte) ([]byte, error) {
	return verifyIBMOffset("DA", "DB", tpkKeyType, []string{"P0", "71"}, input)
}

// ExecuteEA is DA for a PIN block under a ZPK (interchange PIN); it answers "EB00" or "EB01".
func ExecuteEA(input []byte) ([]byte, error) {
	return verifyIBMOffset("EA", "EB", zpkKeyType, []string{"P0", "72"}, input)
}

func verifyIBMOffset(cmd, respCode, keyType string, pinKeyUsages []string, input []byte) ([]byte, error) {
	logInfo(cmd + ": Starting IBM 3624 offset PIN verification.")

	pinKey, pvkKey, data, err := readIBMVerifyKeys(cmd, keyType, pinKeyUsages, input)
	if err != nil {
		return nil, err
	}

	blockHex, formatCode, fields, offset, lmkID, err := readIBMVerifyFields(cmd, data)
	if err != nil {
		return nil, err
	}

	if _, _, err := validateLMKContext(cmd, lmkID, pinKey, pvkKey); err != nil {
		return nil, err
	}

	pin, err := openIBMPin(cmd, pinKey.ClearKey, blockHex, formatCode, fields.account)
	if err != nil {
		return nil, err
	}

	if len(pin) < fields.checkLen {
		logError(cmd + ": PIN shorter than the check length")

		return nil, errorcodes.Err24
	}

	natural, err := ibmIntermediate(cmd, pvkKey.ClearKey, fields)
	if err != nil {
		return nil, err
	}

	verified, err := cryptoutils.IBM3624VerifyOffset(pin, offset, natural, fields.checkLen)
	if err != nil {
		logError(cmd + ": invalid offset")

		return nil, errorcodes.Err15
	}

	if !verified {
		logInfo(cmd + ": PIN verification failed")

		return []byte(respCode + "01"), nil
	}

	return []byte(respCode + "00"), nil
}

func readIBMVerifyKeys(
	cmd, keyType string,
	pinKeyUsages []string,
	input []byte,
) (UnwrappedLMKKey, UnwrappedLMKKey, []byte, error) {
	pinKeyPolicy := LMKKeyPolicy{
		VariantKeyType: keyType,
		AllowedUsages:  pinKeyUsages,
		AllowedAlgs:    "DT",
		AllowedModes:   "BD",
		ParityErr:      errorcodes.Err10,
		AllowPlain16H:  true,
	}

	pinKey, data, err := readLMKKey(cmd, "PIN key", input, pinKeyPolicy, "")
	if err != nil {
		return UnwrappedLMKKey{}, UnwrappedLMKKey{}, nil, err
	}

	pvkPolicy := LMKKeyPolicy{
		VariantKeyType: pvkKeyType,
		AllowedUsages:  []string{"V0", "V1"},
		AllowedAlgs:    "DT",
		AllowedModes:   "BCV",
		ParityErr:      errorcodes.Err11,
		AllowPlain16H:  true,
	}

	pvkKey, data, err := readLMKKey(cmd, "PVK", data, pvkPolicy, "")
	if err != nil {
		return UnwrappedLMKKey{}, UnwrappedLMKKey{}, nil, err
	}

	return pinKey, pvkKey, data, nil
}

// readIBMVerifyFields reads DA/EA's maximum PIN length (2N), PIN block (16H), format code
// (2N), IBM 3624 fields, offset (12H), and optional '%' + LMK identifier (2N).
func readIBMVerifyFields(cmd string, data []byte) (string, string, ibmFields, string, string, error) {
	if len(data) < ibmVerifyHeadLen {
		logError(cmd + ": insufficient data for PIN block fields")

		return "", "", ibmFields{}, "", "", errorcodes.Err15
	}

	if !isAllDigits(string(data[:pinLengthFieldLen])) {
		logError(cmd + ": maximum PIN length is not numeric")

		return "", "", ibmFields{}, "", "", errorcodes.Err15
	}

	blockHex := string(data[pinLengthFieldLen : pinLengthFieldLen+pinBlockHexLen])
	formatCode := string(data[pinLengthFieldLen+pinBlockHexLen : ibmVerifyHeadLen])

	fields, rest, err := readIBMFields(cmd, data[ibmVerifyHeadLen:])
	if err != nil {
		return "", "", ibmFields{}, "", "", err
	}

	if len(rest) < ibmOffsetLen {
		logError(cmd + ": missing offset")

		return "", "", ibmFields{}, "", "", errorcodes.Err15
	}

	offset := strings.TrimRight(string(rest[:ibmOffsetLen]), "F")

	lmkID, err := readIBMLMKID(cmd, rest[ibmOffsetLen:])
	if err != nil {
		return "", "", ibmFields{}, "", "", err
	}

	return blockHex, formatCode, fields, offset, lmkID, nil
}
