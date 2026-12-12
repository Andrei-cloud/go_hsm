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

// ExecuteDA verifies a terminal PIN by the IBM 3624 offset method.
//
// Request: TPK, PVK (each 16H, 'U' + 32H or 'T' + 48H under the LMK), maximum PIN length
// (2N), PIN block (16H), format code (2N), check length (2N), account number (12N),
// decimalisation table (16N), PIN validation data (12A, a single 'N' marks where the
// account's last five digits go) and offset (12H, left-justified, padded with 'F'),
// optionally followed by '%' + LMK identifier (2N).
// Response: "DB00" when the PIN verifies, "DB01" when it does not. go_hsm answers "00",
// not the legacy v3.4 "02" double-length-PVK warning, and uses a variable-length offset
// (one digit per PIN digit).
func ExecuteDA(input []byte) ([]byte, error) {
	return verifyIBMOffset("DA", "DB", tpkKeyType, input)
}

// ExecuteEA is DA for a PIN block under a ZPK (interchange PIN); it answers "EB00" or "EB01".
func ExecuteEA(input []byte) ([]byte, error) {
	return verifyIBMOffset("EA", "EB", zpkKeyType, input)
}

func verifyIBMOffset(cmd, respCode, keyType string, input []byte) ([]byte, error) {
	logInfo(cmd + ": Starting IBM 3624 offset PIN verification.")

	key, data, err := readLMKKeyChecked(cmd, "PIN key", input, keyType, errorcodes.Err10)
	if err != nil {
		return nil, err
	}

	pvk, data, err := readLMKKeyChecked(cmd, "PVK", data, pvkKeyType, errorcodes.Err11)
	if err != nil {
		return nil, err
	}

	blockHex, formatCode, fields, offset, err := readIBMVerifyFields(cmd, data)
	if err != nil {
		return nil, err
	}

	pin, err := openIBMPin(cmd, key, blockHex, formatCode, fields.account)
	if err != nil {
		return nil, err
	}

	if len(pin) < fields.checkLen {
		logError(cmd + ": PIN shorter than the check length")

		return nil, errorcodes.Err24
	}

	natural, err := ibmIntermediate(cmd, pvk, fields)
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

// readIBMVerifyFields reads DA/EA's maximum PIN length (2N), PIN block (16H), format code
// (2N), IBM 3624 fields and the offset (12H), accepting an optional '%' + LMK identifier
// after the offset and rejecting any other trailing data.
func readIBMVerifyFields(cmd string, data []byte) (string, string, ibmFields, string, error) {
	if len(data) < ibmVerifyHeadLen {
		logError(cmd + ": insufficient data for PIN block fields")

		return "", "", ibmFields{}, "", errorcodes.Err15
	}

	if !isAllDigits(string(data[:pinLengthFieldLen])) {
		logError(cmd + ": maximum PIN length is not numeric")

		return "", "", ibmFields{}, "", errorcodes.Err15
	}

	blockHex := string(data[pinLengthFieldLen : pinLengthFieldLen+pinBlockHexLen])
	formatCode := string(data[pinLengthFieldLen+pinBlockHexLen : ibmVerifyHeadLen])

	fields, rest, err := readIBMFields(cmd, data[ibmVerifyHeadLen:])
	if err != nil {
		return "", "", ibmFields{}, "", err
	}

	if len(rest) < ibmOffsetLen {
		logError(cmd + ": missing offset")

		return "", "", ibmFields{}, "", errorcodes.Err15
	}

	offset := strings.TrimRight(string(rest[:ibmOffsetLen]), "F")

	if err := skipIBMLMKID(cmd, rest[ibmOffsetLen:]); err != nil {
		return "", "", ibmFields{}, "", err
	}

	return blockHex, formatCode, fields, offset, nil
}
