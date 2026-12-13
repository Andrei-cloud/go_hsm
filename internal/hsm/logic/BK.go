package logic

import (
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

// ExecuteBK generates an IBM 3624 PIN offset for a PIN block under a ZPK or TPK.
//
// Request: key type (3N: 001 ZPK, 002 TPK), that key, the PVK (each 16H, 'U' + 32H or
// 'T' + 48H under the LMK), PIN block (16H), format code (2N), check length (2N),
// account number (12N), decimalisation table (16N) and PIN validation data (12A, a
// single 'N' marks where the account's last five digits go), optionally followed by
// '%' + LMK identifier (2N).
// Response: "BL00" + offset (12H: one digit per PIN digit, right-padded with 'F').
func ExecuteBK(input []byte) ([]byte, error) {
	logInfo("BK: Starting IBM 3624 offset generation.")

	key, pvk, data, err := readBKKeys(input)
	if err != nil {
		return nil, err
	}

	if len(data) < pinBlockHexLen+pinFormatCodeLen {
		logError("BK: insufficient data for PIN block fields")

		return nil, errorcodes.Err15
	}

	blockHex := string(data[:pinBlockHexLen])
	formatCode := string(data[pinBlockHexLen : pinBlockHexLen+pinFormatCodeLen])

	fields, rest, err := readIBMFields("BK", data[pinBlockHexLen+pinFormatCodeLen:])
	if err != nil {
		return nil, err
	}

	if err := skipIBMLMKID("BK", rest); err != nil {
		return nil, err
	}

	pin, err := openIBMPin("BK", key, blockHex, formatCode, fields.account)
	if err != nil {
		return nil, err
	}

	if len(pin) < fields.checkLen {
		logError("BK: PIN shorter than the check length")

		return nil, errorcodes.Err24
	}

	natural, err := ibmIntermediate("BK", pvk, fields)
	if err != nil {
		return nil, err
	}

	offset, err := cryptoutils.IBM3624Offset(pin, natural)
	if err != nil {
		logError("BK: offset calculation failed")

		return nil, errorcodes.Err15
	}

	return append([]byte("BL00"), offset+strings.Repeat("F", ibmOffsetLen-len(offset))...), nil
}

// readBKKeys reads BK's key type (001 ZPK or 002 TPK), that key and the PVK, and
// returns both clear keys and what follows.
func readBKKeys(input []byte) ([]byte, []byte, []byte, error) {
	if len(input) < keyTypeLength {
		logError("BK: missing key type")

		return nil, nil, nil, errorcodes.Err15
	}

	keyType := string(input[:keyTypeLength])
	if keyType != zpkKeyType && keyType != tpkKeyType {
		logError("BK: invalid key type " + keyType)

		return nil, nil, nil, errorcodes.Err15
	}

	key, data, err := readLMKKeyChecked("BK", "PIN key", input[keyTypeLength:], keyType, errorcodes.Err10)
	if err != nil {
		return nil, nil, nil, err
	}

	pvk, data, err := readLMKKeyChecked("BK", "PVK", data, pvkKeyType, errorcodes.Err11)
	if err != nil {
		return nil, nil, nil, err
	}

	return key, pvk, data, nil
}
