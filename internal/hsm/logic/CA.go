package logic

import (
	"fmt"
	"slices"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

// ExecuteCA translates a PIN block encrypted under a TPK to one encrypted under
// a ZPK or BDK under Variant LMK.
func ExecuteCA(input []byte) ([]byte, error) {
	logInfo("CA: Starting PIN block translation.")
	logDebug(fmt.Sprintf("CA: Input length: %d, hex: %x", len(input), input))

	srcClear, data, err := readTaggedLMKKey("CA", input, "002")
	if err != nil {
		return nil, err
	}

	dstKeyType, data, err := parseCADestinationKeyType(data)
	if err != nil {
		return nil, err
	}

	dstClear, data, err := readTaggedLMKKey("CA", data, dstKeyType)
	if err != nil {
		return nil, err
	}

	if !cryptoutils.CheckKeyParity(srcClear) {
		logError("CA: Source key parity check failed")

		return nil, errorcodes.Err10
	}

	if !cryptoutils.CheckKeyParity(dstClear) {
		logError("CA: Destination key parity check failed")

		return nil, errorcodes.Err11
	}

	body, err := translatePinFields("CA", srcClear, dstClear, data)
	if err != nil {
		return nil, err
	}

	resp := slices.Concat([]byte("CB00"), body)
	logDebug(fmt.Sprintf("CA: Final response: %s", string(resp)))

	return resp, nil
}

func parseCADestinationKeyType(data []byte) (string, []byte, error) {
	if len(data) < 1 {
		logError("CA: Missing destination key")

		return "", nil, errorcodes.Err15
	}

	switch data[0] {
	case '*':
		return "009", data[1:], nil
	case '~':
		return "609", data[1:], nil
	default:
		return "001", data, nil
	}
}
