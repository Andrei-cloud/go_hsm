package logic

import (
	"fmt"
	"slices"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

// ExecuteCA translates a PIN block encrypted under a TPK to one encrypted under
// a ZPK or BDK, supporting both Variant LMK and Thales Key Block LMK ('S').
func ExecuteCA(input []byte) ([]byte, error) {
	logInfo("CA: Starting PIN block translation.")
	logDebug(fmt.Sprintf("CA: Input length: %d, hex: %x", len(input), input))

	srcPolicy := LMKKeyPolicy{
		VariantKeyType: tpkKeyType,
		AllowedUsages:  []string{"P0", "71"},
		AllowedAlgs:    "DT",
		AllowedModes:   "BD",
		ParityErr:      errorcodes.Err10,
		AllowXScheme:   true,
		BadSchemeErr:   errorcodes.Err15,
	}

	srcKey, data, err := readLMKKey("CA", "source TPK", input, srcPolicy, "")
	if err != nil {
		return nil, err
	}

	dstKeyType, dstUsages, data, err := parseCADestinationKeyType(data)
	if err != nil {
		return nil, err
	}

	dstPolicy := LMKKeyPolicy{
		VariantKeyType: dstKeyType,
		AllowedUsages:  dstUsages,
		AllowedAlgs:    "DT",
		AllowedModes:   "BE",
		ParityErr:      errorcodes.Err11,
		AllowXScheme:   true,
		BadSchemeErr:   errorcodes.Err15,
	}

	dstKey, data, err := readLMKKey("CA", "destination key", data, dstPolicy, "")
	if err != nil {
		return nil, err
	}

	body, err := translatePinFields("CA", srcKey, dstKey, data)
	if err != nil {
		return nil, err
	}

	resp := slices.Concat([]byte("CB00"), body)
	logDebug(fmt.Sprintf("CA: Final response: %s", string(resp)))

	return resp, nil
}

func parseCADestinationKeyType(data []byte) (string, []string, []byte, error) {
	if len(data) < 1 {
		logError("CA: Missing destination key")

		return "", nil, nil, errorcodes.Err15
	}

	switch data[0] {
	case '*':
		return "009", []string{"B0", "41"}, data[1:], nil
	case '~':
		return "609", []string{"B0", "41"}, data[1:], nil
	default:
		return zpkKeyType, []string{"P0", "72"}, data, nil
	}
}
