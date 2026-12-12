package logic

import (
	"fmt"
	"slices"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

// zpkKeyType is the variant LMK key type of a zone PIN key.
const zpkKeyType = "001"

// ExecuteCC translates a PIN block from encryption under one ZPK to encryption under
// another, optionally changing the PIN block format, under the variant LMK.
//
// Request: source ZPK and destination ZPK (each 'U', 'T' or 'X' + hex), maximum PIN
// length (2N), source PIN block (16H), source and destination format codes (2N each),
// then the data the formats need (the 12-digit account number for PAN-based formats).
// Response: "CD00" + PIN length (2N) + destination PIN block (16H) + destination format.
func ExecuteCC(input []byte) ([]byte, error) {
	logInfo("CC: Starting PIN block translation from ZPK to ZPK.")
	logDebug(fmt.Sprintf("CC: Input length: %d", len(input)))

	srcClear, data, err := readTaggedLMKKey("CC", input, zpkKeyType)
	if err != nil {
		return nil, err
	}

	dstClear, data, err := readTaggedLMKKey("CC", data, zpkKeyType)
	if err != nil {
		return nil, err
	}

	if !cryptoutils.CheckKeyParity(srcClear) {
		logError("CC: Source key parity check failed")

		return nil, errorcodes.Err10
	}

	if !cryptoutils.CheckKeyParity(dstClear) {
		logError("CC: Destination key parity check failed")

		return nil, errorcodes.Err11
	}

	body, err := translatePinFields("CC", srcClear, dstClear, data)
	if err != nil {
		return nil, err
	}

	return slices.Concat([]byte("CD00"), body), nil
}
