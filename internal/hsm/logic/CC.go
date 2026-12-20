package logic

import (
	"fmt"
	"slices"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
)

// zpkKeyType is the variant LMK key type of a zone PIN key.
const zpkKeyType = "001"

// ExecuteCC translates a PIN block from encryption under one ZPK to encryption under
// another, optionally changing the PIN block format, under Variant LMK or Key Block LMK ('S').
//
// Request: source ZPK and destination ZPK (each 'U', 'T', 'X' + hex, or 'S' key block),
// maximum PIN length (2N), source PIN block (16H), source and destination format codes
// (2N each), extra format data (12-digit account number for PAN-based formats), and
// optional '%' + LMK identifier (2N).
// Response: "CD00" + PIN length (2N) + destination PIN block (16H) + destination format.
func ExecuteCC(input []byte) ([]byte, error) {
	logInfo("CC: Starting PIN block translation from ZPK to ZPK.")
	logDebug(fmt.Sprintf("CC: Input length: %d", len(input)))

	srcPolicy := LMKKeyPolicy{
		VariantKeyType: zpkKeyType,
		AllowedUsages:  []string{"P0", "72"},
		AllowedAlgs:    "DT",
		AllowedModes:   "BD",
		ParityErr:      errorcodes.Err10,
		AllowXScheme:   true,
		BadSchemeErr:   errorcodes.Err15,
	}

	srcKey, data, err := readLMKKey("CC", "source ZPK", input, srcPolicy, "")
	if err != nil {
		return nil, err
	}

	dstPolicy := LMKKeyPolicy{
		VariantKeyType: zpkKeyType,
		AllowedUsages:  []string{"P0", "72"},
		AllowedAlgs:    "DT",
		AllowedModes:   "BE",
		ParityErr:      errorcodes.Err11,
		AllowXScheme:   true,
		BadSchemeErr:   errorcodes.Err15,
	}

	dstKey, data, err := readLMKKey("CC", "destination ZPK", data, dstPolicy, "")
	if err != nil {
		return nil, err
	}

	body, err := translatePinFields("CC", srcKey, dstKey, data)
	if err != nil {
		return nil, err
	}

	return slices.Concat([]byte("CD00"), body), nil
}
