// Package logic implements HSM command business logic.
package logic

import (
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/common"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

// ExecuteCY executes the CY command to verify a CVV under either a Variant LMK CVK
// ('U'+32H or paired 16H+16H) or a Thales 'S' Key-Block CVK.
func ExecuteCY(input []byte) ([]byte, error) {
	logInfo("CY: Starting CVV verification.")
	logDebug(fmt.Sprintf("CY: Input data: %s", common.FormatData(input)))

	cvkKey, rest, err := readCVK("CY", "BCV", cyMinDataAfterKey, input)
	if err != nil {
		return nil, err
	}

	if len(rest) < cvvCodeLen {
		logError("CY: Input data too short for CVV")

		return nil, errorcodes.Err15
	}

	cvv := string(rest[:cvvCodeLen])

	panHexStr, expDateStr, servCodeStr, tail, err := parseCVVCardData("CY", rest[cvvCodeLen:], false)
	if err != nil {
		return nil, err
	}

	if err := validateCVVTrailingLMK("CY", tail, cvkKey); err != nil {
		return nil, err
	}

	calculatedCVV, err := cryptoutils.GetVisaCVV(panHexStr, expDateStr, servCodeStr, cvkKey.ClearKey)
	if err != nil {
		logError(fmt.Sprintf("CY: Error calculating CVV: %v", err))

		return nil, errorcodes.Err42
	}

	if string(calculatedCVV) != cvv {
		logError("CY: CVV verification failed")

		return nil, errorcodes.Err01
	}

	logInfo("CY: CVV verification successful.")

	return []byte("CZ00"), nil
}
