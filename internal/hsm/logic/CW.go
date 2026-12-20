// Package logic implements HSM command business logic.
package logic

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/common"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const (
	cvkVariantKeyType = "402"
	cvkSingleHexLen   = 16
	cvkDoubleHexLen   = 32
	cvvMinPANLen      = 13
	cvvMaxPANLen      = 19
	cvvExpDateLen     = 4
	cvvServCodeLen    = 3
	cvvCodeLen        = 3
	cwMinDataAfterKey = cvvMinPANLen + 1 + cvvExpDateLen + cvvServCodeLen
	cyMinDataAfterKey = cvvCodeLen + 1 + 1 + cvvExpDateLen + cvvServCodeLen
)

// ExecuteCW executes the CW command to generate a CVV under either a Variant LMK CVK
// ('U'+32H or paired 16H+16H) or a Thales 'S' Key-Block CVK.
func ExecuteCW(input []byte) ([]byte, error) {
	logInfo("CW: Starting CVV generation.")
	logDebug("CW: Input data: " + common.FormatData(input))

	cvkKey, remainingData, err := readCVK("CW", "BCG", cwMinDataAfterKey, input)
	if err != nil {
		return nil, err
	}

	panHexStr, expDateStr, servCodeStr, tail, err := parseCVVCardData("CW", remainingData, true)
	if err != nil {
		return nil, err
	}

	if err := validateCVVTrailingLMK("CW", tail, cvkKey); err != nil {
		return nil, err
	}

	cvvValueBytes, err := cryptoutils.GetVisaCVV(panHexStr, expDateStr, servCodeStr, cvkKey.ClearKey)
	if err != nil {
		logDebug(fmt.Sprintf("CW: Error calculating CVV: %v", err))

		return nil, errorcodes.Err42
	}

	response := slices.Concat([]byte("CX00"), cvvValueBytes)
	logDebug("CW: Final response: " + common.FormatData(response))

	return response, nil
}

// readCVK parses a CVK under either Thales Key Block ('S'), double-length Variant ('U'+32H),
// or paired single-length Variant (16H+16H) under key type "402".
func readCVK(cmd, allowedModes string, minAfterKey int, input []byte) (UnwrappedLMKKey, []byte, error) {
	if len(input) == 0 {
		logError(cmd + ": empty input")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	if input[0] == thalesKeyBlockScheme {
		return readKeyBlockCVK(cmd, allowedModes, input)
	}

	if input[0] == 'U' {
		return readDoubleVariantCVK(cmd, minAfterKey, input)
	}

	return readPairedVariantCVK(cmd, minAfterKey, input)
}

func readKeyBlockCVK(cmd, allowedModes string, input []byte) (UnwrappedLMKKey, []byte, error) {
	policy := LMKKeyPolicy{
		AllowedUsages: []string{"C0", "11", "12", "13"},
		AllowedAlgs:   "DT",
		AllowedModes:  allowedModes,
		ParityErr:     errorcodes.Err10,
	}

	cvkKey, rest, err := readLMKKey(cmd, "CVK", input, policy, "")
	if err != nil {
		return UnwrappedLMKKey{}, nil, err
	}

	if len(cvkKey.ClearKey) != doubleKeyLength {
		logError(fmt.Sprintf("%s: CVK key block length %d incompatible (need 16 bytes)", cmd, len(cvkKey.ClearKey)))

		return UnwrappedLMKKey{}, nil, errorcodes.ErrA5
	}

	return cvkKey, rest, nil
}

func readDoubleVariantCVK(cmd string, minAfterKey int, input []byte) (UnwrappedLMKKey, []byte, error) {
	if len(input) < 1+cvkDoubleHexLen+minAfterKey {
		logError(cmd + ": Input data too short for double-length CVK")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	encryptedCVK, err := hex.DecodeString(string(input[1 : 1+cvkDoubleHexLen]))
	if err != nil {
		logError(cmd + ": Invalid CVK format")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	clearCVK, err := LMKProviderInstance.DecryptUnderLMK(encryptedCVK, cvkVariantKeyType, 'U')
	if err != nil {
		logError(fmt.Sprintf("%s: CVK decryption failed: %v", cmd, err))

		if hsmErr, ok := errors.AsType[errorcodes.HSMError](err); ok {
			return UnwrappedLMKKey{}, nil, hsmErr
		}

		return UnwrappedLMKKey{}, nil, errorcodes.Err10
	}

	if len(clearCVK) != doubleKeyLength {
		return UnwrappedLMKKey{}, nil, errorcodes.Err27
	}

	if !cryptoutils.CheckKeyParity(clearCVK) {
		logError(cmd + ": Final CVK parity check failed")

		return UnwrappedLMKKey{}, nil, errorcodes.Err10
	}

	return UnwrappedLMKKey{ClearKey: clearCVK, Scheme: 'U'}, input[1+cvkDoubleHexLen:], nil
}

func readPairedVariantCVK(cmd string, minAfterKey int, input []byte) (UnwrappedLMKKey, []byte, error) {
	if len(input) < cvkDoubleHexLen+minAfterKey {
		logError(cmd + ": Input data too short for CVK pair")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	cvka, err := decryptSingleCVKPart(cmd, "CVKA", input[:cvkSingleHexLen])
	if err != nil {
		return UnwrappedLMKKey{}, nil, err
	}

	cvkb, err := decryptSingleCVKPart(cmd, "CVKB", input[cvkSingleHexLen:cvkDoubleHexLen])
	if err != nil {
		return UnwrappedLMKKey{}, nil, err
	}

	clearCVK := slices.Concat(cvka, cvkb)

	return UnwrappedLMKKey{ClearKey: clearCVK, Scheme: 'X'}, input[cvkDoubleHexLen:], nil
}

func decryptSingleCVKPart(cmd, label string, hexPart []byte) ([]byte, error) {
	encPart, err := hex.DecodeString(string(hexPart))
	if err != nil {
		logError(cmd + ": Invalid " + label + " format")

		return nil, errorcodes.Err15
	}

	clearPart, err := LMKProviderInstance.DecryptUnderLMK(encPart, cvkVariantKeyType, 'X')
	if err != nil {
		logError(fmt.Sprintf("%s: %s decryption failed: %v", cmd, label, err))

		if hsmErr, ok := errors.AsType[errorcodes.HSMError](err); ok {
			return nil, hsmErr
		}

		return nil, errorcodes.Err10
	}

	if !cryptoutils.CheckKeyParity(clearPart) || len(clearPart) != singleKeyLength {
		logError(cmd + ": " + label + " parity or length check failed")

		return nil, errorcodes.Err10
	}

	return clearPart, nil
}

func parseCVVCardData(cmd string, data []byte, enforcePANLen bool) (string, string, string, []byte, error) {
	panDelimiterIndex := bytes.IndexByte(data, ';')
	if panDelimiterIndex <= 0 {
		logError(cmd + ": Invalid PAN format - missing delimiter")

		return "", "", "", nil, errorcodes.Err15
	}

	panHexStr := string(data[:panDelimiterIndex])
	if enforcePANLen && (len(panHexStr) < cvvMinPANLen || len(panHexStr) > cvvMaxPANLen) {
		logError(fmt.Sprintf("%s: Invalid PAN length: %d", cmd, len(panHexStr)))

		return "", "", "", nil, errorcodes.Err15
	}

	afterDelim := panDelimiterIndex + 1
	endCardData := afterDelim + cvvExpDateLen + cvvServCodeLen

	if len(data) < endCardData {
		logError(cmd + ": Missing expiry date or service code")

		return "", "", "", nil, errorcodes.Err15
	}

	expDateStr := string(data[afterDelim : afterDelim+cvvExpDateLen])
	servCodeStr := string(data[afterDelim+cvvExpDateLen : endCardData])

	return panHexStr, expDateStr, servCodeStr, data[endCardData:], nil
}

func validateCVVTrailingLMK(cmd string, tail []byte, cvkKey UnwrappedLMKKey) error {
	if len(tail) == 0 || tail[0] != kbLMKIDFlag {
		return nil
	}

	lmkID, rest, err := parseOptionalLMKID(cmd, tail)
	if err != nil {
		return err
	}

	if len(rest) > 0 {
		logError(cmd + ": unexpected trailing data after LMK identifier")

		return errorcodes.Err15
	}

	_, _, err = validateLMKContext(cmd, lmkID, cvkKey)

	return err
}
