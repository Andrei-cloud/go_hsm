package logic

import (
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
	"github.com/andrei-cloud/go_hsm/pkg/pinblock"
)

const (
	pvkDoubleSize = 32
	pvkSingleSize = 16
	pinBlockSize  = 16
	fmtCodeSize   = 2
	accNumSize    = 12
	pvkiSize      = 1
	pvvSize       = 4
	pvvTailLen    = pinBlockSize + fmtCodeSize + accNumSize + pvkiSize + pvvSize
)

// ExecuteDC verifies a terminal PIN using Visa PVV under Variant LMK or Key Block LMK ('S').
func ExecuteDC(input []byte) ([]byte, error) {
	return verifyVisaPVV("DC", "DD", tpkKeyType, []string{"P0", "71"}, true, input)
}

func verifyVisaPVV(
	cmd, respCode, pinKeyType string,
	pinKeyUsages []string,
	allowPlain16H bool,
	input []byte,
) ([]byte, error) {
	logInfo(cmd + ": starting PIN verification using Visa PVV")

	badSchemeErr := errorcodes.Err26
	if allowPlain16H {
		badSchemeErr = errorcodes.Err15
	}

	pinKeyPolicy := LMKKeyPolicy{
		VariantKeyType: pinKeyType,
		AllowedUsages:  pinKeyUsages,
		AllowedAlgs:    "DT",
		AllowedModes:   "BD",
		ParityErr:      errorcodes.Err10,
		AllowPlain16H:  allowPlain16H,
		BadSchemeErr:   badSchemeErr,
	}

	pinKey, data, err := readLMKKey(cmd, "PIN key", input, pinKeyPolicy, "")
	if err != nil {
		return nil, err
	}

	pvkKey, data, err := readVisaPVK(cmd, data)
	if err != nil {
		return nil, err
	}

	if len(data) < pvvTailLen {
		logError(cmd + ": insufficient data for remaining fields")

		return nil, errorcodes.Err15
	}

	encPinHex := string(data[:pinBlockSize])
	formatCode := string(data[pinBlockSize : pinBlockSize+fmtCodeSize])
	accountNum := string(data[pinBlockSize+fmtCodeSize : pinBlockSize+fmtCodeSize+accNumSize])
	pvki := string(data[pinBlockSize+fmtCodeSize+accNumSize : pinBlockSize+fmtCodeSize+accNumSize+pvkiSize])
	pvv := string(data[pinBlockSize+fmtCodeSize+accNumSize+pvkiSize : pvvTailLen])

	lmkID, rest, err := parseOptionalLMKID(cmd, data[pvvTailLen:])
	if err != nil {
		return nil, err
	}

	if len(rest) > 0 {
		logError(cmd + ": unexpected trailing data")

		return nil, errorcodes.Err15
	}

	if _, _, err := validateLMKContext(cmd, lmkID, pinKey, pvkKey); err != nil {
		return nil, err
	}

	return checkVisaPVV(cmd, respCode, pinKey.ClearKey, pvkKey.ClearKey, encPinHex, formatCode, accountNum, pvki, pvv)
}

func readVisaPVK(cmd string, data []byte) (UnwrappedLMKKey, []byte, error) {
	if len(data) == 0 {
		logError(cmd + ": missing PVK data")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	if data[0] == thalesKeyBlockScheme {
		pvkPolicy := LMKKeyPolicy{
			AllowedUsages: []string{"V0", "V2"},
			AllowedAlgs:   "DT",
			AllowedModes:  "BCV",
			ParityErr:     errorcodes.Err11,
		}

		pvkKey, rest, err := readLMKKey(cmd, "PVK", data, pvkPolicy, "")
		if err != nil {
			return UnwrappedLMKKey{}, nil, err
		}

		if len(pvkKey.ClearKey) != doubleKeyLength {
			logError(cmd + ": Visa PVK must be double-length (16 bytes)")

			return UnwrappedLMKKey{}, nil, errorcodes.ErrA5
		}

		return pvkKey, rest, nil
	}

	if data[0] == 'U' {
		pvkPolicy := LMKKeyPolicy{
			VariantKeyType: pvkKeyType,
			ParityErr:      errorcodes.Err11,
			BadSchemeErr:   errorcodes.Err15,
		}

		return readLMKKey(cmd, "PVK", data, pvkPolicy, "")
	}

	return readPairedSinglePVK(cmd, data)
}

func readPairedSinglePVK(cmd string, data []byte) (UnwrappedLMKKey, []byte, error) {
	if len(data) < pvkDoubleSize {
		logError(cmd + ": insufficient data for PVK components")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	encA, err := hex.DecodeString(string(data[:pvkSingleSize]))
	if err != nil {
		logError(cmd + ": invalid first PVK component hex format")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	encB, err := hex.DecodeString(string(data[pvkSingleSize:pvkDoubleSize]))
	if err != nil {
		logError(cmd + ": invalid second PVK component hex format")

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	pvkA, err := LMKProviderInstance.DecryptUnderLMK(encA, pvkKeyType, 'X')
	if err != nil {
		return UnwrappedLMKKey{}, nil, errorcodes.Err68
	}

	if !cryptoutils.CheckKeyParity(pvkA) {
		return UnwrappedLMKKey{}, nil, errorcodes.Err11
	}

	pvkB, err := LMKProviderInstance.DecryptUnderLMK(encB, pvkKeyType, 'X')
	if err != nil {
		return UnwrappedLMKKey{}, nil, errorcodes.Err68
	}

	if !cryptoutils.CheckKeyParity(pvkB) {
		return UnwrappedLMKKey{}, nil, errorcodes.Err11
	}

	return UnwrappedLMKKey{
		ClearKey: slices.Concat(pvkA, pvkB),
		Scheme:   'U',
	}, data[pvkDoubleSize:], nil
}

func checkVisaPVV(
	cmd, respCode string,
	pinKey, pvk []byte,
	encPinHex, formatCode, accountNum, pvki, pvv string,
) ([]byte, error) {
	pinBlockBin, err := hex.DecodeString(encPinHex)
	if err != nil || len(pinBlockBin) != pinBlockByteLen {
		logError(cmd + ": invalid PIN block hex format")

		return nil, errorcodes.Err15
	}

	clearBlock, err := cryptPinBlock(pinKey, pinBlockBin, false)
	if err != nil {
		logError(fmt.Sprintf("%s: failed to decrypt PIN block: %v", cmd, err))

		return nil, errorcodes.Err68
	}

	pinFormat, err := pinblock.ParseThalesFormat(formatCode)
	if err != nil {
		logError(cmd + ": invalid PIN block format code: " + formatCode)

		return nil, errorcodes.Err23
	}

	clearPIN, err := pinblock.DecodePinBlock(hex.EncodeToString(clearBlock), accountNum, pinFormat)
	if err != nil {
		logError(cmd + ": failed to extract clear PIN")

		return nil, errorcodes.Err20
	}

	calculated, err := cryptoutils.GetVisaPVV(accountNum, pvki, clearPIN, pvk)
	if err != nil {
		logError(cmd + ": failed to calculate PVV")

		return nil, errorcodes.Err68
	}

	if string(calculated) != pvv {
		logError(cmd + ": PVV verification failed")

		return nil, errorcodes.Err01
	}

	return []byte(respCode + errorcodes.Err00.CodeOnly()), nil
}
