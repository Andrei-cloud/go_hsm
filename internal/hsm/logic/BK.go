package logic

import (
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

// ExecuteBK generates an IBM 3624 PIN offset for a PIN block under a ZPK or TPK,
// supporting both Variant LMK (key type 001/002) and Key Block LMK (key type FFF or 001/002 with 'S' blocks).
func ExecuteBK(input []byte) ([]byte, error) {
	logInfo("BK: Starting IBM 3624 offset generation.")

	pinKey, pvkKey, data, err := readBKKeys(input)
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

	lmkID, err := readIBMLMKID("BK", rest)
	if err != nil {
		return nil, err
	}

	if _, _, err := validateLMKContext("BK", lmkID, pinKey, pvkKey); err != nil {
		return nil, err
	}

	pin, err := openIBMPin("BK", pinKey.ClearKey, blockHex, formatCode, fields.account)
	if err != nil {
		return nil, err
	}

	if len(pin) < fields.checkLen {
		logError("BK: PIN shorter than the check length")

		return nil, errorcodes.Err24
	}

	natural, err := ibmIntermediate("BK", pvkKey.ClearKey, fields)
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

// readBKKeys reads BK's key type (001 ZPK, 002 TPK, or FFF for key-block LMK),
// the PIN key, and the PVK, returning both unwrapped keys and what follows.
func readBKKeys(input []byte) (UnwrappedLMKKey, UnwrappedLMKKey, []byte, error) {
	if len(input) < keyTypeLength {
		logError("BK: missing key type")

		return UnwrappedLMKKey{}, UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	keyType := string(input[:keyTypeLength])

	pinKeyPolicy, pvkVariantType, err := bkKeyPolicies(keyType)
	if err != nil {
		return UnwrappedLMKKey{}, UnwrappedLMKKey{}, nil, err
	}

	pinKey, data, err := readLMKKey("BK", "PIN key", input[keyTypeLength:], pinKeyPolicy, "")
	if err != nil {
		return UnwrappedLMKKey{}, UnwrappedLMKKey{}, nil, err
	}

	pvkPolicy := LMKKeyPolicy{
		VariantKeyType: pvkVariantType,
		AllowedUsages:  []string{"V0", "V1"},
		AllowedAlgs:    "DT",
		AllowedModes:   "BCG",
		ParityErr:      errorcodes.Err11,
		AllowPlain16H:  true,
	}

	pvkKey, data, err := readLMKKey("BK", "PVK", data, pvkPolicy, "")
	if err != nil {
		return UnwrappedLMKKey{}, UnwrappedLMKKey{}, nil, err
	}

	return pinKey, pvkKey, data, nil
}

func bkKeyPolicies(keyType string) (LMKKeyPolicy, string, error) {
	switch keyType {
	case zpkKeyType:
		return LMKKeyPolicy{
			VariantKeyType: zpkKeyType,
			AllowedUsages:  []string{"P0", "72"},
			AllowedAlgs:    "DT",
			AllowedModes:   "BD",
			ParityErr:      errorcodes.Err10,
			AllowPlain16H:  true,
		}, pvkKeyType, nil
	case tpkKeyType:
		return LMKKeyPolicy{
			VariantKeyType: tpkKeyType,
			AllowedUsages:  []string{"P0", "71"},
			AllowedAlgs:    "DT",
			AllowedModes:   "BD",
			ParityErr:      errorcodes.Err10,
			AllowPlain16H:  true,
		}, pvkKeyType, nil
	case kbKeyTypeKeyBlock:
		return LMKKeyPolicy{
			AllowedUsages: []string{"P0", "71", "72"},
			AllowedAlgs:   "DT",
			AllowedModes:  "BD",
			ParityErr:     errorcodes.Err10,
		}, "", nil
	default:
		logError("BK: invalid key type " + keyType)

		return LMKKeyPolicy{}, "", errorcodes.Err15
	}
}
