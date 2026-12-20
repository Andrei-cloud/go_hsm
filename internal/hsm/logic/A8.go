package logic

import (
	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

// ExecuteA8 exports a key held under the LMK (Variant LMK or Thales 'S' Key Block), encrypted
// under a ZMK.
//
// Request: KeyType(3H or "FFF") + ZMK_LMK + TargetKey_LMK + KeySchemeZMK('Z'|'X'|'Y'|'R')
// [+ '%'<LMKID>].
// Response: "A9" + "00" + KeyUnderZMK (with scheme tag, none for 'Z') + KCV(6H).
func ExecuteA8(input []byte) ([]byte, error) {
	logInfo("A8: exporting a key under ZMK")

	if len(input) < keyTypeLength {
		logError("A8: input too short")

		return nil, errorcodes.Err15
	}

	keyType := string(input[:keyTypeLength])

	zmkKey, data, err := readZMK("A8", "BE", input[keyTypeLength:])
	if err != nil {
		return nil, err
	}

	if keyType == kbKeyTypeKeyBlock && !zmkKey.IsKeyBlock {
		logError("A8: key type FFF requires a key-block ZMK")

		return nil, errorcodes.ErrA1
	}

	targetKey, data, err := readA8TargetKey(keyType, data)
	if err != nil {
		return nil, err
	}

	if len(data) < 1 {
		logError("A8: missing key scheme under ZMK")

		return nil, errorcodes.Err15
	}

	zoneScheme := data[0]

	lmkID, tail, err := parseOptionalLMKID("A8", data[1:])
	if err != nil {
		return nil, err
	}

	if len(tail) > 0 {
		logError("A8: unexpected trailing data")

		return nil, errorcodes.Err15
	}

	if _, _, err := validateLMKContext("A8", lmkID, zmkKey, targetKey); err != nil {
		return nil, err
	}

	if targetKey.IsKeyBlock {
		if err := enforceA8Exportability(targetKey.Header.Exportability, zoneScheme); err != nil {
			return nil, err
		}
	}

	if zoneScheme == keyBlockScheme {
		return exportKeyBlock(zmkKey.ClearKey, targetKey, keyType)
	}

	return exportZoneKey(zmkKey.ClearKey, targetKey.ClearKey, []byte{zoneScheme})
}

func readA8TargetKey(keyType string, data []byte) (UnwrappedLMKKey, []byte, error) {
	variantKeyType := keyType
	if variantKeyType == kbKeyTypeKeyBlock {
		variantKeyType = ""
	}

	policy := LMKKeyPolicy{
		VariantKeyType: variantKeyType,
		AllowedAlgs:    "DT",
		ParityErr:      errorcodes.Err11,
		AllowPlain16H:  variantKeyType != "",
	}

	return readLMKKey("A8", "target key", data, policy, "")
}

func enforceA8Exportability(exportability, zoneScheme byte) error {
	switch exportability {
	case 'N':
		logError("A8: key block exportability 'N' forbids export")

		return errorcodes.Err29
	case 'E':
		if zoneScheme != keyBlockScheme {
			logError("A8: key block exportability 'E' permits trusted key block ('R') export only")

			return errorcodes.Err29
		}

		return nil
	case 'S':
		return nil
	default:
		logError("A8: invalid key block exportability")

		return errorcodes.ErrAA
	}
}

// exportZoneKey answers A8 with the key encrypted under the ZMK in ECB mode,
// in the scheme data asks for.
func exportZoneKey(clearZMK, clearKey, data []byte) ([]byte, error) {
	zoneScheme, err := readZoneScheme("A8", data, len(clearKey))
	if err != nil {
		return nil, err
	}

	zoneKey, err := underZMK(clearZMK, clearKey, true)
	if err != nil {
		return nil, err
	}

	kcv, err := cryptoutils.KeyCV(cryptoutils.Raw2B(clearKey), kcvDigits)
	if err != nil {
		logError("A8: check value calculation failed")

		return nil, errorcodes.Err68
	}

	resp := []byte("A900")
	if zoneScheme != 'Z' {
		resp = append(resp, zoneScheme)
	}

	resp = append(resp, cryptoutils.Raw2B(zoneKey)...)

	return append(resp, kcv...), nil
}

// exportKeyBlock answers A8 with the key in a TR-31 block under the ZMK:
// "A9" + "00" + 'R' + the block + the key's check value (6H).
func exportKeyBlock(clearZMK []byte, targetKey UnwrappedLMKKey, keyType string) ([]byte, error) {
	var (
		block string
		err   error
	)

	if targetKey.IsKeyBlock {
		block, err = sealKeyBlockWithHeader("A8", clearZMK, targetKey.ClearKey, *targetKey.Header)
	} else {
		block, err = sealKeyBlock("A8", clearZMK, targetKey.ClearKey, keyType)
	}

	if err != nil {
		return nil, err
	}

	kcv, err := cryptoutils.KeyCV(cryptoutils.Raw2B(targetKey.ClearKey), kcvDigits)
	if err != nil {
		logError("A8: check value calculation failed")

		return nil, errorcodes.Err68
	}

	resp := append([]byte("A900"), keyBlockScheme)
	resp = append(resp, block...)

	return append(resp, kcv...), nil
}
