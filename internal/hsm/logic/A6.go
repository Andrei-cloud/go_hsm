package logic

import (
	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

// ExecuteA6 imports a key received under a ZMK and returns it under either a Variant LMK or a
// Thales Key-Block LMK ('S').
//
// Request: KeyType(3H or "FFF") + ZMK_LMK + Key_ZMK(16H | 'X'+32H | 'Y'+48H | 'R'+TR-31) +
// KeySchemeLMK('Z'|'U'|'T'|'S') [+ '%'<LMKID>] [+ '#'<KeyBlockAttrs>].
// Response: "A7" + "00" (or "01" parity warning) + KeyUnderLMK + KCV(6H).
func ExecuteA6(input []byte) ([]byte, error) {
	logInfo("A6: importing a key under ZMK")

	if len(input) < keyTypeLength {
		logError("A6: input too short")

		return nil, errorcodes.Err15
	}

	keyType := string(input[:keyTypeLength])

	zmkKey, data, err := readZMK("A6", "BD", input[keyTypeLength:])
	if err != nil {
		return nil, err
	}

	if keyType == kbKeyTypeKeyBlock && !zmkKey.IsKeyBlock {
		logError("A6: key type FFF requires a key-block ZMK")

		return nil, errorcodes.ErrA1
	}

	clearKey, tr31Hdr, data, err := readZoneKey(zmkKey.ClearKey, data, keyType)
	if err != nil {
		return nil, err
	}

	if len(data) < 1 {
		logError("A6: missing key scheme under LMK")

		return nil, errorcodes.Err15
	}

	lmkScheme := data[0]

	lmkID, kbAttrs, err := parseLMKIDAndKeyBlockAttrs("A6", data[1:], false)
	if err != nil {
		return nil, err
	}

	isKB, effLMKID, err := validateA6Context(keyType, lmkScheme, zmkKey, lmkID, kbAttrs)
	if err != nil {
		return nil, err
	}

	encodedKey, err := protectA6Key(keyType, lmkScheme, clearKey, tr31Hdr, kbAttrs, isKB, effLMKID)
	if err != nil {
		return nil, err
	}

	return formatA6Response(clearKey, encodedKey)
}

func validateA6Context(
	keyType string,
	lmkScheme byte,
	zmkKey UnwrappedLMKKey,
	lmkID string,
	kbAttrs *KeyBlockAttributes,
) (bool, string, error) {
	isKB, effLMKID, err := validateLMKContext("A6", lmkID, zmkKey)
	if err != nil {
		return false, "", err
	}

	if lmkScheme == thalesKeyBlockScheme {
		if !isKB {
			logError("A6: key-block output scheme 'S' requires a key-block ZMK")

			return false, "", errorcodes.ErrA1
		}

		return true, effLMKID, nil
	}

	if isKB || keyType == kbKeyTypeKeyBlock {
		logError("A6: key-block ZMK/key type requires key-block scheme 'S'")

		return false, "", errorcodes.ErrA1
	}

	if kbAttrs != nil {
		logError("A6: '#' attributes not allowed for variant LMK import")

		return false, "", errorcodes.Err15
	}

	return false, effLMKID, nil
}

func protectA6Key(
	keyType string,
	lmkScheme byte,
	clearKey []byte,
	tr31Hdr *KeyBlockHeader,
	kbAttrs *KeyBlockAttributes,
	isKB bool,
	effLMKID string,
) ([]byte, error) {
	if isKB {
		hdr, rawOpts, err := resolveImportedKeyBlockHeader("A6", clearKey, tr31Hdr, kbAttrs, effLMKID)
		if err != nil {
			return nil, err
		}

		template, err := buildKeyBlockTemplate(hdr, rawOpts)
		if err != nil {
			return nil, err
		}

		return LMKProviderInstance.WrapLMKKeyBlock(template, clearKey, effLMKID)
	}

	if _, err := readLMKScheme("A6", []byte{lmkScheme}, len(clearKey)); err != nil {
		return nil, err
	}

	lmkKey, err := LMKProviderInstance.EncryptUnderLMK(clearKey, keyType, lmkScheme)
	if err != nil {
		logError("A6: encryption under LMK failed")

		return nil, errorcodes.Err04
	}

	if lmkScheme == 'Z' {
		return cryptoutils.Raw2B(lmkKey[:singleKeyLength]), nil
	}

	return appendEncryptedKeyToResponse(nil, lmkScheme, lmkKey), nil
}

func formatA6Response(clearKey, encodedKey []byte) ([]byte, error) {
	kcv, err := cryptoutils.KeyCV(cryptoutils.Raw2B(clearKey), kcvDigits)
	if err != nil {
		logError("A6: check value calculation failed")

		return nil, errorcodes.Err68
	}

	resp := []byte("A700")
	if !cryptoutils.CheckKeyParity(clearKey) {
		logInfo("A6: imported key parity error")

		resp = []byte("A701")
	}

	resp = append(resp, encodedKey...)

	return append(resp, kcv...), nil
}

// readZoneKey reads the key under the ZMK, a TR-31 block ('R') or a key in
// ECB mode, and returns it in the clear, its optional TR-31 header, and what follows.
func readZoneKey(clearZMK, data []byte, keyType string) ([]byte, *KeyBlockHeader, []byte, error) {
	if len(data) > 0 && data[0] == keyBlockScheme {
		block, rest, err := readKeyBlock("A6", data)
		if err != nil {
			return nil, nil, nil, err
		}

		clearKey, hdr, err := openKeyBlockForType("A6", clearZMK, block, keyType)
		if err != nil {
			return nil, nil, nil, err
		}

		if isAllZero(clearKey) {
			logError("A6: key in key block is all zeros")

			return nil, nil, nil, errorcodes.Err11
		}

		return clearKey, &hdr, rest, nil
	}

	encryptedKey, rest, err := readKeyUnderZMK("A6", data)
	if err != nil {
		return nil, nil, nil, err
	}

	if isAllZero(encryptedKey) {
		logError("A6: key under ZMK is all zeros")

		return nil, nil, nil, errorcodes.Err11
	}

	clearKey, err := underZMK(clearZMK, encryptedKey, false)
	if err != nil {
		return nil, nil, nil, err
	}

	return clearKey, nil, rest, nil
}
