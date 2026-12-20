package logic

import (
	"crypto/des"
	"encoding/hex"
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const (
	zmkKeyType      = "000" // ZMK, LMK pair 04-05
	keyTypeLength   = 3
	kcvDigits       = 6
	kcvLongDigits   = 16
	singleKeyLength = 8
	doubleKeyLength = 16
	tripleKeyLength = 24
)

// readZMK reads a ZMK under LMK (Variant LMK 16H/'U'+32H/'T'+48H or Thales 'S' key block),
// decrypts/unwraps it, validates usage/algorithm/mode/parity, and returns it with what follows.
func readZMK(cmd, allowedModes string, data []byte) (UnwrappedLMKKey, []byte, error) {
	policy := LMKKeyPolicy{
		VariantKeyType: zmkKeyType,
		AllowedUsages:  []string{"K0", "52"},
		AllowedAlgs:    "DT",
		AllowedModes:   allowedModes,
		ParityErr:      errorcodes.Err10,
		AllowPlain16H:  true,
	}

	return readLMKKey(cmd, "ZMK", data, policy, "")
}

// algorithmForDESKeyLength returns 'D' for 8-byte DES or 'T' for 16/24-byte TDES keys.
func algorithmForDESKeyLength(byteLen int) (byte, error) {
	switch byteLen {
	case singleKeyLength:
		return 'D', nil
	case doubleKeyLength, tripleKeyLength:
		return 'T', nil
	default:
		return 0, errorcodes.ErrA5
	}
}

const (
	exportRankNone         = 0
	exportRankTrustedBlock = 1
	exportRankSensitive    = 2
)

func exportabilityRank(exp byte) int {
	switch exp {
	case 'N':
		return exportRankNone
	case 'E':
		return exportRankTrustedBlock
	case 'S':
		return exportRankSensitive
	default:
		return -1
	}
}

// resolveImportedKeyBlockHeader builds the LMK Key-Block header for a key imported via A6 or FA.
// When importing a TR-31 block, optional '#' attributes may match or restrict exportability but
// cannot conflict with usage/mode or widen exportability.
func resolveImportedKeyBlockHeader(
	cmd string,
	clearKey []byte,
	tr31Hdr *KeyBlockHeader,
	kbAttrs *KeyBlockAttributes,
	lmkID string,
) (KeyBlockHeader, []byte, error) {
	alg, err := algorithmForDESKeyLength(len(clearKey))
	if err != nil {
		logError(cmd + ": incompatible imported key length for DES/TDES key block")

		return KeyBlockHeader{}, nil, err
	}

	if tr31Hdr != nil {
		return mergeTR31HeaderWithAttrs(cmd, alg, tr31Hdr, kbAttrs, lmkID)
	}

	if kbAttrs == nil {
		logError(cmd + ": missing '#' key block header attributes")

		return KeyBlockHeader{}, nil, errorcodes.Err15
	}

	return KeyBlockHeader{
		Version:        thalesKeyBlockVersion1,
		KeyUsage:       kbAttrs.KeyUsage,
		Algorithm:      alg,
		ModeOfUse:      kbAttrs.ModeOfUse,
		KeyVersionNum:  kbAttrs.KeyVersionNum,
		Exportability:  kbAttrs.Exportability,
		OptionalBlocks: kbAttrs.OptionalBlocks,
		LMKID:          lmkID,
	}, kbAttrs.RawOptBlocks, nil
}

func mergeTR31HeaderWithAttrs(
	cmd string,
	alg byte,
	tr31Hdr *KeyBlockHeader,
	kbAttrs *KeyBlockAttributes,
	lmkID string,
) (KeyBlockHeader, []byte, error) {
	if tr31Hdr.Algorithm != alg {
		logError(cmd + ": TR-31 algorithm does not match key length")

		return KeyBlockHeader{}, nil, errorcodes.ErrA5
	}

	if kbAttrs == nil {
		return KeyBlockHeader{
			Version:       thalesKeyBlockVersion1,
			KeyUsage:      tr31Hdr.KeyUsage,
			Algorithm:     alg,
			ModeOfUse:     tr31Hdr.ModeOfUse,
			KeyVersionNum: tr31Hdr.KeyVersionNum,
			Exportability: tr31Hdr.Exportability,
			LMKID:         lmkID,
		}, nil, nil
	}

	if kbAttrs.KeyUsage != tr31Hdr.KeyUsage {
		logError(cmd + ": '#' key usage conflicts with TR-31 block")

		return KeyBlockHeader{}, nil, errorcodes.ErrA6
	}

	if kbAttrs.ModeOfUse != tr31Hdr.ModeOfUse {
		logError(cmd + ": '#' mode of use conflicts with TR-31 block")

		return KeyBlockHeader{}, nil, errorcodes.ErrA8
	}

	if exportabilityRank(kbAttrs.Exportability) > exportabilityRank(tr31Hdr.Exportability) {
		logError(cmd + ": '#' exportability widens TR-31 block restriction")

		return KeyBlockHeader{}, nil, errorcodes.ErrAA
	}

	return KeyBlockHeader{
		Version:        thalesKeyBlockVersion1,
		KeyUsage:       kbAttrs.KeyUsage,
		Algorithm:      alg,
		ModeOfUse:      kbAttrs.ModeOfUse,
		KeyVersionNum:  kbAttrs.KeyVersionNum,
		Exportability:  kbAttrs.Exportability,
		OptionalBlocks: kbAttrs.OptionalBlocks,
		LMKID:          lmkID,
	}, kbAttrs.RawOptBlocks, nil
}

// zoneSchemeLength is the key length in bytes that a key-under-ZMK scheme tag
// carries: 'Z' (or no tag) single, 'X' double and 'Y' triple length, each
// encrypted under the ZMK in ECB mode (ANSI X9.17). The Thales variant forms
// 'U' and 'T' under a ZMK are not supported.
func zoneSchemeLength(scheme byte) (int, error) {
	switch scheme {
	case 'Z':
		return singleKeyLength, nil
	case 'X':
		return doubleKeyLength, nil
	case 'Y':
		return tripleKeyLength, nil
	}

	return 0, errorcodes.Err26
}

// readKeyUnderZMK reads a key under the ZMK: 16 hex digits, or 'X' and 32, or
// 'Y' and 48. It returns the key bytes and what follows.
func readKeyUnderZMK(cmd string, data []byte) ([]byte, []byte, error) {
	if len(data) == 0 {
		logError(cmd + ": missing key under ZMK")
		return nil, nil, errorcodes.Err15
	}

	scheme, start := byte('Z'), 0
	if data[0] < '0' || data[0] > 'F' || (data[0] > '9' && data[0] < 'A') {
		scheme, start = data[0], 1
	}

	length, err := zoneSchemeLength(scheme)
	if err != nil {
		logError(cmd + ": unsupported key scheme under ZMK")
		return nil, nil, err
	}

	end := start + 2*length
	if len(data) < end {
		logError(cmd + ": key under ZMK too short")
		return nil, nil, errorcodes.Err15
	}

	key, err := hex.DecodeString(string(data[start:end]))
	if err != nil {
		logError(cmd + ": key under ZMK is not hex")
		return nil, nil, errorcodes.Err15
	}

	return key, data[end:], nil
}

// underZMK encrypts or decrypts key under the clear ZMK in ECB mode.
func underZMK(zmk, key []byte, encrypt bool) ([]byte, error) {
	block, err := des.NewTripleDESCipher(cryptoutils.PrepareTripleDESKey(zmk))
	if err != nil {
		return nil, fmt.Errorf("zmk cipher: %w", err)
	}

	out := make([]byte, len(key))
	for i := 0; i < len(key); i += singleKeyLength {
		if encrypt {
			block.Encrypt(out[i:i+singleKeyLength], key[i:i+singleKeyLength])
		} else {
			block.Decrypt(out[i:i+singleKeyLength], key[i:i+singleKeyLength])
		}
	}

	return out, nil
}

// isAllZero is whether every byte of key is zero.
func isAllZero(key []byte) bool {
	for _, b := range key {
		if b != 0 {
			return false
		}
	}

	return true
}

// readLMKScheme reads the one-character key scheme under LMK ('Z', 'U' or 'T')
// that must carry a key of keyLength bytes.
func readLMKScheme(cmd string, data []byte, keyLength int) (byte, error) {
	if len(data) < 1 {
		logError(cmd + ": missing key scheme under LMK")
		return 0, errorcodes.Err15
	}

	scheme := data[0]
	if scheme != 'Z' && scheme != 'U' && scheme != 'T' {
		logError(cmd + ": invalid key scheme under LMK")
		return 0, errorcodes.Err26
	}

	if getKeyLength(scheme) != keyLength {
		logError(cmd + ": key length does not match the key scheme under LMK")
		return 0, errorcodes.Err27
	}

	return scheme, nil
}

// readZoneScheme reads the one-character key scheme under ZMK ('Z', 'X' or
// 'Y') that must carry a key of keyLength bytes.
func readZoneScheme(cmd string, data []byte, keyLength int) (byte, error) {
	if len(data) < 1 {
		logError(cmd + ": missing key scheme under ZMK")
		return 0, errorcodes.Err15
	}

	scheme := data[0]

	length, err := zoneSchemeLength(scheme)
	if err != nil {
		logError(cmd + ": unsupported key scheme under ZMK")
		return 0, err
	}

	if length != keyLength {
		logError(cmd + ": key length does not match the key scheme under ZMK")
		return 0, errorcodes.Err27
	}

	return scheme, nil
}
