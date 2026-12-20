package logic

import (
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const (
	thalesKeyBlockScheme    byte = 'S'
	thalesKeyBlockVersion1  byte = '1'
	thalesKeyBlockHeaderLen      = 16
	thalesKeyBlockMinBody        = 64 // 16 header + 32 hex ciphertext + 16 hex MAC
	aes128KeyLen                 = 16
	aes192KeyLen                 = 24
	aes256KeyLen                 = 32
	kbAttrOptHeaderLen           = 4 // 2-byte Tag + 2-byte uppercase hex total length
	kbAttrMinAfterHash           = 8 // KeyUsage(2) + Mode(1) + KVN(2) + Exportability(1) + NumOpt(2)
	kbAttrAlgFieldLen            = 2 // e.g. D1, T2, T3, A1, A2, A3
	kbLMKIDFlag             byte = '%'
	kbAttrDelimiter         byte = '#'
	kbKeyTypeKeyBlock            = "FFF"
	kbKeyTypeCodeBU              = "FF"
	decimalBaseTen               = 10
	maxOptionalBlocks            = 99
)

// KeyBlockHeader is the parsed 16-byte Thales 'S' key block header inside WASM plugins.
type KeyBlockHeader struct {
	Version        byte
	Length         int
	KeyUsage       string
	Algorithm      byte
	ModeOfUse      byte
	KeyVersionNum  string
	Exportability  byte
	OptionalBlocks int
	LMKID          string
}

// LMKKeyPolicy defines the allowed key-block and variant attributes for one key slot in a command.
type LMKKeyPolicy struct {
	VariantKeyType string   // Variant LMK 3-digit key type (empty when key type is FFF / key-block only)
	AllowedUsages  []string // Allowed Thales/TR-31 2-char key usages
	AllowedAlgs    string   // Allowed algorithm bytes, e.g. "DT" or "DTA"
	AllowedModes   string   // Allowed mode-of-use bytes, e.g. "BD" or "CV"
	ParityErr      error    // Err10 (source) or Err11 (destination); nil skips parity check
	AllowPlain16H  bool     // Allow untagged 16H single-length DES key under variant LMK
	AllowXScheme   bool     // Allow 'X' + 32H under variant LMK
	BadSchemeErr   error    // Error for unknown variant scheme tag (defaults to Err26)
}

// UnwrappedLMKKey holds a clear key and metadata extracted from either a Variant or Key-Block LMK key.
type UnwrappedLMKKey struct {
	ClearKey   []byte
	Scheme     byte // 'Z', 'U', 'T', 'X', or 'S'
	IsKeyBlock bool
	Header     *KeyBlockHeader
}

// KeyBlockAttributes holds the parsed '#' key-block header attributes from payShield commands (A0, A6, FA, HC).
type KeyBlockAttributes struct {
	KeyUsage       string
	Algorithm      byte // 'D', 'T', or 'A' (populated when expectAlgorithm is true)
	KeyByteLength  int  // 8, 16, 24, or 32 (populated when expectAlgorithm is true)
	ModeOfUse      byte
	KeyVersionNum  string
	Exportability  byte
	OptionalBlocks int
	RawOptBlocks   []byte
}

// parseKeyBlockHeaderASCII parses a 16-byte raw ASCII Thales key block header.
func parseKeyBlockHeaderASCII(raw []byte) (KeyBlockHeader, error) {
	if len(raw) != thalesKeyBlockHeaderLen {
		return KeyBlockHeader{}, errorcodes.Err83
	}

	blockLen, err := strconv.Atoi(string(raw[1:5]))
	if err != nil || !isAllDigits(string(raw[1:5])) {
		return KeyBlockHeader{}, errorcodes.Err83
	}

	optCount, err := strconv.Atoi(string(raw[12:14]))
	if err != nil || !isAllDigits(string(raw[12:14])) {
		return KeyBlockHeader{}, errorcodes.Err83
	}

	lmkID := string(raw[14:16])
	if !isAllDigits(lmkID) {
		return KeyBlockHeader{}, errorcodes.Err83
	}

	return KeyBlockHeader{
		Version:        raw[0],
		Length:         blockLen,
		KeyUsage:       string(raw[5:7]),
		Algorithm:      raw[7],
		ModeOfUse:      raw[8],
		KeyVersionNum:  string(raw[9:11]),
		Exportability:  raw[11],
		OptionalBlocks: optCount,
		LMKID:          lmkID,
	}, nil
}

// buildKeyBlockTemplate serializes a 16-byte ASCII header template + optional blocks for WrapLMKKeyBlock.
func buildKeyBlockTemplate(hdr KeyBlockHeader, rawOptBlocks []byte) ([]byte, error) {
	if len(hdr.KeyUsage) != 2 || len(hdr.KeyVersionNum) != 2 {
		return nil, errorcodes.Err83
	}

	if hdr.OptionalBlocks < 0 || hdr.OptionalBlocks > maxOptionalBlocks {
		return nil, errorcodes.ErrAB
	}

	version := hdr.Version
	if version == 0 {
		version = thalesKeyBlockVersion1
	}

	lmkID := hdr.LMKID
	if lmkID == "" {
		lmkID = "01"
	}

	if len(lmkID) != lmkIDLen || !isAllDigits(lmkID) {
		return nil, errorcodes.Err13
	}

	buf := make([]byte, thalesKeyBlockHeaderLen+len(rawOptBlocks))
	buf[0] = version
	copy(buf[1:5], "0000")
	copy(buf[5:7], hdr.KeyUsage)
	buf[7] = hdr.Algorithm
	buf[8] = hdr.ModeOfUse
	copy(buf[9:11], hdr.KeyVersionNum)
	buf[11] = hdr.Exportability
	buf[12] = '0' + byte(hdr.OptionalBlocks/decimalBaseTen)
	buf[13] = '0' + byte(hdr.OptionalBlocks%decimalBaseTen)
	copy(buf[14:16], lmkID)
	copy(buf[thalesKeyBlockHeaderLen:], rawOptBlocks)

	return buf, nil
}

// frameThalesKeyBlock frames a leading Thales 'S' key block from data using bytes 1-4 of its header.
func frameThalesKeyBlock(cmd string, data []byte) ([]byte, []byte, error) {
	if len(data) < 1+thalesKeyBlockHeaderLen || data[0] != thalesKeyBlockScheme {
		logError(cmd + ": key block too short or missing 'S' scheme")

		return nil, nil, errorcodes.Err83
	}

	lenField := string(data[2:6])
	if !isAllDigits(lenField) {
		logError(cmd + ": invalid key block length field")

		return nil, nil, errorcodes.Err83
	}

	blockLen, err := strconv.Atoi(lenField)
	if err != nil || blockLen < thalesKeyBlockMinBody || len(data) < 1+blockLen {
		logError(cmd + ": key block length out of bounds")

		return nil, nil, errorcodes.Err83
	}

	return data[:1+blockLen], data[1+blockLen:], nil
}

// readLMKKey reads either a Thales 'S' Key-Block LMK key or a Variant LMK key, unwraps/decrypts it,
// enforces strict payShield v3.4 header and parity rules, and returns the clear key + remaining bytes.
func readLMKKey(
	cmd, label string,
	data []byte,
	policy LMKKeyPolicy,
	lmkID string,
) (UnwrappedLMKKey, []byte, error) {
	if len(data) == 0 {
		logError(cmd + ": missing " + label)

		return UnwrappedLMKKey{}, nil, errorcodes.Err15
	}

	if data[0] == thalesKeyBlockScheme {
		return readKeyBlockLMKKey(cmd, label, data, policy, lmkID)
	}

	return readVariantLMKKey(cmd, label, data, policy)
}

func readKeyBlockLMKKey(
	cmd, label string,
	data []byte,
	policy LMKKeyPolicy,
	lmkID string,
) (UnwrappedLMKKey, []byte, error) {
	block, rest, err := frameThalesKeyBlock(cmd, data)
	if err != nil {
		return UnwrappedLMKKey{}, nil, err
	}

	rawHdr, clearKey, err := LMKProviderInstance.UnwrapLMKKeyBlock(block, lmkID)
	if err != nil {
		logError(fmt.Sprintf("%s: unwrap %s key block failed: %v", cmd, label, err))

		return UnwrappedLMKKey{}, nil, err
	}

	hdr, err := parseKeyBlockHeaderASCII(rawHdr)
	if err != nil {
		return UnwrappedLMKKey{}, nil, err
	}

	if err := validateKeyBlockPolicy(cmd, label, hdr, clearKey, policy); err != nil {
		return UnwrappedLMKKey{}, nil, err
	}

	return UnwrappedLMKKey{
		ClearKey:   clearKey,
		Scheme:     thalesKeyBlockScheme,
		IsKeyBlock: true,
		Header:     &hdr,
	}, rest, nil
}

func validateKeyBlockPolicy(
	cmd, label string,
	hdr KeyBlockHeader,
	clearKey []byte,
	policy LMKKeyPolicy,
) error {
	if err := validateKeyBlockHeaderFields(cmd, label, hdr, policy); err != nil {
		return err
	}

	if !validKeyLengthForAlgorithm(hdr.Algorithm, len(clearKey)) {
		logError(fmt.Sprintf("%s: %s key length %d incompatible with algorithm %c", cmd, label, len(clearKey), hdr.Algorithm))

		return errorcodes.ErrA5
	}

	// DES/3DES keys require odd parity; AES keys do not use parity bits.
	if isDESAlgorithm(hdr.Algorithm) && policy.ParityErr != nil && !cryptoutils.CheckKeyParity(clearKey) {
		logError(cmd + ": " + label + " parity error")

		return policy.ParityErr
	}

	return nil
}

func validateKeyBlockHeaderFields(cmd, label string, hdr KeyBlockHeader, policy LMKKeyPolicy) error {
	if len(policy.AllowedUsages) > 0 && !slices.Contains(policy.AllowedUsages, hdr.KeyUsage) {
		logError(fmt.Sprintf("%s: %s key usage %q not permitted", cmd, label, hdr.KeyUsage))

		return errorcodes.ErrA6
	}

	if policy.AllowedAlgs != "" && strings.IndexByte(policy.AllowedAlgs, hdr.Algorithm) < 0 {
		logError(fmt.Sprintf("%s: %s algorithm %q not permitted", cmd, label, hdr.Algorithm))

		return errorcodes.ErrA7
	}

	if policy.AllowedModes != "" && strings.IndexByte(policy.AllowedModes, hdr.ModeOfUse) < 0 {
		logError(fmt.Sprintf("%s: %s mode of use %q not permitted", cmd, label, hdr.ModeOfUse))

		return errorcodes.ErrA8
	}

	return nil
}

func isDESAlgorithm(alg byte) bool {
	return alg == 'D' || alg == 'T'
}

func validKeyLengthForAlgorithm(alg byte, byteLen int) bool {
	switch alg {
	case 'D':
		return byteLen == singleKeyLength
	case 'T':
		return byteLen == doubleKeyLength || byteLen == tripleKeyLength
	case 'A':
		return byteLen == aes128KeyLen || byteLen == aes192KeyLen || byteLen == aes256KeyLen
	default:
		return byteLen > 0
	}
}

func readVariantLMKKey(
	cmd, label string,
	data []byte,
	policy LMKKeyPolicy,
) (UnwrappedLMKKey, []byte, error) {
	if policy.VariantKeyType == "" {
		logError(cmd + ": " + label + " requires a key block under key-block LMK")

		return UnwrappedLMKKey{}, nil, errorcodes.ErrA1
	}

	scheme, encBytes, rest, err := parseVariantKeyBytes(cmd, label, data, policy)
	if err != nil {
		return UnwrappedLMKKey{}, nil, err
	}

	clearKey, err := LMKProviderInstance.DecryptUnderLMK(encBytes, policy.VariantKeyType, scheme)
	if err != nil {
		logError(cmd + ": " + label + " decryption failed")

		return UnwrappedLMKKey{}, nil, errorcodes.Err68
	}

	if policy.ParityErr != nil && !cryptoutils.CheckKeyParity(clearKey) {
		logError(cmd + ": " + label + " parity error")

		return UnwrappedLMKKey{}, nil, policy.ParityErr
	}

	return UnwrappedLMKKey{
		ClearKey:   clearKey,
		Scheme:     scheme,
		IsKeyBlock: false,
	}, rest, nil
}

func parseVariantKeyBytes(
	cmd, label string,
	data []byte,
	policy LMKKeyPolicy,
) (byte, []byte, []byte, error) {
	scheme := byte('Z')
	start := 0

	switch data[0] {
	case 'U', 'T':
		scheme = data[0]
		start = 1
	case 'X':
		if !policy.AllowXScheme {
			return 0, nil, nil, schemeRejectionError(policy)
		}

		scheme = 'X'
		start = 1
	default:
		if !policy.AllowPlain16H {
			logError(cmd + ": invalid " + label + " key scheme")

			return 0, nil, nil, schemeRejectionError(policy)
		}
	}

	end := start + getKeyLength(scheme)*hexDigitsPerByte
	if len(data) < end {
		logError(cmd + ": insufficient data for " + label)

		return 0, nil, nil, errorcodes.Err15
	}

	encBytes, err := hex.DecodeString(string(data[start:end]))
	if err != nil {
		logError(cmd + ": invalid " + label + " hex format")

		return 0, nil, nil, errorcodes.Err15
	}

	return scheme, encBytes, data[end:], nil
}

func schemeRejectionError(policy LMKKeyPolicy) error {
	if policy.BadSchemeErr != nil {
		return policy.BadSchemeErr
	}

	return errorcodes.Err26
}

// parseOptionalLMKID parses an optional '%' + 2N LMK identifier at the start of data.
func parseOptionalLMKID(cmd string, data []byte) (string, []byte, error) {
	if len(data) == 0 || data[0] != kbLMKIDFlag {
		return "", data, nil
	}

	if len(data) < 1+lmkIDLen {
		logError(cmd + ": incomplete LMK identifier")

		return "", nil, errorcodes.Err15
	}

	lmkID := string(data[1 : 1+lmkIDLen])
	if !isAllDigits(lmkID) {
		logError(cmd + ": non-numeric LMK identifier")

		return "", nil, errorcodes.Err15
	}

	return lmkID, data[1+lmkIDLen:], nil
}

// validateLMKContext checks that all unwrapped keys in a command use a consistent LMK scheme
// (no mixing Variant + Key-Block -> ErrA1), consistent key-block LMK IDs (ErrA2), and match
// any explicit trailing '%' + LMK ID (Err13 unknown, ErrA1/ErrA3 mismatched type or slot).
// It returns (isKeyBlock, effectiveLMKID, error).
func validateLMKContext(cmd, trailingLMKID string, keys ...UnwrappedLMKKey) (bool, string, error) {
	if len(keys) == 0 {
		return validateTrailingLMKOnly(trailingLMKID)
	}

	isKB := keys[0].IsKeyBlock
	for idx := 1; idx < len(keys); idx++ {
		if keys[idx].IsKeyBlock != isKB {
			logError(cmd + ": mixed variant and key-block LMK keys")

			return false, "", errorcodes.ErrA1
		}
	}

	if !isKB {
		return validateVariantLMKContext(cmd, trailingLMKID)
	}

	return validateKeyBlockLMKContext(cmd, trailingLMKID, keys)
}

func validateKeyBlockLMKContext(cmd, trailingLMKID string, keys []UnwrappedLMKKey) (bool, string, error) {
	firstID := keys[0].Header.LMKID
	for idx := 1; idx < len(keys); idx++ {
		if keys[idx].Header.LMKID != firstID {
			logError(cmd + ": keys protected under different key-block LMK identifiers")

			return false, "", errorcodes.ErrA2
		}
	}

	if trailingLMKID != "" {
		kind, err := LMKProviderInstance.LMKTypeForID(trailingLMKID)
		if err != nil {
			return false, "", err
		}

		if kind != lmkKindKeyBlock || trailingLMKID != firstID {
			logError(cmd + ": trailing LMK identifier does not match key-block LMK")

			return false, "", errorcodes.ErrA3
		}
	}

	return true, firstID, nil
}

func validateTrailingLMKOnly(trailingLMKID string) (bool, string, error) {
	if trailingLMKID == "" {
		return false, "", nil
	}

	kind, err := LMKProviderInstance.LMKTypeForID(trailingLMKID)
	if err != nil {
		return false, "", err
	}

	return kind == lmkKindKeyBlock, trailingLMKID, nil
}

func validateVariantLMKContext(cmd, trailingLMKID string) (bool, string, error) {
	if trailingLMKID == "" {
		return false, "", nil
	}

	kind, err := LMKProviderInstance.LMKTypeForID(trailingLMKID)
	if err != nil {
		return false, "", err
	}

	if kind != lmkKindVariant {
		logError(cmd + ": variant key used with key-block LMK identifier")

		return false, "", errorcodes.ErrA1
	}

	return false, trailingLMKID, nil
}

// parseKeyBlockAttributes parses the payShield v3.4 '#' Key Block Header Attributes block.
// When expectAlgorithm is true (command A0), Algorithm (2A: D1/T2/T3/A1/A2/A3) follows KeyUsage.
// When expectAlgorithm is false (commands A6, FA, HC), ModeOfUse immediately follows KeyUsage.
func parseKeyBlockAttributes(
	cmd string,
	data []byte,
	expectAlgorithm bool,
) (KeyBlockAttributes, []byte, error) {
	if len(data) == 0 || data[0] != kbAttrDelimiter {
		logError(cmd + ": missing '#' key block attributes delimiter")

		return KeyBlockAttributes{}, nil, errorcodes.Err15
	}

	rest := data[1:]

	minLen := kbAttrMinAfterHash
	if expectAlgorithm {
		minLen += kbAttrAlgFieldLen
	}

	if len(rest) < minLen {
		logError(cmd + ": incomplete key block header attributes")

		return KeyBlockAttributes{}, nil, errorcodes.Err15
	}

	attrs, pos, err := parseAttrUsageAndAlgorithm(cmd, rest, expectAlgorithm)
	if err != nil {
		return KeyBlockAttributes{}, nil, err
	}

	if err := parseAttrModeVersionExport(cmd, rest[pos:], &attrs); err != nil {
		return KeyBlockAttributes{}, nil, err
	}

	rawOpts, tail, err := parseAttrOptionalBlocks(cmd, rest[pos+4:], &attrs)
	if err != nil {
		return KeyBlockAttributes{}, nil, err
	}

	attrs.RawOptBlocks = rawOpts

	return attrs, tail, nil
}

func parseAttrUsageAndAlgorithm(cmd string, rest []byte, expectAlgorithm bool) (KeyBlockAttributes, int, error) {
	attrs := KeyBlockAttributes{
		KeyUsage: string(rest[:2]),
	}

	if !isValidThalesKeyUsage(attrs.KeyUsage) {
		logError(cmd + ": invalid key usage " + attrs.KeyUsage)

		return KeyBlockAttributes{}, 0, errorcodes.ErrA6
	}

	pos := 2
	if expectAlgorithm {
		alg, keyLen, ok := parseA0AlgorithmSpec(string(rest[pos : pos+kbAttrAlgFieldLen]))
		if !ok {
			logError(cmd + ": invalid key block algorithm " + string(rest[pos:pos+kbAttrAlgFieldLen]))

			return KeyBlockAttributes{}, 0, errorcodes.ErrA7
		}

		attrs.Algorithm = alg
		attrs.KeyByteLength = keyLen
		pos += kbAttrAlgFieldLen
	}

	return attrs, pos, nil
}

func parseAttrModeVersionExport(cmd string, fields []byte, attrs *KeyBlockAttributes) error {
	attrs.ModeOfUse = fields[0]
	if !isValidThalesModeOfUse(attrs.ModeOfUse) {
		logError(cmd + ": invalid key block mode of use")

		return errorcodes.ErrA8
	}

	attrs.KeyVersionNum = string(fields[1:3])
	if !isValidKeyVersionNum(attrs.KeyVersionNum) {
		logError(cmd + ": invalid key version number")

		return errorcodes.ErrA9
	}

	attrs.Exportability = fields[3]
	if attrs.Exportability != 'E' && attrs.Exportability != 'N' && attrs.Exportability != 'S' {
		logError(cmd + ": invalid exportability")

		return errorcodes.ErrAA
	}

	return nil
}

func parseAttrOptionalBlocks(cmd string, fields []byte, attrs *KeyBlockAttributes) ([]byte, []byte, error) {
	optCountStr := string(fields[:2])
	if !isAllDigits(optCountStr) {
		logError(cmd + ": invalid number of optional blocks")

		return nil, nil, errorcodes.ErrAB
	}

	optCount, err := strconv.Atoi(optCountStr)
	if err != nil || optCount < 0 || optCount > maxOptionalBlocks {
		return nil, nil, errorcodes.ErrAB
	}

	attrs.OptionalBlocks = optCount

	return parseRawOptionalBlocks(cmd, fields[2:], optCount)
}

// parseA0AlgorithmSpec maps payShield v3.4 A0 2-char Algorithm+Length codes to header Algorithm and byte length.
func parseA0AlgorithmSpec(code string) (byte, int, bool) {
	switch code {
	case "D1":
		return 'D', singleKeyLength, true
	case "T2":
		return 'T', doubleKeyLength, true
	case "T3":
		return 'T', tripleKeyLength, true
	case "A1":
		return 'A', aes128KeyLen, true
	case "A2":
		return 'A', aes192KeyLen, true
	case "A3":
		return 'A', aes256KeyLen, true
	default:
		return 0, 0, false
	}
}

func isValidThalesKeyUsage(usage string) bool {
	switch usage {
	case "B0", "B1", "B2", "41", "42", "43",
		"C0", "11", "12", "13",
		"D0", "21", "22", "23", "24",
		"E0", "E1", "E2", "E3", "E4", "E5", "E6", "E7",
		"I0", "K0", "K1", "51", "52", "53", "54", "55",
		"M0", "M1", "M2", "M3", "M4", "M5", "M6",
		"P0", "71", "72", "73",
		"V0", "V1", "V2":
		return true
	default:
		return false
	}
}

func isValidThalesModeOfUse(mode byte) bool {
	switch mode {
	case 'B', 'C', 'D', 'E', 'G', 'N', 'S', 'V', 'X':
		return true
	default:
		return false
	}
}

func isValidKeyVersionNum(kvn string) bool {
	if len(kvn) != kbAttrAlgFieldLen {
		return false
	}

	if isAllDigits(kvn) {
		return true
	}

	// payShield also permits component versions "c0"-"c9".
	return kvn[0] == 'c' && kvn[1] >= '0' && kvn[1] <= '9'
}

func parseRawOptionalBlocks(cmd string, data []byte, count int) ([]byte, []byte, error) {
	if count == 0 {
		return nil, data, nil
	}

	offset := 0

	for range count {
		if offset+kbAttrOptHeaderLen > len(data) {
			logError(cmd + ": truncated optional header block")

			return nil, nil, errorcodes.ErrAC
		}

		lenHex := string(data[offset+2 : offset+kbAttrOptHeaderLen])
		blockLen, err := strconv.ParseInt(lenHex, 16, 32)

		if err != nil || blockLen < kbAttrOptHeaderLen || offset+int(blockLen) > len(data) {
			logError(cmd + ": invalid optional header block length")

			return nil, nil, errorcodes.ErrAC
		}

		offset += int(blockLen)
	}

	return append([]byte(nil), data[:offset]...), data[offset:], nil
}

// parseLMKIDAndKeyBlockAttrs parses optional '%' LMK ID and '#' Key Block Attributes in either order,
// rejecting unexpected trailing bytes.
func parseLMKIDAndKeyBlockAttrs(
	cmd string,
	rest []byte,
	expectAlgorithm bool,
) (string, *KeyBlockAttributes, error) {
	var (
		lmkID string
		attrs *KeyBlockAttributes
	)

	for len(rest) > 0 {
		switch rest[0] {
		case kbLMKIDFlag:
			if lmkID != "" {
				return "", nil, errorcodes.Err15
			}

			parsedID, tail, err := parseOptionalLMKID(cmd, rest)
			if err != nil {
				return "", nil, err
			}

			lmkID, rest = parsedID, tail
		case kbAttrDelimiter:
			if attrs != nil {
				return "", nil, errorcodes.Err15
			}

			parsed, tail, err := parseKeyBlockAttributes(cmd, rest, expectAlgorithm)
			if err != nil {
				return "", nil, err
			}

			attrs, rest = &parsed, tail
		default:
			logError(cmd + ": unexpected trailing data")

			return "", nil, errorcodes.Err15
		}
	}

	return lmkID, attrs, nil
}
