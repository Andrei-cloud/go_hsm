package logic

import (
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const hcMinInputLen = 16

type hcOptions struct {
	tmkScheme byte
	lmkScheme byte
	lmkID     string
	kbAttrs   *KeyBlockAttributes
}

// ExecuteHC generates a TMK, TPK or PVK encrypted under the supplied TMK and under the LMK
// (supporting both Variant LMK and Thales Key Block LMK 'S').
func ExecuteHC(input []byte) ([]byte, error) {
	logInfo("HC: starting key generation")

	if len(input) < hcMinInputLen {
		logError("HC: input too short for key")

		return nil, errorcodes.Err15
	}

	tmkPolicy := LMKKeyPolicy{
		VariantKeyType: tmkKeyType,
		AllowedUsages:  []string{"K0", "51"},
		AllowedAlgs:    "DT",
		AllowedModes:   "BE",
		ParityErr:      errorcodes.Err10,
		AllowPlain16H:  true,
		AllowXScheme:   true,
	}

	tmkKey, rest, err := readLMKKey("HC", "TMK", input, tmkPolicy, "")
	if err != nil {
		return nil, err
	}

	opts, err := parseHCOptions(rest, tmkKey)
	if err != nil {
		return nil, err
	}

	isKB, effLMKID, err := validateHCContext(tmkKey, opts)
	if err != nil {
		return nil, err
	}

	genKeyLen := len(tmkKey.ClearKey)
	if !tmkKey.IsKeyBlock {
		genKeyLen = getKeyLength(tmkKey.Scheme)
	}

	newKey, err := LMKProviderInstance.RandomKey(genKeyLen)
	if err != nil {
		logError("HC: random key generation failed")

		return nil, errorcodes.Err20
	}

	tmkOut, err := encryptHCKeyUnderTMK(tmkKey.ClearKey, newKey, opts, isKB)
	if err != nil {
		return nil, err
	}

	lmkOut, err := protectHCKeyUnderLMK(newKey, opts, isKB, effLMKID)
	if err != nil {
		return nil, err
	}

	resp := make([]byte, 0, 4+len(tmkOut)+len(lmkOut))
	resp = append(resp, "HD00"...)
	resp = append(resp, tmkOut...)
	resp = append(resp, lmkOut...)

	logDebug(fmt.Sprintf("HC: response length: %d", len(resp)))

	return resp, nil
}

func parseHCOptions(rest []byte, tmkKey UnwrappedLMKKey) (hcOptions, error) {
	opts := hcOptions{
		tmkScheme: tmkKey.Scheme,
		lmkScheme: tmkKey.Scheme,
	}

	if tmkKey.IsKeyBlock {
		opts.tmkScheme = defaultZMKSchemeForLength(len(tmkKey.ClearKey))
		opts.lmkScheme = thalesKeyBlockScheme
	}

	if len(rest) > 0 && rest[0] == ';' {
		rest = parseHCSchemeFields(rest[1:], &opts)
	}

	lmkID, attrs, err := parseLMKIDAndKeyBlockAttrs("HC", rest, false)
	if err != nil {
		return hcOptions{}, err
	}

	opts.lmkID = lmkID
	opts.kbAttrs = attrs

	return opts, nil
}

func parseHCSchemeFields(rest []byte, opts *hcOptions) []byte {
	var fields []byte

	for len(rest) > 0 && len(fields) < 3 && rest[0] != kbLMKIDFlag && rest[0] != kbAttrDelimiter {
		fields = append(fields, rest[0])
		rest = rest[1:]
	}

	if len(fields) >= 1 && fields[0] != '0' {
		opts.tmkScheme = fields[0]
	}

	if len(fields) >= 2 && fields[1] != '0' {
		opts.lmkScheme = fields[1]
	}

	return rest
}

func validateHCContext(tmkKey UnwrappedLMKKey, opts hcOptions) (bool, string, error) {
	isKB, effLMKID, err := validateLMKContext("HC", opts.lmkID, tmkKey)
	if err != nil {
		return false, "", err
	}

	if !isKB && opts.lmkScheme == thalesKeyBlockScheme {
		return false, "", errorcodes.ErrA1
	}

	if isKB && opts.lmkScheme != thalesKeyBlockScheme {
		return false, "", errorcodes.ErrA1
	}

	return isKB, effLMKID, nil
}

func hcKeyBlockHeader(keyLen int, opts hcOptions, effLMKID string) KeyBlockHeader {
	alg := byte('T')
	if keyLen == singleKeyLength {
		alg = 'D'
	}

	if opts.kbAttrs != nil {
		return KeyBlockHeader{
			Version:        thalesKeyBlockVersion1,
			KeyUsage:       opts.kbAttrs.KeyUsage,
			Algorithm:      alg,
			ModeOfUse:      opts.kbAttrs.ModeOfUse,
			KeyVersionNum:  opts.kbAttrs.KeyVersionNum,
			Exportability:  opts.kbAttrs.Exportability,
			OptionalBlocks: opts.kbAttrs.OptionalBlocks,
			LMKID:          effLMKID,
		}
	}

	return KeyBlockHeader{
		Version:       thalesKeyBlockVersion1,
		KeyUsage:      "71",
		Algorithm:     alg,
		ModeOfUse:     'B',
		KeyVersionNum: "00",
		Exportability: 'N',
		LMKID:         effLMKID,
	}
}

func encryptHCKeyUnderTMK(clearTMK, newKey []byte, opts hcOptions, isKB bool) ([]byte, error) {
	if opts.tmkScheme == keyBlockScheme {
		hdr := hcKeyBlockHeader(len(newKey), opts, "")

		block, err := sealKeyBlockWithHeader("HC", clearTMK, newKey, hdr)
		if err != nil {
			return nil, err
		}

		return append([]byte{keyBlockScheme}, block...), nil
	}

	if isKB {
		if err := validateA0ZMKSchemeLength(opts.tmkScheme, len(newKey)); err != nil {
			return nil, err
		}
	}

	enc, err := underZMK(clearTMK, newKey, true)
	if err != nil {
		logError("HC: failed to encrypt generated key under TMK")

		return nil, errorcodes.Err20
	}

	if opts.tmkScheme == 'Z' {
		return cryptoutils.Raw2B(enc), nil
	}

	return appendEncryptedKeyToResponse(nil, opts.tmkScheme, enc), nil
}

func protectHCKeyUnderLMK(newKey []byte, opts hcOptions, isKB bool, effLMKID string) ([]byte, error) {
	if isKB {
		hdr := hcKeyBlockHeader(len(newKey), opts, effLMKID)

		var rawOpts []byte
		if opts.kbAttrs != nil {
			rawOpts = opts.kbAttrs.RawOptBlocks
		}

		template, err := buildKeyBlockTemplate(hdr, rawOpts)
		if err != nil {
			return nil, err
		}

		return LMKProviderInstance.WrapLMKKeyBlock(template, newKey, effLMKID)
	}

	enc, err := LMKProviderInstance.EncryptUnderLMK(newKey, tmkKeyType, opts.lmkScheme)
	if err != nil {
		logError("HC: key encryption under LMK failed")

		return nil, errorcodes.Err20
	}

	return appendEncryptedKeyToResponse(nil, opts.lmkScheme, enc), nil
}
