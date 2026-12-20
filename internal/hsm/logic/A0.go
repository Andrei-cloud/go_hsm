package logic

import (
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const (
	a0MinInputLen = 5 // mode(1) + keyType(3) + keySchemeLMK(1)
	a0KCVDigits   = 6
)

type a0Request struct {
	mode          byte
	keyType       string
	keySchemeLMK  byte
	zmkKey        *UnwrappedLMKKey
	zmkOutScheme  byte
	lmkID         string
	kbAttrs       *KeyBlockAttributes
	isKeyBlockOut bool
}

// ExecuteA0 processes the A0 (Generate a Key) command under either Variant LMK or Key Block LMK.
//
// Variant LMK: Mode(1) + KeyType(3H) + KeySchemeLMK(Z/U/T/X/Y) [+ [';'][Flag]ZMK[Scheme]] [+ '%'<LMKID>].
// Key Block LMK: Mode(1) + "FFF" + 'S' [+ [';'][Flag]ZMK[Scheme]] + ['%'<LMKID>] + '#'<Attrs> [+ '%'<LMKID>].
// Response: "A100" + KeyUnderLMK [+ KeyUnderZMK] + KCV(6H).
func ExecuteA0(input []byte) ([]byte, error) {
	req, err := parseA0Request(input)
	if err != nil {
		return nil, err
	}

	clearKey, kcv, err := generateA0KeyAndKCV(req)
	if err != nil {
		return nil, err
	}

	lmkEncoded, err := protectA0KeyUnderLMK(req, clearKey)
	if err != nil {
		return nil, err
	}

	resp := append([]byte("A100"), lmkEncoded...)

	if req.mode == '1' {
		zmkEncoded, err := protectA0KeyUnderZMK(req, clearKey)
		if err != nil {
			return nil, err
		}

		resp = append(resp, zmkEncoded...)
	}

	return append(resp, kcv...), nil
}

func parseA0Request(input []byte) (a0Request, error) {
	if len(input) < a0MinInputLen {
		return a0Request{}, errorcodes.Err15
	}

	req := a0Request{
		mode:          input[0],
		keyType:       string(input[1:4]),
		keySchemeLMK:  input[4],
		isKeyBlockOut: input[4] == thalesKeyBlockScheme,
	}

	if req.mode != '0' && req.mode != '1' {
		logError("A0: Invalid mode value")

		return a0Request{}, errorcodes.ErrA8
	}

	if err := validateA0KeySchemeAndType(req.keyType, req.keySchemeLMK); err != nil {
		return a0Request{}, err
	}

	rest := input[a0MinInputLen:]

	if req.mode == '1' {
		var err error

		rest, err = parseA0Mode1ZMK(rest, &req)
		if err != nil {
			return a0Request{}, err
		}
	}

	if err := parseA0OptionalTail(rest, &req); err != nil {
		return a0Request{}, err
	}

	return req, validateA0Context(&req)
}

func validateA0KeySchemeAndType(keyType string, scheme byte) error {
	switch scheme {
	case 'Z', 'U', 'T', 'X', 'Y':
		if keyType == kbKeyTypeKeyBlock {
			logError("A0: FFF key type requires key-block scheme 'S'")

			return errorcodes.ErrA1
		}

		return nil
	case thalesKeyBlockScheme:
		return nil
	default:
		logError("A0: Invalid key scheme")

		return errorcodes.Err26
	}
}

func parseA0Mode1ZMK(data []byte, req *a0Request) ([]byte, error) {
	if len(data) > 0 && data[0] == ';' {
		data = data[1:]
	}

	if len(data) == 0 {
		logError("A0: Input data too short for ZMK mode")

		return nil, errorcodes.Err15
	}

	zmkKeyType, allowedUsages, rest := parseA0ZMKFlag(data)

	policy := LMKKeyPolicy{
		VariantKeyType: zmkKeyType,
		AllowedUsages:  allowedUsages,
		AllowedAlgs:    "DT",
		AllowedModes:   "BE",
		ParityErr:      errorcodes.Err10,
		BadSchemeErr:   errorcodes.Err05,
	}

	zmkKey, rest, err := readLMKKey("A0", "ZMK/TMK", rest, policy, "")
	if err != nil {
		return nil, err
	}

	req.zmkKey = &zmkKey

	if len(rest) > 0 && rest[0] != kbLMKIDFlag && rest[0] != kbAttrDelimiter {
		req.zmkOutScheme = rest[0]
		rest = rest[1:]
	}

	return rest, nil
}

func parseA0ZMKFlag(data []byte) (string, []string, []byte) {
	if len(data) >= 2 && (data[0] == '0' || data[0] == '1') {
		next := data[1]
		if next == 'U' || next == 'T' || next == thalesKeyBlockScheme {
			if data[0] == '1' {
				return tmkKeyType, []string{"K0", "51"}, data[1:]
			}

			return zmkKeyType, []string{"K0", "52"}, data[1:]
		}
	}

	return zmkKeyType, []string{"K0", "52"}, data
}

func parseA0OptionalTail(rest []byte, req *a0Request) error {
	lmkID, attrs, err := parseLMKIDAndKeyBlockAttrs("A0", rest, true)
	if err != nil {
		return err
	}

	req.lmkID = lmkID
	req.kbAttrs = attrs

	return nil
}

func validateA0Context(req *a0Request) error {
	if req.isKeyBlockOut {
		return validateA0KeyBlockContext(req)
	}

	if req.kbAttrs != nil {
		return errorcodes.Err15
	}

	if req.zmkKey != nil {
		if _, _, err := validateLMKContext("A0", req.lmkID, *req.zmkKey); err != nil {
			return err
		}
	} else if req.lmkID != "" {
		if _, _, err := validateVariantLMKContext("A0", req.lmkID); err != nil {
			return err
		}
	}

	return nil
}

func validateA0KeyBlockContext(req *a0Request) error {
	if req.kbAttrs == nil {
		logError("A0: key-block scheme 'S' requires '#' key block header attributes")

		return errorcodes.Err15
	}

	if req.zmkKey != nil {
		if !req.zmkKey.IsKeyBlock {
			logError("A0: variant ZMK cannot be mixed with key-block LMK output")

			return errorcodes.ErrA1
		}

		_, effID, err := validateLMKContext("A0", req.lmkID, *req.zmkKey)
		if err != nil {
			return err
		}

		req.lmkID = effID

		return nil
	}

	if req.lmkID != "" {
		kind, err := LMKProviderInstance.LMKTypeForID(req.lmkID)
		if err != nil {
			return err
		}

		if kind != lmkKindKeyBlock {
			logError("A0: variant LMK identifier cannot wrap key block")

			return errorcodes.ErrA3
		}
	}

	return nil
}

func generateA0KeyAndKCV(req a0Request) ([]byte, []byte, error) {
	if req.isKeyBlockOut && req.kbAttrs.Algorithm == 'A' {
		clearKey, err := LMKProviderInstance.RandomBytes(req.kbAttrs.KeyByteLength)
		if err != nil {
			logError("A0: Failed to generate random AES key")

			return nil, nil, errorcodes.Err68
		}

		kcv, err := cryptoutils.AESKeyCV(clearKey, a0KCVDigits)
		if err != nil {
			logError("A0: Failed to calculate AES KCV")

			return nil, nil, errorcodes.Err68
		}

		return clearKey, kcv, nil
	}

	keyLen := getKeyLength(req.keySchemeLMK)
	if req.isKeyBlockOut {
		keyLen = req.kbAttrs.KeyByteLength
	}

	clearKey, err := LMKProviderInstance.RandomKey(keyLen)
	if err != nil {
		logError("A0: Failed to generate random key")

		return nil, nil, errorcodes.Err68
	}

	kcv, err := cryptoutils.KeyCV([]byte(cryptoutils.Raw2Str(clearKey)), a0KCVDigits)
	if err != nil {
		logError("A0: Failed to calculate KCV")

		return nil, nil, errorcodes.Err68
	}

	return clearKey, kcv, nil
}

func protectA0KeyUnderLMK(req a0Request, clearKey []byte) ([]byte, error) {
	if req.isKeyBlockOut {
		hdr := KeyBlockHeader{
			Version:        thalesKeyBlockVersion1,
			KeyUsage:       req.kbAttrs.KeyUsage,
			Algorithm:      req.kbAttrs.Algorithm,
			ModeOfUse:      req.kbAttrs.ModeOfUse,
			KeyVersionNum:  req.kbAttrs.KeyVersionNum,
			Exportability:  req.kbAttrs.Exportability,
			OptionalBlocks: req.kbAttrs.OptionalBlocks,
			LMKID:          req.lmkID,
		}

		template, err := buildKeyBlockTemplate(hdr, req.kbAttrs.RawOptBlocks)
		if err != nil {
			return nil, err
		}

		return LMKProviderInstance.WrapLMKKeyBlock(template, clearKey, req.lmkID)
	}

	enc, err := LMKProviderInstance.EncryptUnderLMK(clearKey, req.keyType, req.keySchemeLMK)
	if err != nil {
		logError("A0: Failed to encrypt key under LMK")

		return nil, errorcodes.Err68
	}

	return appendEncryptedKeyToResponse(nil, req.keySchemeLMK, enc), nil
}

func protectA0KeyUnderZMK(req a0Request, clearKey []byte) ([]byte, error) {
	outScheme := req.zmkOutScheme
	if outScheme == 0 {
		if req.isKeyBlockOut {
			outScheme = defaultZMKSchemeForLength(len(clearKey))
		} else {
			outScheme = req.keySchemeLMK
		}
	}

	if outScheme == keyBlockScheme {
		hdr := KeyBlockHeader{
			KeyUsage:      req.kbAttrs.KeyUsage,
			Algorithm:     req.kbAttrs.Algorithm,
			ModeOfUse:     req.kbAttrs.ModeOfUse,
			KeyVersionNum: req.kbAttrs.KeyVersionNum,
			Exportability: req.kbAttrs.Exportability,
		}

		block, err := sealKeyBlockWithHeader("A0", req.zmkKey.ClearKey, clearKey, hdr)
		if err != nil {
			return nil, err
		}

		return append([]byte{keyBlockScheme}, block...), nil
	}

	if req.isKeyBlockOut && req.kbAttrs.Algorithm == 'A' {
		logError("A0: AES key cannot be exported under TDES ZMK in ECB mode")

		return nil, errorcodes.ErrA7
	}

	if err := validateA0ZMKSchemeLength(outScheme, len(clearKey)); err != nil {
		return nil, err
	}

	encUnderZMK, err := underZMK(req.zmkKey.ClearKey, clearKey, true)
	if err != nil {
		logError(fmt.Sprintf("A0: encrypt under ZMK failed: %v", err))

		return nil, errorcodes.Err68
	}

	if outScheme == 'Z' {
		return cryptoutils.Raw2B(encUnderZMK), nil
	}

	return appendEncryptedKeyToResponse(nil, outScheme, encUnderZMK), nil
}

func defaultZMKSchemeForLength(keyLen int) byte {
	switch keyLen {
	case singleKeyLength:
		return 'Z'
	case doubleKeyLength:
		return 'X'
	case tripleKeyLength:
		return 'Y'
	default:
		return 0
	}
}

func validateA0ZMKSchemeLength(scheme byte, keyLen int) error {
	switch scheme {
	case 'Z', 'X', 'Y', 'U', 'T':
		if getKeyLength(scheme) != keyLen {
			return errorcodes.Err27
		}

		return nil
	default:
		return errorcodes.Err26
	}
}
