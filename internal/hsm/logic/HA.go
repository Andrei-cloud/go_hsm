package logic

import (
	"fmt"

	"github.com/andrei-cloud/go_hsm/internal/errorcodes"
	"github.com/andrei-cloud/go_hsm/pkg/cryptoutils"
)

const (
	tmkKeyType = "002" // TMK, LMK pair 14-15
	takKeyType = "003" // TAK, LMK pair 16-17

	haDelimiter     = ';'
	haLMKIDFlag     = '%'
	haLMKIDLen      = 2
	haSchemeDefault = '0'
	haReserved      = '0' // the reserved field after the two key schemes; must be '0'
)

// ExecuteHA generates a double-length TAK and returns it under a TMK and under the
// variant LMK.
//
// Request: the TMK under LMK (16H, or 'U' + 32H, or 'T' + 48H), then optionally ';' +
// key scheme under TMK (1) + key scheme under LMK (1) + a reserved field '0' (1), then
// optionally '%' + LMK identifier (2N). The scheme under TMK is 'X' (ANSI X9.17 ECB, the
// default for '0'); the variant forms under a TMK answer 26, as they do under a ZMK in A8.
// The scheme under LMK is 'U' (the default for '0').
// Response: "HB00" + 'X' + TAK under TMK (32H) + 'U' + TAK under LMK (32H).
func ExecuteHA(input []byte) ([]byte, error) {
	logInfo("HA: Starting TAK generation.")

	scheme, encTMK, rest, err := readKeyUnderLMK(input)
	if err != nil {
		logError("HA: Invalid TMK")

		return nil, err
	}

	tmkScheme, lmkScheme, err := readHASchemes(rest)
	if err != nil {
		return nil, err
	}

	tmk, err := LMKProviderInstance.DecryptUnderLMK(encTMK, tmkKeyType, scheme)
	if err != nil {
		logError("HA: TMK decryption failed")

		return nil, errorcodes.Err68
	}

	if !cryptoutils.CheckKeyParity(tmk) {
		logError("HA: TMK parity error")

		return nil, errorcodes.Err10
	}

	tak, err := LMKProviderInstance.RandomKey(doubleKeyLength)
	if err != nil {
		logError("HA: Random key generation failed")

		return nil, errorcodes.Err68
	}

	underTMK, err := underZMK(tmk, tak, true)
	if err != nil {
		logError(fmt.Sprintf("HA: Encryption under TMK failed: %v", err))

		return nil, errorcodes.Err68
	}

	underLMK, err := LMKProviderInstance.EncryptUnderLMK(tak, takKeyType, lmkScheme)
	if err != nil {
		logError("HA: Encryption under LMK failed")

		return nil, errorcodes.Err68
	}

	resp := append([]byte("HB00"), tmkScheme)
	resp = append(resp, cryptoutils.Raw2B(underTMK)...)

	return appendEncryptedKeyToResponse(resp, lmkScheme, underLMK), nil
}

// readHASchemes reads HA's optional fields after the TMK: ';' + key scheme under TMK +
// key scheme under LMK + a reserved field that must be '0', and '%' + LMK identifier. A
// missing scheme, or '0', means 'X' under the TMK and 'U' under the LMK.
func readHASchemes(data []byte) (byte, byte, error) {
	tmkScheme, lmkScheme := byte('X'), byte('U')

	if len(data) > 0 && data[0] == haDelimiter {
		const fieldsLen = 4 // ';' + scheme under TMK + scheme under LMK + reserved
		if len(data) < fieldsLen {
			logError("HA: Incomplete key scheme fields")

			return 0, 0, errorcodes.Err15
		}

		if data[3] != haReserved {
			logError("HA: Reserved field is not '0'")

			return 0, 0, errorcodes.Err15
		}

		var err error

		if tmkScheme, err = haScheme(data[1], tmkScheme, readZoneScheme); err != nil {
			return 0, 0, err
		}

		if lmkScheme, err = haScheme(data[2], lmkScheme, readLMKScheme); err != nil {
			return 0, 0, err
		}

		data = data[fieldsLen:]
	}

	if err := skipHALMKID(data); err != nil {
		return 0, 0, err
	}

	return tmkScheme, lmkScheme, nil
}

// haScheme returns def for the default scheme '0', otherwise the scheme once check
// accepts it for a double-length key.
func haScheme(scheme, def byte, check func(string, []byte, int) (byte, error)) (byte, error) {
	if scheme == haSchemeDefault {
		return def, nil
	}

	if _, err := check("HA", []byte{scheme}, doubleKeyLength); err != nil {
		return 0, err
	}

	return scheme, nil
}

// skipHALMKID accepts an optional '%' + LMK identifier and nothing after it.
func skipHALMKID(data []byte) error {
	if len(data) > 0 && data[0] == haLMKIDFlag {
		data = data[1:]
		if len(data) < haLMKIDLen {
			logError("HA: Incomplete LMK identifier")

			return errorcodes.Err15
		}

		data = data[haLMKIDLen:]
	}

	if len(data) > 0 {
		logError("HA: Unexpected trailing data")

		return errorcodes.Err15
	}

	return nil
}
